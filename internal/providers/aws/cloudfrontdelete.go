package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// dnsPointer is a DNS record of the inventory whose value is the domain of
// a distribution.
type dnsPointer struct {
	zone     string
	platform platform.ID
	profile  string
	rec      platform.Record
	// shared says the zone name is in several accounts of the inventory,
	// so a command must name the one it means.
	shared bool
	// twin says the login has several zones of that name, so a command must
	// name zoneID, which only the commands of the platform take.
	twin   bool
	zoneID string
	// at is the place of the record.
	at platform.Target
}

// command is the command that deletes the record. A Route 53 alias has no
// value of its own: its name and type say which it is.
func (p dnsPointer) command() string {
	if p.twin {
		name, value := platform.NormalizeDomain(p.rec.Name), p.rec.Value
		switch p.platform {
		case platform.AWS:
			return shellquote.Join("polyctl", "aws", "route53", "record", "delete", p.zoneID, name, p.rec.Type, "--profile", p.profile)
		case platform.Cloudflare:
			return shellquote.Join("polyctl", "cf", "dns", "delete", p.zoneID, name, p.rec.Type, value, "--profile", p.profile)
		case platform.GCP:
			return shellquote.Join("polyctl", "gcp", "dns", "record", "delete", p.zoneID, name, p.rec.Type, value, "--profile", p.profile)
		}
	}
	s := "polyctl dns delete " + p.zone + " " + shellquote.Arg(platform.NormalizeDomain(p.rec.Name)) + " " + p.rec.Type
	if !extraBool(p.rec.Extra, "alias") {
		s += " " + shellquote.Arg(p.rec.Value)
	}
	if p.shared {
		s += " --platform " + string(p.platform) + " --profile " + shellquote.Arg(p.profile)
	}
	return s
}

// dnsPointers finds the DNS records of the inventory, on every platform,
// that point at domain.
func dnsPointers(ctx context.Context, rt *app.Runtime, domain string) ([]dnsPointer, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	rows, err := db.List(ctx, inventory.Query{Type: platform.ResDNSRecord})
	if err != nil {
		return nil, err
	}
	var out []dnsPointer
	for _, r := range rows {
		var rec platform.Record
		if r.Domain == "" || r.Decode(&rec) != nil || platform.NormalizeDomain(rec.Value) != platform.NormalizeDomain(domain) {
			continue
		}
		p := dnsPointer{zone: r.Domain, zoneID: r.ParentID, platform: r.Platform, profile: r.Profile, rec: rec, at: platform.Target{Platform: r.Platform, Profile: r.Profile}}
		if z, err := db.Get(ctx, inventory.Set{Platform: r.Platform, Profile: r.Profile}, platform.ResZone, r.ParentID); err == nil {
			p.at = rt.LocateResource(ctx, r.Platform, r.Profile, platform.ResZone, r.ParentID, *z)
		}
		zones, err := db.LookupDomain(ctx, []string{r.Domain}, platform.ResZone)
		if err != nil {
			return nil, err
		}
		p.shared = slices.ContainsFunc(zones, func(e inventory.IndexEntry) bool { return e.Platform != r.Platform || e.Profile != r.Profile })
		p.twin = slices.ContainsFunc(zones, func(e inventory.IndexEntry) bool {
			return e.Platform == r.Platform && e.Profile == r.Profile && e.ResourceID != r.ParentID
		})
		out = append(out, p)
	}
	return out, nil
}

// unknownAliasDNS returns the aliases whose DNS the inventory cannot answer
// for: none of records is of the alias, and the records of its zone were
// never synced or are out of date, or it has no such zone.
func unknownAliasDNS(ctx context.Context, rt *app.Runtime, aliases []string, records []dnsPointer) ([]string, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	known := func(alias string) (bool, error) {
		zones, err := db.LookupDomain(ctx, platform.Candidates(alias), platform.ResZone)
		if err != nil || len(zones) == 0 {
			return false, err
		}
		for _, z := range zones {
			if platform.CanonicalDomain(z.Domain) != platform.CanonicalDomain(zones[0].Domain) {
				break // a parent zone, which does not serve the alias
			}
			fresh := false
			// The records are synced by account and by zone.
			for _, scope := range []string{"", z.ResourceID} {
				st, err := db.GetState(ctx, inventory.Set{Platform: z.Platform, Profile: z.Profile, Type: platform.ResDNSRecord, Scope: scope})
				if err != nil {
					return false, err
				}
				fresh = fresh || st.Fresh(time.Now())
			}
			if !fresh {
				return false, nil
			}
		}
		return true, nil
	}
	var out []string
	for _, a := range aliases {
		if slices.ContainsFunc(records, func(p dnsPointer) bool {
			return platform.NormalizeDomain(p.rec.Name) == platform.NormalizeDomain(a)
		}) {
			continue
		}
		ok, err := known(a)
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// unusedCertificate returns the ACM certificate of the distribution when
// nothing else uses it, "" otherwise.
func (l *locatedDist) unusedCertificate(ctx context.Context, rt *app.Runtime) string {
	if l.d.Certificate == "" {
		return ""
	}
	c, err := l.c.DescribeCertificate(ctx, cfCertRegion, l.d.Certificate)
	if err != nil {
		if !errors.Is(err, platform.ErrNotFound) {
			rt.Infof("whether something else uses certificate %s is not known: %v", l.d.Certificate, err)
		}
		return ""
	}
	if slices.ContainsFunc(c.InUseBy, func(arn string) bool { return arn != l.d.ARN }) {
		return ""
	}
	return c.ID
}

// remove deletes the disabled distribution with its last ETag. When it
// changed since, it is read again and, as long as it stays disabled,
// waited for and deleted once more. One that is gone already is fine.
func (l *locatedDist) remove(ctx context.Context, rt *app.Runtime, name string, timeout time.Duration) error {
	for attempt := 0; ; attempt++ {
		err := l.c.deleteDistribution(ctx, l.d.ID, l.etag)
		if err == nil || errors.Is(err, platform.ErrNotFound) {
			dropDist(ctx, rt, l.profile, l.d.ID)
			return nil
		}
		notYet := platform.HasErrorCode(err, "DistributionNotDisabled")
		if !cfStale(err) && !notYet || attempt >= cfConflictRetries {
			return err
		}
		if notYet {
			// CloudFront does not know yet that it was disabled.
			if serr := cfClock.Sleep(ctx, cfDeployPoll); serr != nil {
				return serr
			}
		}
		r, rerr := l.c.getDistribution(ctx, l.d.ID)
		if errors.Is(rerr, platform.ErrNotFound) {
			continue
		}
		if rerr != nil {
			return rerr
		}
		l.cfRead = r
		if l.d.Enabled {
			return fmt.Errorf("distribution %s was enabled again while it was being deleted; it was not deleted", name)
		}
		if l.d.Status != cfDeployed {
			if err := l.waitDeployed(ctx, rt, name, timeout); err != nil {
				return err
			}
		}
	}
}

func distDeleteCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Disable and delete a CloudFront distribution",
		Long: help(docCloudFront,
			`Delete a CloudFront distribution in one go. CloudFront deletes only a
disabled distribution, so an enabled one is disabled first, and the
command waits until that is at every edge location: some minutes.`,
			`One that CloudFront would refuse to delete, with distribution tenants or
on a flat-rate pricing plan, is refused before anything is changed.`,
			`When the command is interrupted or runs out of --timeout, run it again:
it goes on where it stopped. --no-wait disables the distribution and
returns; run it again later to delete it.`,
			`DNS records and the certificate are not deleted. The records of the
local inventory that still point at the distribution are named, and the
certificate when nothing else uses it, each with its delete command. An
alias whose DNS records the inventory lacks is named as well.`,
			distArgHelp,
			confirmHelp(`  The distribution is shown and you confirm once, for every step.`)),
		Example: `  polyctl aws cloudfront distribution delete www.example.com

  # in a script: no question, and up to an hour for the edge locations
  polyctl aws cloudfront distribution delete E1ABCDEF234567 --yes --timeout 1h

  # show the steps, and change nothing
  polyctl aws cloudfront distribution delete www.example.com --dry-run`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDist(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			ref, profile, err := distArg(ctx, rt, args, distWhat, nil)
			if err != nil {
				return err
			}
			if !rt.DryRun() {
				if err := rt.CanConfirm("delete distribution " + ref); err != nil {
					return err
				}
			}
			l, err := resolveDist(ctx, rt, ref, profile)
			if err != nil {
				return err
			}
			return deleteDist(ctx, rt, l, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, cfDeployTimeout)
	return cmd
}

func deleteDist(ctx context.Context, rt *app.Runtime, l *locatedDist, wait bool, timeout time.Duration) error {
	name, id, resource := l.d.name(), l.d.ID, "distribution/"+l.d.name()
	if err := l.deletable(ctx, rt); err != nil {
		return err
	}
	served := l.d.Enabled
	records, err := dnsPointers(ctx, rt, l.d.Domain)
	if err != nil {
		return err
	}
	unknown, err := unknownAliasDNS(ctx, rt, l.d.Aliases, records)
	if err != nil {
		return err
	}
	cert := l.unusedCertificate(ctx, rt)
	flags := l.c.sameLogin(ctx, rt)

	rt.Infof("distribution %s%s", id, rt.Via(l.target()))
	rt.Infof("  domain       %s", l.d.Domain)
	rt.Infof("  aliases      %s", joinOrNone(l.d.Aliases))
	rt.Infof("  origin       %s", orNone(originCell(l.d)))
	rt.Infof("  state        %s, %s", l.d.state(), l.d.Status)
	rt.Infof("  dns records  %d of the local inventory point at it", len(records))
	if len(unknown) > 0 {
		rt.Infof("               it lacks the current records of %s", strings.Join(unknown, ", "))
	}
	if !rt.DryRun() {
		q := fmt.Sprintf("Delete distribution %s (%s)?", name, id)
		if l.d.Enabled {
			q = fmt.Sprintf("Disable and delete distribution %s (%s)?", name, id)
		}
		ok, err := rt.Confirm(ctx, q, false)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: cancelled; distribution %s was not deleted", platform.ErrNothingToDo, name)
		}
	}

	var plan platform.Plan
	pending := l.d.Enabled || l.d.Status != cfDeployed
	if l.d.Enabled {
		s := &distSettings{enabled: awssdk.Bool(false)}
		cs, err := s.apply(l.cfg)
		if err != nil {
			return err
		}
		plan.Add(changeSteps(resource, id, cs, func(ctx context.Context) error { return l.write(ctx, rt, s) })...)
	}
	deletes := wait || !pending
	if deletes {
		if pending {
			plan.Add(l.deployStep(rt, name, true, timeout))
		}
		plan.Add(platform.Step{Resource: resource, Action: platform.Deleted, ID: id, Desc: id, Apply: func(ctx context.Context) (platform.Change, error) {
			return platform.Change{}, l.remove(ctx, rt, name, timeout)
		}})
	} else {
		plan.Add(platform.Step{Resource: resource, Action: platform.Skipped, ID: id, Desc: "not deleted yet: CloudFront is still disabling it; run the command again to delete it"})
	}
	if err := rt.Ensure(ctx, "aws.cloudfront.distribution.delete", l.target(), &plan); err != nil {
		if _, late := errors.AsType[*platform.WaitTimeoutError](err); late || errors.Is(err, context.Canceled) {
			rt.Infof("distribution %s is not deleted yet; run `polyctl aws cloudfront distribution delete %s` again to go on", name, id+flags)
		} else if served && !l.d.Enabled {
			rt.Infof("distribution %s is disabled now and was not deleted; run `polyctl aws cloudfront distribution delete %s` again once the cause is gone, or let it serve again with `polyctl aws cloudfront distribution enable %s`", name, id+flags, id+flags)
		}
		return err
	}
	for _, p := range records {
		rt.Infof("%s %s (%s) still points at %s; delete it with: %s", platform.NormalizeDomain(p.rec.Name), p.rec.Type, p.at, l.d.Domain, p.command())
	}
	for _, a := range unknown {
		base := strings.TrimPrefix(a, "*.")
		rt.Infof("the local inventory lacks the current DNS records of %s; look with: polyctl dns list %s --name %s --refresh, and delete a CNAME that points at the distribution with: polyctl dns delete %s %s CNAME %s", a, base, shellquote.Arg(a), base, shellquote.Arg(a), l.d.Domain)
	}
	if cert != "" && deletes {
		rt.Infof("nothing else uses certificate %s; delete it with: polyctl aws acm certificate delete %s (ACM may list the distribution as its user for a few more minutes)", cert, cert+flags)
	}
	return nil
}
