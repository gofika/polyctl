package aws

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// cfAllViewerID is the id of the managed origin request policy AllViewer,
// the same in every account. It sends the Host header of the viewer.
const cfAllViewerID = "216adef6-5c7f-47e4-b989-5492eafa07d3"

// distReport is the output of distribution create and update: the changes,
// and what is left to do outside CloudFront.
type distReport struct {
	platform.Report `yaml:",inline"`
	// Distribution is the one created, or found to exist already.
	Distribution *distView `json:"distribution,omitempty" yaml:"distribution,omitempty"`
	// BucketPolicy is the statement the policy of the S3 bucket needs.
	BucketPolicy *bucketStatement `json:"bucket_policy_statement,omitempty" yaml:"bucket_policy_statement,omitempty"`
	// DNS are the commands that point the aliases at the distribution.
	DNS []string `json:"dns_commands,omitempty" yaml:"dns_commands,omitempty"`
}

// runDistPlan is rt.Ensure with a distReport, which finish completes before
// it is printed.
func runDistPlan(ctx context.Context, rt *app.Runtime, event string, target platform.Target, plan *platform.Plan, finish func(*distReport)) error {
	rep := distReport{}
	var err error
	if rep.Report, err = rt.RunPlan(ctx, target, plan); rep.Changes == nil {
		rep.Changes = []platform.Change{}
	}
	finish(&rep)
	if rerr := rt.RenderReportAs(rep.Report, rep); rerr != nil && err == nil {
		err = rerr
	}
	rt.EnsureFailed(ctx, event, rep.Report, err)
	return err
}

// noteBucketPolicy prints the statement the bucket policy needs.
func noteBucketPolicy(rt *app.Runtime, bucket string, st bucketStatement) {
	b, err := json.MarshalIndent(st, "  ", "  ")
	if err != nil {
		return
	}
	rt.Infof("bucket %s must let the distribution read it; add this statement to its bucket policy:", bucket)
	for _, line := range strings.Split("  "+string(b), "\n") {
		rt.Infof("%s", line)
	}
}

// askOrigin asks for an origin: a load balancer of the inventory, or a
// host typed in. required says the command cannot do without (a create);
// for an update no load balancer to choose is nothing to do. The load
// balancer does not choose the login of a new distribution: an origin may
// be of any account.
func askOrigin(ctx context.Context, rt *app.Runtime, required bool) (string, error) {
	const lb, host = "lb", "host"
	kind, err := rt.Choose(app.Choice{Title: "Origin", Arg: "--origin", Required: true, Options: []prompt.Option{
		{Label: "A load balancer", Value: lb}, {Label: "Another host, or the endpoint of an S3 bucket", Value: host}}})
	if err != nil {
		return "", err
	}
	if kind == lb {
		return rt.PickResource(ctx, app.ResourcePick{Platform: platform.AWS, Kind: platform.ResLoadBalancer, Title: "Load balancer", Arg: "--origin", Required: required,
			What: "internet-facing AWS load balancer", KeepProfile: true,
			Filter: func(r inventory.Resource) bool {
				var v platform.LoadBalancer
				return r.Decode(&v) == nil && v.Scheme != "internal"
			}})
	}
	return rt.AskInput("--origin", "Host of the origin", "", func(v string) error {
		_, err := parseOrigin("origin", v)
		return inline(err)
	})
}

// -------------------------------------------------------------- update

// distUpdate are the flags of distribution update.
type distUpdate struct {
	distFlags
	add, remove []string
	originID    string
}

func (u *distUpdate) check() error {
	var err error
	if u.add, err = checkAliases("--add-alias", u.add); err != nil {
		return err
	}
	if u.remove, err = checkAliases("--remove-alias", u.remove); err != nil {
		return err
	}
	if u.given["alias"] && len(u.add)+len(u.remove) > 0 {
		return app.UsageErrf("--alias replaces the aliases: pass it without --add-alias and --remove-alias")
	}
	for _, a := range u.add {
		if slices.Contains(u.remove, a) {
			return app.UsageErrf("%s is in --add-alias and in --remove-alias", a)
		}
	}
	return nil
}

func (u *distUpdate) changesOrigin() bool {
	return u.given["origin"] || u.given["origin-protocol"] || u.given["origin-path"]
}

func (u *distUpdate) nothing() bool {
	for _, g := range u.given {
		if g {
			return false
		}
	}
	return len(u.add)+len(u.remove) == 0
}

// originOf is the origin of the distribution an update changes: the one
// of --origin-id, or the only one; of several a terminal asks which, and
// scripts get exit code 5.
func originOf(rt *app.Runtime, d distribution, id string) (cfOrigin, error) {
	if id != "" {
		if i := slices.IndexFunc(d.Origins, func(o cfOrigin) bool { return o.ID == id }); i >= 0 {
			return d.Origins[i], nil
		}
	}
	ids := make([]string, len(d.Origins))
	for i, o := range d.Origins {
		ids[i] = o.ID + " (" + o.Host + ")"
	}
	if id != "" {
		return cfOrigin{}, fmt.Errorf("%w: origin %q of distribution %s, which has %s", platform.ErrNotFound, id, d.name(), strings.Join(ids, ", "))
	}
	return app.OneOfBy(rt, &app.AmbiguousError{What: "origin of distribution " + d.name(), Candidates: ids, Hint: "pass --origin-id <id>"}, d.Origins,
		func(o cfOrigin) string { return o.ID }, func(o cfOrigin) string { return prompt.Cells(o.ID, originText(o)) })
}

// settingsFor resolves the flags into the settings for l, read from AWS.
func (u *distUpdate) settingsFor(ctx context.Context, rt *app.Runtime, l *locatedDist) (*distSettings, error) {
	if strings.HasPrefix(u.certificate, "arn:") {
		if a, _ := parseACMARN(u.certificate); l.d.Account != "" && a.Account != l.d.Account {
			return nil, app.UsageErrf("--certificate %s is of account %s, the distribution of account %s: CloudFront uses the certificates of its own account", u.certificate, a.Account, l.d.Account)
		}
	}
	s, err := u.settings(ctx, l.c)
	if err != nil {
		return nil, err
	}
	s.addAliases, s.removeAliases = u.add, u.remove
	if u.changesOrigin() {
		o, err := originOf(rt, l.d, u.originID)
		if err != nil {
			return nil, err
		}
		if o.VPCOrigin != "" && (u.given["origin"] || u.given["origin-protocol"]) {
			return nil, fmt.Errorf("%w: origin %s is a VPC origin; change it in the AWS console", platform.ErrNotSupported, o.ID)
		}
		s.originID = o.ID
		if u.given["origin"] {
			ports := portsOf(l.cfg, o.ID)
			t, err := resolveOrigin(ctx, rt, u.origin, ports)
			if err != nil {
				return nil, err
			}
			if !u.given["origin-protocol"] {
				t.noteProtocol(rt, ports)
			}
			s.origin = &t
			if needsAccessControl(o, t) {
				if s.oac, err = l.c.accessControlFor(ctx, t.bucket); err != nil {
					return nil, err
				}
			}
			s.bucketPolicy = bucketPolicyAfter(l.d, o, t)
		}
	}
	aliases := s.aliasesAfter(l.d.Aliases)
	switch {
	case u.given["certificate"]:
		s.certificate, err = namedCertificate(ctx, rt, l.c, u.certificate, aliases)
	case slices.ContainsFunc(aliases, func(a string) bool { return !slices.Contains(l.d.Aliases, a) }):
		s.certificate, err = certificateAfter(ctx, rt, l, aliases)
	}
	return s, err
}

// bucketPolicyAfter is the statement the bucket t needs for distribution d
// when its origin o is pointed there; nil when t is no bucket, or the one o
// has already.
func bucketPolicyAfter(d distribution, o cfOrigin, t cfTarget) *bucketStatement {
	if t.bucket == "" {
		return nil
	}
	if had, err := parseOrigin("origin", o.Host); o.Protocol == "s3" && !needsAccessControl(o, t) && (o.Host == t.host || err == nil && had.bucket == t.bucket) {
		return nil
	}
	st := bucketPolicyFor(t.bucket, d.ID, d.ARN)
	if o.Protocol == "s3" && o.OAC == "" && o.LegacyIdentity != "" {
		st = bucketPolicyForIdentity(t.bucket, d.ID, d.ARN, o.LegacyIdentity)
	}
	return &st
}

// noteHostHeader warns about the cache behaviors that send the Host header
// of the viewer (the policy AllViewer) to an origin that answers only to a
// host name of its own: S3 and its website endpoints tell the bucket by it.
func noteHostHeader(rt *app.Runtime, cfg *cftypes.DistributionConfig, originID string, t cfTarget) {
	if t.bucket == "" && !t.website && !t.ownHost {
		return
	}
	targets := []string{originID}
	if cfg.OriginGroups != nil {
		for _, g := range cfg.OriginGroups.Items {
			if g.Members != nil && slices.ContainsFunc(g.Members.Items, func(m cftypes.OriginGroupMember) bool { return awssdk.ToString(m.OriginId) == originID }) {
				targets = append(targets, awssdk.ToString(g.Id))
			}
		}
	}
	sends := func(target, policy *string) bool {
		return awssdk.ToString(policy) == cfAllViewerID && slices.Contains(targets, awssdk.ToString(target))
	}
	const what = "warning: the origin request policy AllViewer sends the Host header of the viewer, and %s answers only to its own host name; "
	if b := cfg.DefaultCacheBehavior; b != nil && sends(b.TargetOriginId, b.OriginRequestPolicyId) {
		rt.Infof(what+"pass --origin-request-policy AllViewerExceptHostHeader, or none", t.host)
	}
	if cfg.CacheBehaviors != nil {
		for _, b := range cfg.CacheBehaviors.Items {
			if sends(b.TargetOriginId, b.OriginRequestPolicyId) {
				rt.Infof(what+"change the policy of the cache behavior %s in the AWS console", t.host, awssdk.ToString(b.PathPattern))
			}
		}
	}
}

// certificateAfter is the certificate of a distribution that gets more
// aliases: nil when the one it has covers them all, or is an IAM one,
// which CloudFront checks itself.
func certificateAfter(ctx context.Context, rt *app.Runtime, l *locatedDist, aliases []string) (*platform.Certificate, error) {
	if l.d.IAMCertificate != "" {
		return nil, nil
	}
	if l.d.Certificate != "" {
		have, err := l.c.DescribeCertificate(ctx, cfCertRegion, l.d.Certificate)
		if err != nil {
			return nil, err
		}
		if len(uncovered(*have, aliases)) == 0 {
			return nil, nil
		}
		rt.Infof("the certificate of the distribution does not cover %s; looking for one that covers every alias", strings.Join(uncovered(*have, aliases), ", "))
	}
	return findCertificate(ctx, rt, l.c, aliases)
}

func distUpdateCmd(rt *app.Runtime) *cobra.Command {
	var u distUpdate
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Change the settings of a CloudFront distribution",
		Long: help(docCloudFront,
			`Change a CloudFront distribution. Only what you pass changes: every other
setting stays as it is, also one polyctl does not show.`,
			`--alias replaces the aliases; --add-alias and --remove-alias change
them. A new alias needs a certificate that covers it: when the present
one does not, the best issued one of us-east-1 is taken.`,
			`The origin flags change the only origin. With several, --origin-id says
which. The policies and --viewer-protocol are those of the default
cache behavior.`,
			changeFlagHelp(`  Without one of these flags you choose what to change, then its new
  value.`),
			distArgHelp,
			`--wait waits until the change is at every edge location, which takes
minutes.`),
		Example: `  # serve one more domain
  polyctl aws cloudfront distribution update www.example.com \
    --add-alias shop.example.com

  # another origin, and a cache; wait until it is deployed
  polyctl aws cloudfront distribution update www.example.com \
    --origin new-lb.example.com --cache-policy CachingOptimized --wait`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDist(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := u.read(cmd); err != nil {
				return err
			}
			if err := u.check(); err != nil {
				return err
			}
			ask := u.nothing()
			switch {
			case ask && !rt.Interactive():
				return app.UsageErrf("nothing to update: pass --add-alias, --remove-alias, --origin-id with an origin flag, or one of --%s", strings.Join(distFlagNames, ", --"))
			case !ask && u.originID != "" && !u.changesOrigin():
				return app.UsageErrf("--origin-id says which origin --origin, --origin-protocol and --origin-path change: pass one of them")
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			name, profile, err := distArg(ctx, rt, args, distWhat, nil)
			if err != nil {
				return err
			}
			l, err := resolveDist(ctx, rt, name, profile)
			if err != nil {
				return err
			}
			if ask {
				if err := askDistUpdate(ctx, rt, l, &u); err != nil {
					return err
				}
			}
			s, err := u.settingsFor(ctx, rt, l)
			if err != nil {
				return err
			}
			return runDistUpdate(ctx, rt, "update", l, s, wait, timeout)
		},
	}
	u.register(cmd)
	fl := cmd.Flags()
	fl.Lookup("alias").Usage = "domain name the distribution serves (repeatable); the list replaces the present one"
	fl.StringArrayVar(&u.add, "add-alias", nil, "domain name to add to the aliases (repeatable)")
	app.FlagValue(fl, "add-alias", "domain")
	fl.StringArrayVar(&u.remove, "remove-alias", nil, "domain name to remove from the aliases (repeatable)")
	app.FlagValue(fl, "remove-alias", "domain")
	fl.StringVar(&u.originID, "origin-id", "", "origin the origin flags change, by its id, when there are several")
	app.AddWaitFlags(cmd, &wf, false, cfDeployTimeout)
	return cmd
}

// runDistUpdate applies the settings to the distribution with one write and
// prints what changed.
func runDistUpdate(ctx context.Context, rt *app.Runtime, verb string, l *locatedDist, s *distSettings, wait bool, timeout time.Duration) error {
	name := l.d.name()
	cs, err := s.apply(l.cfg)
	if err != nil {
		return err
	}
	if s.origin != nil {
		noteHostHeader(rt, l.cfg, s.originID, *s.origin)
	}
	var plan platform.Plan
	if s.oac != nil {
		plan.Add(s.oac.step(l.c))
	}
	plan.Add(changeSteps("distribution/"+name, l.d.ID, cs, func(ctx context.Context) error { return l.write(ctx, rt, s) })...)
	if wait {
		plan.Add(l.deployStep(rt, name, anyChange(cs), timeout))
	}
	err = runDistPlan(ctx, rt, "aws.cloudfront.distribution."+verb, l.target(), &plan, func(rep *distReport) {
		rep.BucketPolicy = s.bucketPolicy
	})
	if err != nil {
		return err
	}
	if s.bucketPolicy != nil {
		noteBucketPolicy(rt, s.origin.bucket, *s.bucketPolicy)
	}
	if anyChange(cs) && !wait && !rt.DryRun() {
		rt.Infof("CloudFront brings the change to its edge locations in a few minutes (--wait waits for it)")
	}
	return nil
}

// askDistUpdate asks what to change, then its new value, and sets the flag
// that says so.
func askDistUpdate(ctx context.Context, rt *app.Runtime, l *locatedDist, u *distUpdate) error {
	l.c.nameParts(ctx, &l.d, rt.Infof)
	d := l.d
	opt := func(key, label, value string) prompt.Option {
		return prompt.Option{Label: prompt.Cells(label, orNone(value)), Value: key}
	}
	opts := []prompt.Option{opt("add-alias", "Add an alias", strings.Join(d.Aliases, ", "))}
	if len(d.Aliases) > 0 {
		opts = append(opts, opt("remove-alias", "Remove an alias", strings.Join(d.Aliases, ", ")))
	}
	opts = append(opts,
		opt("certificate", "Certificate", cmp.Or(d.Certificate, d.IAMCertificate)),
		opt("origin", "Origin", originCell(d)),
		opt("origin-protocol", "Origin protocol", ""),
		opt("origin-path", "Origin path", ""),
		opt("cache-policy", "Cache policy", nameOrID(d.Default.CachePolicy, d.Default.CachePolicyID)),
		opt("origin-request-policy", "Origin request policy", nameOrID(d.Default.OriginRequestPolicy, d.Default.OriginRequestPolicyID)),
		opt("viewer-protocol", "Viewer protocol", d.Default.ViewerProtocol),
		opt("min-tls", "Oldest TLS", d.MinTLS),
		opt("price-class", "Price class", d.PriceClass),
		opt("default-root-object", "Default root object", d.RootObject),
		opt("comment", "Comment", d.Comment))
	if len(d.Origins) == 1 {
		for i := range opts {
			switch opts[i].Value {
			case "origin-protocol":
				opts[i] = opt("origin-protocol", "Origin protocol", d.Origins[0].Protocol)
			case "origin-path":
				opts[i] = opt("origin-path", "Origin path", d.Origins[0].Path)
			}
		}
	}
	key, err := rt.Choose(app.Choice{Title: "Change what", Options: opts, Arg: "a setting to change"})
	if err != nil {
		return err
	}
	choose := func(title, def string, values []string) (string, error) {
		os := make([]prompt.Option, len(values))
		for i, v := range values {
			os[i] = prompt.Option{Label: v, Value: v}
		}
		if !slices.Contains(values, def) {
			def = ""
		}
		return rt.Choose(app.Choice{Title: title, Options: os, Default: def, Arg: "--" + key})
	}
	if strings.HasPrefix(key, "origin") && key != "origin-request-policy" {
		o, err := originOf(rt, d, "")
		if err != nil {
			return err
		}
		u.originID = o.ID
	}
	ask := func(title, def string, to *string) error {
		*to, err = rt.AskInput("--"+key, title, def, func(v string) error {
			t := distFlags{given: map[string]bool{key: true}, originPath: v, rootObject: v, comment: v}
			return inline(t.check())
		})
		return err
	}
	switch key {
	case "add-alias":
		v, err := rt.AskInput("--add-alias", "New alias", "", func(v string) error {
			_, err := checkAliases("alias", []string{v})
			return inline(err)
		})
		if err != nil {
			return err
		}
		u.add = []string{v}
		return u.check()
	case "remove-alias":
		v, err := choose("Alias to remove", "", d.Aliases)
		if err != nil {
			return err
		}
		u.remove = []string{v}
		return u.check()
	case "certificate":
		cs, err := l.c.cfCertificates(ctx, d.Aliases)
		if err != nil {
			return err
		}
		c, err := app.PickOfBy(rt, app.Choice{Title: "Certificate", Arg: "--certificate", What: "issued certificate of us-east-1 that covers the aliases"}, cs,
			func(c platform.Certificate) string { return c.ID }, func(c platform.Certificate) string { return certOptionLabel(c) })
		if err != nil {
			return err
		}
		u.certificate = c.ID
	case "origin":
		u.origin, err = askOrigin(ctx, rt, false)
	case "origin-protocol":
		u.originProtocol, err = choose("Origin protocol", "", originProtocols)
	case "origin-path":
		err = ask("Origin path (empty for none)", "", &u.originPath)
	case "cache-policy", "origin-request-policy":
		kind, to := cfCachePolicy, &u.cachePolicy
		if key == "origin-request-policy" {
			kind, to = cfOriginRequestPolicy, &u.originPolicy
		}
		ps, perr := l.c.policies(ctx, kind)
		if perr != nil {
			return perr
		}
		if kind == cfOriginRequestPolicy {
			ps = append(ps, cfPolicy{ID: "none", Name: "none"})
		}
		p, perr := app.PickOfBy(rt, app.Choice{Title: "Policy", Arg: "--" + key}, ps,
			func(p cfPolicy) string { return p.ID }, func(p cfPolicy) string { return prompt.Cells(p.Name, p.Comment) })
		*to, err = p.ID, perr
	case "viewer-protocol":
		u.viewerProtocol, err = choose("Viewer protocol", d.Default.ViewerProtocol, viewerProtocols)
	case "min-tls":
		u.minTLS, err = choose("Oldest TLS", d.MinTLS, minTLSPolicies)
	case "price-class":
		u.priceClass, err = choose("Price class", strings.ToLower(strings.TrimPrefix(d.PriceClass, "PriceClass_")), priceClasses)
	case "default-root-object":
		err = ask("Default root object (empty for none)", d.RootObject, &u.rootObject)
	case "comment":
		err = ask("Comment", d.Comment, &u.comment)
	}
	if err != nil {
		return err
	}
	u.given[key] = true
	return u.distFlags.check()
}

// ------------------------------------------------------ enable, disable

// distStateCmd is distribution enable, or disable.
func distStateCmd(rt *app.Runtime, enable bool) *cobra.Command {
	verb, want, was := "disable", "disabled", "enabled"
	short, what := "Stop a CloudFront distribution from serving requests", `Disable a CloudFront distribution: CloudFront then refuses every request
to its domain and its aliases. The distribution and its settings stay,
and "distribution enable" turns it on again.`
	more := []string{confirmHelp(`  You confirm before an enabled distribution is disabled.`)}
	if enable {
		verb, want, was = "enable", "enabled", "disabled"
		short, what, more = "Let a disabled CloudFront distribution serve requests", `Enable a disabled CloudFront distribution: CloudFront serves the requests
to its domain and its aliases again.`, nil
	}
	var wf app.WaitFlags
	paragraphs := append([]string{what, distArgHelp}, more...)
	paragraphs = append(paragraphs, `One that is `+want+` already is reported unchanged. --wait waits until
the change is at every edge location, which takes minutes.`)
	cmd := &cobra.Command{
		Use:   verb + " <name>",
		Short: short,
		Long:  help(docCloudFront, paragraphs...),
		Example: `  polyctl aws cloudfront distribution ` + verb + ` www.example.com

  # wait until it is done everywhere
  polyctl aws cloudfront distribution ` + verb + ` www.example.com --wait`,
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
			name, profile, err := distArg(ctx, rt, args, was+" "+distWhat, func(d distribution) bool { return d.Enabled != enable })
			if err != nil {
				return err
			}
			l, err := resolveDist(ctx, rt, name, profile)
			if err != nil {
				return err
			}
			if !enable && l.d.Enabled && !rt.DryRun() {
				rt.Infof("distribution %s%s", l.d.ID, rt.Via(l.target()))
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Disable distribution %s (%s)? CloudFront stops serving it.", l.d.name(), l.d.ID), false)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%w: cancelled; distribution %s was not disabled", platform.ErrNothingToDo, l.d.name())
				}
			}
			return runDistUpdate(ctx, rt, verb, l, &distSettings{enabled: awssdk.Bool(enable)}, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, false, cfDeployTimeout)
	return cmd
}
