package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage the DNS records of a domain on any platform",
		Long: `Manage the DNS records of a domain, on whichever platform hosts its
zone. polyctl finds the account that hosts the zone in the local
inventory; --profile and --platform choose when several accounts do.

Start here:
  polyctl dns list example.com               list the records
  polyctl dns ensure example.com www A <ip>  set the record of a name
  polyctl dns add example.com www A <ip>     add one more record

` + app.RecordTypesHelp() + `

Details: docs/commands.md#dns`,
	}
	addRouteFlags(rt, cmd)
	cmd.AddCommand(newDNSListCmd(rt), newDNSAddCmd(rt), newDNSEnsureCmd(rt), newDNSDeleteCmd(rt))
	return cmd
}

// dnsResult wraps records with the routing information for json/yaml output.
type dnsResult struct {
	Target  *app.Target       `json:"target" yaml:"target"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

// dnsName reads the --name flag in the zone of t as dns ensure does: "@"
// is the apex, a name ending with a dot is absolute, other names are
// relative to the zone. A name outside the zone is a usage error.
func dnsName(t *app.Target, name string) (string, error) {
	return dnsNameOf(t, name, "--name")
}

// dnsNameOf is dnsName for a name given as arg: the --name flag, or the
// <name> of a positional record.
func dnsNameOf(t *app.Target, name, arg string) (string, error) {
	fqdn, err := platform.ZoneName(t.Domain, name)
	if err != nil {
		return "", usageErr("%s: %v", arg, err)
	}
	return fqdn, nil
}

// dnsFullName is the RecordPrompt.FullName of the neutral dns commands in
// the zone of t: a name read as dns ensure reads it (dnsNameOf).
func dnsFullName(t *app.Target) func(name, arg string) (string, error) {
	return func(name, arg string) (string, error) { return dnsNameOf(t, name, arg) }
}

// recordHelp is the "Arguments:" section of the commands that write a
// record.
var recordHelp = app.RecordArgsHelp("zone")

// recordTypesPointer says where the record types and their value forms are.
const recordTypesPointer = `Record types and the form of their values: "polyctl dns --help".`

// recordGrid renders records of platform p; Cloudflare gets a PROXIED
// column, which leaves the table when no record has a proxy setting.
func recordGrid(recs []platform.Record, p platform.ID) output.Grid {
	showProxied := p == platform.Cloudflare
	headers := []string{"NAME", "TYPE", "VALUE", "TTL"}
	if showProxied {
		headers = append(headers, "PROXIED")
	}
	headers = append(headers, "ID")
	g := output.Grid{Headers: headers, Empty: "no records", Optional: []string{"PROXIED"}, Wide: []string{"ID"}}
	for _, r := range recs {
		row := []string{r.Name, r.Type, r.Shown(), platform.TTLLabel(p, r)}
		if showProxied {
			row = append(row, output.Str(r.Proxied))
		}
		row = append(row, r.ID)
		g.Rows = append(g.Rows, row)
	}
	return g
}

func newDNSListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <domain>",
		Short: "List the DNS records of a domain",
		Long: `List the DNS records of the zone that serves <domain>, sorted by name
and type. <domain> is the zone itself or any name in it.

The records come from the local inventory while it is fresh; --refresh
reads them from the platform again. A line on stderr names the account
that was used.

Details: docs/commands.md#dns`,
		Example: `  polyctl dns list example.com

  # only the A records of www
  polyctl dns list example.com --name www --type A

  # read from the platform again, as JSON
  polyctl dns list example.com --refresh -o json`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := domainArgs(cmd, rt, args, app.DomainPick{Title: "Zone", Kinds: zoneKinds})
			if err != nil {
				return err
			}
			t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResZone)
			if err != nil {
				return err
			}
			recs, cached, err := rt.ZoneRecords(cmd.Context(), t)
			if err != nil {
				return err
			}
			if name != "" {
				fqdn, err := dnsName(t, name)
				if err != nil {
					return err
				}
				recs = app.MatchRecords(recs, fqdn, typ, "")
			} else if typ != "" {
				var f []platform.Record
				for _, r := range recs {
					if strings.EqualFold(r.Type, typ) {
						f = append(f, r)
					}
				}
				recs = f
			}
			sort.SliceStable(recs, func(i, j int) bool {
				if recs[i].Name != recs[j].Name {
					return recs[i].Name < recs[j].Name
				}
				return recs[i].Type < recs[j].Type
			})
			rt.Infof("zone %s %s%s", t.Domain, t.Via(), output.CacheNote(cached))
			rt.NoteUnserved(cmd.Context(), t)
			return rt.Render(dnsResult{Target: t, Cached: cached, Records: recs}, func() output.Grid {
				return recordGrid(recs, t.Platform)
			})
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only list records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only list records of this name: www, @ for the apex, or a full name")
	rt.EmptyAnswer(cmd, func([]string) any { return dnsResult{} })
	return cmd
}

// newDNSAddCmd is `dns add`: always create one more record.
func newDNSAddCmd(rt *app.Runtime) *cobra.Command {
	var ttl, priority int
	var proxied bool
	cmd := &cobra.Command{
		Use:   "add <domain> <name> <type> <value>",
		Short: "Add one DNS record and keep the ones the name already has",
		Long: `Add one record to the zone that serves <domain>. The records the name
already has are kept: this is how you build round-robin A records,
several TXT or MX records, or records of several types on one name.

To change the record of a name, use "polyctl dns ensure". A record that
cannot share the name with the others (a CNAME beside other records)
is refused, and one the name already has is not written again.

` + recordHelp + `

` + recordTypesPointer + `

` + app.RecordAskHelp("domain") + `

Details: docs/commands.md#dns-add`,
		Example: `  # one more A record for www
  polyctl dns add example.com www A 203.0.113.11

  # a TXT record at the apex; quote a value that contains spaces
  polyctl dns add example.com @ TXT "v=spf1 include:_spf.example.net ~all"

  # an MX record with its priority
  polyctl dns add example.com @ MX "10 mail.example.com"`,
		Args:              app.ProxiedRecordArgs(app.RecordArgsOrInteractive(rt, 1, 1), 1),
		ValidArgsFunction: app.CompleteDomainRecordArgs(rt, completeDomains(rt)),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>) or, in the
			// former form, given with --name, --type and --value. The
			// interactive flow asks for what is missing: the zone, then the
			// name, the type and the value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: 1, Creates: true})
			if err != nil {
				return err
			}
			args, err = domainArgs(cmd, rt, args[:min(len(args), 1)], app.DomainPick{Title: "Zone", Kinds: zoneKinds, Required: true})
			if err != nil {
				return err
			}
			t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResZone)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// The type is one the platform of the zone writes: checked as
			// soon as the platform is known, before the zone is read.
			if in.Complete() {
				if _, err := in.Check(cmd, t.Platform); err != nil {
					return err
				}
			} else if err := in.CheckType(t.Platform); err != nil {
				return err
			}
			if err := platform.CheckTTL(t.Platform, ttl); err != nil {
				return err
			}
			if proxied && t.Platform != platform.Cloudflare {
				return usageErr("--proxied is for a zone on Cloudflare; %s is served by %s, which has no proxy", t.Domain, t)
			}
			// A <domain> below its zone names the record (the former form
			// `dns add www.example.com --type A --value ...`). The zone itself
			// names none: the interactive flow asks, and the former form
			// without --name keeps writing to the apex.
			fqdn := platform.NormalizeDomain(args[0])
			if in.Name != "" {
				if fqdn, err = dnsNameOf(t, in.Name, in.NameArg); err != nil {
					return err
				}
			} else if fqdn != platform.NormalizeDomain(t.Domain) {
				in.Name = fqdn
			}
			// The zone is read once: before anything is asked, and in any
			// case before anything is written, so a zone that cannot be read
			// fails the command (and its --dry-run) before the write.
			var dns platform.DNSService
			var existing []platform.Record
			read := false
			zoneRecords := func() ([]platform.Record, error) {
				if read {
					return existing, nil
				}
				if dns, err = rt.OpenDNS(cmd.Context(), t); err != nil {
					return nil, err
				}
				if existing, err = dns.ListRecords(cmd.Context(), t.ResourceID); err != nil {
					return nil, err
				}
				read = true
				return existing, nil
			}
			// CompleteRecord checks a name and type both known together
			// before it reads the zone (the apex for the former form without
			// --name), and the ones it asks for as they are given.
			asked := in.Name == ""
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: t.Platform, Zone: t.Domain, FullName: dnsFullName(t), Existing: zoneRecords}); err != nil {
				return err
			}
			if _, err := zoneRecords(); err != nil {
				return err
			}
			if asked && in.Name != "" {
				if fqdn, err = dnsNameOf(t, in.Name, in.NameArg); err != nil {
					return err
				}
			}
			checked, err := in.Check(cmd, t.Platform)
			if err != nil {
				return err
			}
			v := checked[0]
			if err := platform.CheckSelfTarget(fqdn, v.Type, v.Value); err != nil {
				return err
			}
			if note := platform.SingleLabelNote(t.Domain, v.Type, v.Value); note != "" {
				rt.Infof("warning: %s", note)
			}
			if err := addConflict(t, existing, fqdn, v.Type); err != nil {
				return err
			}
			rec := platform.Record{ZoneID: t.ResourceID, Name: fqdn, Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
			if cmd.Flags().Changed("proxied") {
				b := proxied
				rec.Proxied = &b
			}
			if have, ok := platform.SameRecord(existing, rec); ok {
				if err := rt.RecordExists(cmd.Context(), t.ReportTarget(), have, rec); err != nil || rt.DryRun() {
					return err
				}
				return rt.Render(dnsResult{Target: t, Records: []platform.Record{have}}, func() output.Grid {
					return recordGrid([]platform.Record{have}, t.Platform)
				})
			}
			change := platform.Change{Resource: app.RecordResource(fqdn, rec.Type), Action: platform.Created, Detail: rec.Value}
			if done, err := rt.WouldWrite(t.ReportTarget(), change); done || err != nil {
				return err
			}
			out, err := dns.CreateRecord(cmd.Context(), t.ResourceID, rec)
			if err != nil {
				return err
			}
			rememberRecord(cmd.Context(), rt, t, "", *out)
			rt.Infof("created %s %s -> %s %s", out.Name, out.Type, out.Shown(), t.Via())
			rt.NoteUnserved(cmd.Context(), t)
			return rt.Render(dnsResult{Target: t, Records: []platform.Record{*out}}, func() output.Grid {
				return recordGrid([]platform.Record{*out}, t.Platform)
			})
		},
	}
	app.FormerRecordFlags(cmd, false)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the record; without it, or with 0, the platform default applies")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	cmd.Flags().BoolVar(&proxied, "proxied", false, "Cloudflare: proxy the record (--proxied=false: do not); without it, Cloudflare's default")
	return cmd
}

// addConflict refuses a record of type typ for fqdn when the zone already
// holds a record of that name it cannot share the name with (a CNAME beside
// other records, ...: platform.RecordTypesConflict), or a CNAME when it adds
// another one. The error names dns ensure, which puts the new record in the
// place of the one the name holds; it does not do that for several, which
// have to be deleted first.
func addConflict(t *app.Target, existing []platform.Record, fqdn, typ string) error {
	held := app.MatchRecords(existing, fqdn, "", "")
	for _, r := range held {
		other := strings.ToUpper(r.Type)
		if platform.OnePerName(typ) && other == typ {
			return fmt.Errorf("%s already has a %s record, and a name has at most one; change it with `polyctl dns ensure`", fqdn, typ)
		}
		if platform.RecordTypesConflict(t.Platform, fqdn == platform.NormalizeDomain(t.Domain), typ, other) {
			way := "remove it first with `polyctl dns delete`"
			if len(held) == 1 {
				way = "`polyctl dns ensure` replaces it"
			}
			return fmt.Errorf("%s already has %s %s record, which %s %s record cannot share its name with on %s; %s", fqdn, platform.TypeArticle(other), other, platform.TypeArticle(typ), typ, t.Platform, way)
		}
	}
	return nil
}

// dnsDeleteForm is the form of dns delete: the record by name or --id, with
// the former --name, --type and --value, or --all in place of a record.
var dnsDeleteForm = app.RecordTargetForm{FormerFlags: []string{"name", "type", "value"}, FormerApex: true, Instead: []string{"all"}}

func newDNSDeleteCmd(rt *app.Runtime) *cobra.Command {
	var types []string
	var name, value, id string
	var all, keepBound bool
	cmd := &cobra.Command{
		Use:   "delete <domain> [<name> [<type> [<value>]]]",
		Short: "Delete the DNS records of a name, or every record with --all",
		Long: `Delete the records of <name> in the zone that serves <domain>, the one
record of --id, or every record of the zone with --all.

` + dnsDeleteForm.Help("zone", "polyctl dns list") + `

` + app.RecordDeleteHelp("domain") + `

With --all:
  Every record of the zone is deleted, or only the types of --type,
  after a summary and a confirmation (--yes in scripts). The SOA and
  the NS records of the apex stay. A record that another service owns
  (an R2 custom domain on Cloudflare) is unbound there, unless you
  pass --keep-bound.

Details: docs/commands.md#dns-delete`,
		Example: `  # every record of www, when they all have one type
  polyctl dns delete example.com www

  # the A records of www; several are confirmed first
  polyctl dns delete example.com www A

  # only the record with this value
  polyctl dns delete example.com www A 203.0.113.10

  # one record by the id that dns list shows
  polyctl dns delete example.com --id 372e67954025e0ba6aaa6d586b9e0b59

  # show what deleting every TXT record of the zone would do
  polyctl dns delete example.com --all --type TXT --dry-run`,
		Args:              dnsDeleteForm.ArgsOrInteractive(rt),
		ValidArgsFunction: dnsDeleteForm.Complete(rt, completeDomains(rt), ""),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> [<type> [<value>]]) or, in
			// the former form, given with --name, --type and --value.
			target, err := dnsDeleteForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			args, err = domainArgs(cmd, rt, args[:min(len(args), 1)], app.DomainPick{Title: "Zone", Kinds: zoneKinds})
			if err != nil {
				return err
			}
			if all {
				if name != "" || value != "" || id != "" {
					return usageErr("--all deletes every record of the zone; it cannot be combined with --name, --value or --id")
				}
				return runDNSDeleteAll(cmd.Context(), rt, args[0], types, keepBound)
			}
			if keepBound {
				return usageErr("--keep-bound only applies with --all")
			}
			t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResZone)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// A name outside the zone is refused before the zone is read.
			if target != nil && target.Name != "" {
				nameArg := "<name>"
				if target.TypeArg == "--type" {
					nameArg = "--name"
					if strings.TrimSpace(name) == "" {
						// The former form without --name, or with an empty
						// one: the records of <domain> itself.
						target.Name = platform.NormalizeDomain(args[0])
					}
				}
				if _, err := dnsNameOf(t, target.Name, nameArg); err != nil {
					return err
				}
			}
			dns, err := rt.OpenDNS(cmd.Context(), t)
			if err != nil {
				return err
			}
			existing, err := dns.ListRecords(cmd.Context(), t.ResourceID)
			if err != nil {
				return err
			}
			zone := platform.Zone{ID: t.ResourceID, Name: t.Domain}
			// Without a name the interactive flow lists the records of the
			// zone to tick (of --value when only that is given). A name
			// selects its records; without a type that is every record of
			// the name when they have one type.
			sel := target.Select(app.RecordSelect{Zone: t.Domain, Records: existing, ID: id, Verb: "Delete"})
			if matcher, ok := dns.(platform.RecordIDMatcher); ok {
				sel.IDMatches = matcher.RecordIDMatches
			}
			sel.Offer, sel.Mark = app.DeletableRecords(dns, zone)
			chosen, err := rt.SelectRecords(sel)
			if err != nil {
				return err
			}
			matches := chosen.Records
			del := app.RecordsDelete{Target: t.ReportTarget(), Zone: zone, DNS: dns, Records: matches, Exact: sel.Exact(chosen),
				Grid: func(recs []platform.Record) output.Grid { return recordGrid(recs, t.Platform) }}
			if done, err := rt.DeleteRecords(cmd.Context(), del); !done || err != nil {
				return err
			}
			return rt.Render(dnsResult{Target: t, Records: matches}, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringArrayVar(&types, "type", nil, "with --all, only delete records of these types (repeatable or comma-separated)")
	app.FlagValue(cmd.Flags(), "type", "types")
	cmd.Flags().StringVar(&name, "name", "", "former form of <name>; default: <domain> itself")
	cmd.Flags().StringVar(&value, "value", "", "former form of <value>")
	// --type stays in the help: --all reads it.
	app.HideFormerRecordFlags(cmd, "name", "value")
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id, as dns list shows it")
	cmd.Flags().BoolVar(&all, "all", false, "delete every record of the zone, except its SOA and apex NS records")
	cmd.Flags().BoolVar(&keepBound, "keep-bound", false, "with --all, leave the records another service owns (R2 custom domains) alone")
	return cmd
}

// runDNSDeleteAll is `dns delete <domain> --all`: empty the zone, or
// remove every record of the given types from it.
func runDNSDeleteAll(ctx context.Context, rt *app.Runtime, domain string, rawTypes []string, keepBound bool) error {
	types, err := platform.ParseRecordTypes(rawTypes)
	if err != nil {
		return usageErr("%v", strings.TrimPrefix(err.Error(), platform.ErrInvalidInput.Error()+": "))
	}
	dryRun := rt.DryRun()
	// Refused before anything is read: the non-interactive flow cannot
	// confirm, and this is no command to run unconfirmed.
	if !dryRun && !rt.Flags.Yes && !rt.Interactive() {
		return usageErr("dns delete --all needs --yes in the non-interactive flow (nothing was deleted)")
	}
	if rt.Flags.Offline {
		return fmt.Errorf("%w: dns delete --all reads the zone live", app.ErrOffline)
	}
	t, err := rt.ResolveDomain(ctx, domain, platform.ResZone)
	if err != nil {
		return err
	}
	dns, err := rt.OpenDNS(ctx, t)
	if err != nil {
		return err
	}
	recs, err := dns.ListRecords(ctx, t.ResourceID)
	if err != nil {
		return err
	}
	var plan *platform.DeleteAllPlan
	var gone []platform.Record
	plan = platform.PlanDNSDeleteAll(platform.DNSDeleteAll{
		Platform:  t.Platform,
		Zone:      platform.Zone{ID: t.ResourceID, Name: t.Domain},
		Records:   recs,
		Types:     types,
		KeepBound: keepBound,
		DNS:       dns,
		Removed: func(ctx context.Context, id string) {
			forgetRecord(ctx, rt, t, id)
			// A record that was unbound from another service comes back by
			// binding it there again, not by writing it.
			if i := slices.IndexFunc(plan.Items, func(it platform.DeleteAllItem) bool {
				return it.Record.ID == id && it.Disposition == platform.DispNormal
			}); i >= 0 {
				gone = append(gone, plan.Items[i].Record)
			}
		},
	})
	rt.Infof("zone %s %s", t.Domain, t.Via())
	n := plan.Deletes()
	if n == 0 {
		if noID := countDisposition(plan.Items, platform.DispNoID); noID > 0 {
			rt.Infof("nothing can be deleted: %d record(s) have no id", noID)
		} else {
			rt.Infof("no records to clean up")
		}
	} else if !dryRun && !rt.Flags.Yes {
		printDeleteAllSummary(rt, t.Domain, plan.Items, n)
		ok, err := rt.Confirm(ctx, fmt.Sprintf("delete %d records in zone %s", n, t.Domain), false)
		if err != nil {
			return err
		}
		if !ok {
			return app.NoRecordDeleted("")
		}
	}
	changes, runErr := plan.Run(ctx, dryRun)
	sum := platform.Summarize(changes)
	rep := platform.Report{Target: t.ReportTarget(), DryRun: dryRun, Changes: changes, Summary: &sum}
	if err := rt.RenderReport(rep); err != nil && runErr == nil {
		runErr = err
	}
	prefix := ""
	if dryRun {
		prefix = "dry run: would have "
	}
	if n > 0 || sum.Failed > 0 {
		rt.Infof("%sdeleted %d, kept %d, failed %d", prefix, sum.Deleted, sum.Skipped, sum.Failed)
	}
	rt.NoteRestore(t.ReportTarget(), t.Domain, gone)
	var partial *platform.PartialError
	if runErr != nil && !errors.As(runErr, &partial) {
		return runErr
	}
	if dryRun {
		return nil
	}
	return platform.FailedChanges(changes)
}

// countDisposition counts the items of the given disposition.
func countDisposition(items []platform.DeleteAllItem, d platform.Disposition) int {
	n := 0
	for _, it := range items {
		if it.Disposition == d {
			n++
		}
	}
	return n
}

// printDeleteAllSummary shows on stderr what dns delete --all is about to
// do, before its confirmation. The place of the zone has been said.
func printDeleteAllSummary(rt *app.Runtime, zone string, items []platform.DeleteAllItem, n int) {
	pick := func(d ...platform.Disposition) []platform.DeleteAllItem {
		var out []platform.DeleteAllItem
		for _, it := range items {
			for _, x := range d {
				if it.Disposition == x {
					out = append(out, it)
				}
			}
		}
		return out
	}
	deleting := pick(platform.DispNormal, platform.DispBound)
	rt.Infof("about to delete %d DNS records of %s:", n, zone)
	rt.Infof("  %s", platform.TypeCounts(deleting, func(typ string) string {
		bound := 0
		for _, it := range deleting {
			if it.Disposition == platform.DispBound && strings.EqualFold(it.Record.Type, typ) {
				bound++
			}
		}
		if bound == 0 {
			return ""
		}
		return fmt.Sprintf("%d of them unbound from their owner first, which removes them", bound)
	}))
	if sys := pick(platform.DispSystem); len(sys) > 0 {
		rt.Infof("kept (system records): %s", platform.TypeCounts(sys, nil))
	}
	if kept := pick(platform.DispKept); len(kept) > 0 {
		rt.Infof("kept (--keep-bound): %s", platform.TypeCounts(kept, nil))
	}
	if noID := pick(platform.DispNoID); len(noID) > 0 {
		rt.Infof("cannot be deleted (no id): %s", platform.TypeCounts(noID, nil))
	}
}

// newDNSEnsureCmd is `dns ensure`: converge a set of records of one zone.
func newDNSEnsureCmd(rt *app.Runtime) *cobra.Command {
	var records []string
	var file, ttl string
	var priority int
	var prune, proxied bool
	cmd := &cobra.Command{
		Use:   "ensure <domain> [<name> <type> <value>...]",
		Short: "Set the DNS record of a name: create, update or replace it",
		Long: `Bring DNS records to the state you give, in the zone that serves
<domain>. A missing record is created, one that differs is updated and
one that is as you want it is left alone, so the command can be run
again and again.

ensure is for a name with one record, or with several values of one
type (MX, TXT). To put a record beside the ones a name already has, use
"polyctl dns add".

` + recordHelp + `

Several values are the records of that name and type: each one that is
missing is created.

` + recordTypesPointer + `

More records:
  --record  name:type:value[:ttl[:proxied]], repeatable
  --file    a YAML file: under "records:", a list of entries with name,
            type and value and, when needed, ttl, proxied, priority (MX)
  Both combine with the arguments. --ttl, --priority and --proxied
  apply to the record given as arguments only.

What it changes, for each name you give:
  - No record: yours is created.
  - One record of the type: updated in place when it differs. Its TTL
    and proxied setting stay unless you give them.
  - One record of another type: replaced, which deletes it and creates
    yours, after a confirmation. The command that writes the old one
    again is printed.
  - Several records of other types: on a terminal you choose to replace
    them, to add yours beside them, or to cancel.
  - Several records of the type: fine when one of them has the value.
    Otherwise on a terminal you choose to add yours beside them, to
    keep yours alone, or to cancel. --prune-duplicates keeps yours
    alone without asking.
  Records of other names are never touched, nor are the SOA and NS
  records of the zone apex.

On a terminal:
` + app.RecordAskTerminalHelp("domain") + `
  - Without arguments, --record and --file, one record is asked for,
    with values until you leave one empty.

In scripts:
  - Nothing is asked: pass a whole record, --record or --file.
  - Replacing a record of another type needs --yes (exit code 2
    without it).
  - Exit code 5: the name has several records and none is the one you
    give. Use dns add to put yours beside them, or dns delete first.

Details: docs/commands.md#dns-ensure`,
		Example: `  # the record of a name: created, or updated when it differs
  polyctl dns ensure example.com www A 203.0.113.10

  # several values of one type
  polyctl dns ensure example.com @ MX "10 mx1.example.net" "20 mx2.example.net"

  # replace the A record of www with a CNAME, without the question
  polyctl dns ensure example.com www CNAME target.example.net --yes

  # several records at once, the second with a TTL
  polyctl dns ensure example.com -r www:A:203.0.113.10 -r api:A:203.0.113.20:300

  # show what a file of records would change
  polyctl dns ensure example.com -f records.yaml --dry-run`,
		Args:              app.ProxiedRecordArgs(app.RecordArgsOrInteractive(rt, 1, -1), -1),
		ValidArgsFunction: app.CompleteDomainRecordArgs(rt, completeDomains(rt)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var specs []platform.RecordSpec
			// The positional record; --record and --file are the other
			// ways to name records. With none of the three the interactive
			// flow asks for one record, and so it does for the rest of a
			// positional record that stops early.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: -1, Optional: true})
			if err != nil {
				return err
			}
			ask := in.Given() || (len(records) == 0 && file == "")
			if !ask {
				for _, f := range []string{"ttl", "priority", "proxied"} {
					if cmd.Flags().Changed(f) {
						return usageErr("--%s applies to a positional record: %s", f, in.Usage())
					}
				}
			} else if !in.Given() && !rt.Interactive() {
				return usageErr("a record, --record or --file is required: %s", in.Usage())
			}
			args, err = domainArgs(cmd, rt, args[:min(len(args), 1)], app.DomainPick{Title: "Zone", Kinds: zoneKinds, Required: true})
			if err != nil {
				return err
			}
			for _, r := range records {
				s, err := platform.ParseRecordSpec(r)
				if err != nil {
					return err
				}
				specs = append(specs, s)
			}
			if file != "" {
				f, err := os.Open(file)
				if err != nil {
					return usageErr("records file: %v", err)
				}
				fs, err := platform.ParseRecordFile(f)
				_ = f.Close()
				if err != nil {
					return err
				}
				specs = append(specs, fs...)
			}
			if rt.Flags.Offline {
				return fmt.Errorf("%w: dns ensure reads the zone live", app.ErrOffline)
			}
			t, err := rt.ResolveDomain(ctx, args[0], platform.ResZone)
			if err != nil {
				return err
			}
			// A type given is one the platform writes: checked before the
			// zone is read and the value asked. CompleteRecord then works
			// out a name given and checks it with the type, before it reads
			// the zone too.
			if err := in.CheckType(t.Platform); err != nil {
				return err
			}
			var prox *bool
			if cmd.Flags().Changed("proxied") {
				prox = &proxied
			}
			checkName := func(fqdn, typ string) error {
				return platform.CheckEnsureName(t.Platform, t.Domain, fqdn, typ, prox)
			}
			// The zone is read once: for the questions, when there are
			// any, and for the plan.
			var dns platform.DNSService
			var existing []platform.Record
			read := false
			zoneRecords := func() ([]platform.Record, error) {
				if read {
					return existing, nil
				}
				if dns, err = rt.OpenDNS(ctx, t); err != nil {
					return nil, err
				}
				if existing, err = dns.ListRecords(ctx, t.ResourceID); err != nil {
					return nil, err
				}
				read = true
				return existing, nil
			}
			if ask {
				if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: t.Platform, Zone: t.Domain, Replaces: true, Existing: zoneRecords, CheckName: checkName, FullName: dnsFullName(t)}); err != nil {
					return err
				}
				pos, err := positionalSpecs(cmd, in, ttl, priority, proxied)
				if err != nil {
					return err
				}
				specs = append(pos, specs...)
			}
			desired, err := platform.NormalizeRecordSpecs(t.Domain, t.Platform, specs, platform.WritableRecordTypes(t.Platform), rt.Infof)
			if err != nil {
				return err
			}
			if len(desired) == 0 {
				rt.Infof("note: the records file lists no records")
			}
			if _, err := zoneRecords(); err != nil {
				return err
			}
			// Before the questions, so that they are about a named place.
			rt.Infof("zone %s %s", t.Domain, t.Via())
			rt.NoteUnserved(ctx, t)
			// The names that hold records of other types are settled, and
			// the replacements confirmed, before anything is written.
			repl := &ensureReplace{rt: rt, t: t}
			var removed []platform.Record
			var updated []app.UpdatedRecord
			// only reports whether r is, and stays, the one record of its
			// name and type: dns ensure with one value then changes it back.
			only := func(r platform.Record) bool {
				n := len(app.MatchRecords(existing, platform.NormalizeDomain(r.Name), r.Type, ""))
				for _, d := range desired {
					if d.FQDN == platform.NormalizeDomain(r.Name) && strings.EqualFold(d.Type, r.Type) {
						n++
					}
				}
				return n == 2
			}
			plan, err := platform.PlanDNSEnsure(platform.DNSEnsure{
				Platform:        t.Platform,
				Zone:            t.Domain,
				ZoneID:          t.ResourceID,
				Existing:        existing,
				Desired:         desired,
				PruneDuplicates: prune,
				Decide:          repl.decide,
				DecideSeveral:   repl.several,
				Restore:         func(r platform.Record) string { return app.RestoreCommand(t.ReportTarget(), t.Domain, r) },
				DNS:             dns,
				Written: func(ctx context.Context, oldID string, r platform.Record) {
					rememberRecord(ctx, rt, t, oldID, r)
					for _, was := range existing {
						if oldID != "" && was.ID == oldID && only(was) {
							updated = append(updated, app.UpdatedRecord{Was: was, Now: r})
						}
					}
				},
				Removed: func(ctx context.Context, id string) {
					forgetRecord(ctx, rt, t, id)
					for _, r := range existing {
						if r.ID == id {
							removed = append(removed, r)
						}
					}
				},
			})
			if err != nil {
				return err
			}
			if err := repl.confirm(ctx); err != nil {
				return err
			}
			if err := rt.Ensure(ctx, "dns.ensure", t.ReportTarget(), plan); err != nil {
				return err
			}
			rt.NoteRestore(t.ReportTarget(), t.Domain, removed)
			rt.NoteRevert(t.ReportTarget(), t.Domain, updated)
			return nil
		},
	}
	cmd.Flags().StringArrayVarP(&records, "record", "r", nil, "record to ensure, as name:type:value[:ttl[:proxied]] (repeatable)")
	app.FlagValue(cmd.Flags(), "record", "name:type:value")
	cmd.Flags().StringVarP(&file, "file", "f", "", "YAML file of records to ensure; combines with --record and the arguments")
	cmd.Flags().BoolVar(&prune, "prune-duplicates", false, "when a name has several records of the type, keep one and delete the others")
	cmd.Flags().StringVar(&ttl, "ttl", "", "TTL of the records; without it an existing record keeps its TTL")
	app.FlagValue(cmd.Flags(), "ttl", "seconds|auto")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	cmd.Flags().BoolVar(&proxied, "proxied", false, "Cloudflare: proxy the record (--proxied=false: do not); without it, the setting stays")
	return cmd
}

// positionalSpecs turns the positional record of dns ensure into record
// specs, one per value, each with the --ttl, --priority and --proxied given.
func positionalSpecs(cmd *cobra.Command, rec *app.RecordInput, ttl string, priority int, proxied bool) ([]platform.RecordSpec, error) {
	base := platform.RecordSpec{Name: rec.Name, Type: rec.Type}
	if cmd.Flags().Changed("ttl") {
		switch t := strings.ToLower(strings.TrimSpace(ttl)); t {
		case "auto":
			base.TTLAuto = true
		default:
			n, err := strconv.Atoi(t)
			if err != nil || n < 0 {
				return nil, usageErr("--ttl %q is not a number of seconds or auto", ttl)
			}
			base.TTL = &n
		}
	}
	if cmd.Flags().Changed("priority") {
		p := priority
		base.Priority = &p
	}
	if cmd.Flags().Changed("proxied") {
		b := proxied
		base.Proxied = &b
	}
	specs := make([]platform.RecordSpec, 0, len(rec.Values))
	for _, v := range rec.Values {
		s := base
		s.Value = v
		specs = append(specs, s)
	}
	return specs, nil
}

// rememberRecord upserts a written record into the inventory. Platforms
// whose record ids encode the value (Route 53, Cloud DNS, GoDaddy,
// Spaceship) hand back a new id after an update, so the row under the old
// id goes.
func rememberRecord(ctx context.Context, rt *app.Runtime, t *app.Target, oldID string, r platform.Record) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, err := rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: t.Platform, Profile: t.Profile, Type: platform.ResDNSRecord}
	if oldID != "" && r.ID != oldID {
		if err := db.Delete(ctx, set, platform.ResDNSRecord, oldID); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
	if err := db.Upsert(ctx, set, app.RecordResources(t.ResourceID, t.Domain, []platform.Record{r})[0], cfg.TTLFor(platform.ResDNSRecord)); err != nil {
		rt.Verbosef("inventory: %v", err)
	}
}

// forgetRecord removes a deleted record from the inventory.
func forgetRecord(ctx context.Context, rt *app.Runtime, t *app.Target, id string) {
	if db, err := rt.DB(); err == nil {
		if err := db.Delete(ctx, inventory.Set{Platform: t.Platform, Profile: t.Profile}, platform.ResDNSRecord, id); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
}
