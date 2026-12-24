package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newDomainCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Inspect domains and set their nameservers on any platform",
		Long: `Look up the domains of your accounts and manage their nameservers at
the registrar. polyctl finds the account that holds a domain in the
local inventory; --profile and --platform choose when several do.

Start here:
  polyctl domain list                  list the domains and zones you have
  polyctl domain info example.com      show its registration and DNS zone
  polyctl domain ns check example.com  check that its delegation is right

Details: docs/commands.md#domains`,
	}
	addRouteFlags(rt, cmd)
	ns := &cobra.Command{
		Use:   "ns",
		Short: "Read, set and check the nameservers of a domain",
		Long: `Read and set the nameservers of a domain at its registrar, and check
that the delegation points at the zone that should serve it.

Details: docs/commands.md#domains`,
	}
	ns.AddCommand(newDomainNSSetCmd(rt), newDomainNSGetCmd(rt), newDomainNSCheckCmd(rt))
	cmd.AddCommand(newDomainInfoCmd(rt), ns, newDomainWhichCmd(rt), newDomainIndexCmd(rt), newDomainListCmd(rt))
	return cmd
}

type domainInfo struct {
	Domain    string           `json:"domain" yaml:"domain"`
	Registrar *app.Target      `json:"registrar,omitempty" yaml:"registrar,omitempty"`
	Details   *platform.Domain `json:"details,omitempty" yaml:"details,omitempty"`
	Zone      *app.Target      `json:"zone,omitempty" yaml:"zone,omitempty"`
	ZoneInfo  *platform.Zone   `json:"zone_info,omitempty" yaml:"zone_info,omitempty"`
	Cached    bool             `json:"cached" yaml:"cached"`
}

// loadDomain returns the registrar view of a domain from cache or remote.
func loadDomain(cmd *cobra.Command, rt *app.Runtime, t *app.Target) (*platform.Domain, bool, error) {
	set := inventory.Set{Platform: t.Platform, Profile: t.Profile, Type: platform.ResDomain}
	need, err := rt.NeedsRefresh(cmd.Context(), set)
	if err != nil {
		return nil, false, err
	}
	if need {
		reg, err := rt.OpenRegistrar(cmd.Context(), t)
		if err != nil {
			return nil, false, err
		}
		d, err := reg.GetDomain(cmd.Context(), t.Domain)
		if err != nil {
			return nil, false, err
		}
		if db, err := rt.DB(); err == nil {
			cfg, _ := rt.Config()
			_ = db.Upsert(cmd.Context(), set, app.DomainResources([]platform.Domain{*d})[0], cfg.TTLFor(platform.ResDomain))
		}
		return d, false, nil
	}
	db, err := rt.DB()
	if err != nil {
		return nil, false, err
	}
	r, err := db.Get(cmd.Context(), set, platform.ResDomain, t.ResourceID)
	if err != nil {
		return nil, false, err
	}
	var d platform.Domain
	if err := r.Decode(&d); err != nil {
		return nil, false, err
	}
	return &d, true, nil
}

func newDomainInfoCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:     "info <domain>",
		Aliases: []string{"get"}, // the verb of every platform tree
		Short:   "Show the registration and the DNS zone of a domain",
		Long: `Show what the registrar knows about <domain> (status, expiry,
auto-renewal, lock, privacy, nameservers) and the DNS zone that serves
it, with the nameservers of the zone.

A part that none of your accounts holds is left out, with a note on
stderr: a domain registered elsewhere shows its zone only.

Details: docs/commands.md#domains`,
		Example: `  polyctl domain info example.com

  # read the registration from the registrar again
  polyctl domain info example.com --refresh`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := domainArgs(cmd, rt, args, app.DomainPick{})
			if err != nil {
				return err
			}
			info := domainInfo{Domain: platform.NormalizeDomain(args[0]), Cached: true}
			if rt.Flags.Profile != "" || rt.Flags.Platform != "" {
				// A selection that names no account is reported as such
				// and not as a domain missing from the index.
				names, err := rt.DomainAccounts()
				if err != nil {
					return err
				}
				if len(names) == 0 {
					return platform.Unanswered(fmt.Errorf("%w: no domain-capable account matches --profile / --platform", platform.ErrNotFound))
				}
			}
			if err := rt.NeedAccount(); err != nil {
				return err
			}
			var errs []error
			if t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResDomain); err == nil {
				info.Registrar = t
				d, cached, err := loadDomain(cmd, rt, t)
				if err != nil {
					errs = append(errs, fmt.Errorf("registrar: %w", err))
				} else {
					info.Details = d
					info.Cached = info.Cached && cached
				}
			} else {
				errs = append(errs, fmt.Errorf("registrar: %w", err))
			}
			if t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResZone); err == nil {
				info.Zone = t
				if db, err := rt.DB(); err == nil {
					if r, err := db.Get(cmd.Context(), inventory.Set{Platform: t.Platform, Profile: t.Profile}, platform.ResZone, t.ResourceID); err == nil {
						var z platform.Zone
						if r.Decode(&z) == nil {
							info.ZoneInfo = &z
						}
					}
				}
			} else {
				errs = append(errs, fmt.Errorf("zone: %w", err))
			}
			if info.Registrar == nil && info.Zone == nil {
				// Keep the original error chain so ambiguity, missing
				// authorization and offline misses keep their exit codes;
				// only a plain double miss collapses into one message.
				if err := missFailure(errs); err != nil {
					return err
				}
				for _, e := range errs {
					rt.Verbosef("%v", e)
				}
				return fmt.Errorf("%w: %q is neither a registered domain nor a DNS zone in any profile; run `polyctl domain index` or retry with --refresh%s", app.ErrDomainUnknown, info.Domain, rt.MissHint(cmd.Context(), info.Domain))
			}
			accounts := "your accounts"
			if rt.Flags.Profile != "" || rt.Flags.Platform != "" {
				accounts = "the selected accounts"
			}
			for _, e := range errs {
				switch {
				case !app.IsNone(e) && !errors.Is(e, app.ErrNoAccount):
					rt.Infof("note: %s", e.Error())
				case info.Registrar == nil:
					rt.Infof("note: none of %s holds the registration of %s", accounts, info.Domain)
				default:
					rt.Infof("note: none of %s hosts a DNS zone of %s", accounts, info.Domain)
				}
			}
			rt.NoteUnserved(cmd.Context(), info.Zone)
			return rt.Render(info, func() output.Grid {
				pairs := []string{"DOMAIN", info.Domain}
				if info.Registrar != nil {
					pairs = append(pairs, "REGISTRAR", info.Registrar.String())
				}
				if d := info.Details; d != nil {
					pairs = append(pairs,
						"STATUS", d.Status,
						"EXPIRES", app.Expiry(d.ExpiresAt),
						"AUTO-RENEW", output.Str(d.AutoRenew),
						"LOCKED", output.Str(d.Locked),
						"PRIVACY", output.Str(d.Privacy),
						"NAMESERVERS", strings.Join(d.Nameservers, " "))
				}
				if info.Zone != nil {
					pairs = append(pairs, "DNS ZONE", fmt.Sprintf("%s %s (id %s)", info.Zone.Domain, info.Zone.Via(), info.Zone.ResourceID))
					if z := info.ZoneInfo; z != nil && len(z.Nameservers) > 0 {
						pairs = append(pairs, "ZONE NS", strings.Join(z.Nameservers, " "))
					}
				}
				if info.Cached {
					set := inventory.Set{Type: platform.ResDomain}
					if t := info.Registrar; t != nil {
						set.Platform, set.Profile = t.Platform, t.Profile
					} else {
						set = inventory.Set{Platform: info.Zone.Platform, Profile: info.Zone.Profile, Type: platform.ResZone}
					}
					source := strings.Trim(rt.CacheNoteOf(cmd.Context(), set), " ()")
					if !rt.Flags.Refresh {
						source += " (use --refresh to re-fetch)"
					}
					pairs = append(pairs, "SOURCE", source)
				}
				return output.KV(pairs...)
			})
		},
	}
}

// missFailure takes the errors of looking a domain up as a registered domain
// and as a DNS zone, neither of which found it, and returns the ones that
// leave open whether it is there: nil when that is answered. A side no
// account is able to hold is a failure only when both are.
func missFailure(errs []error) error {
	failed := slices.DeleteFunc(slices.Clone(errs), func(e error) bool { return app.IsNone(e) || errors.Is(e, app.ErrNoAccount) })
	if len(failed) == 0 && !slices.ContainsFunc(errs, app.IsNone) {
		failed = errs
	}
	return errors.Join(failed...)
}

func newDomainNSGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers set at the registrar",
		Long: `Show the nameservers of <domain> as they are set at its registrar.
To compare them with the DNS zone and with what resolvers return, use
"polyctl domain ns check".

Details: docs/commands.md#domains`,
		Example:           `  polyctl domain ns get example.com`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := domainArgs(cmd, rt, args, app.DomainPick{Title: "Registered domain", Kinds: domainKinds})
			if err != nil {
				return err
			}
			t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResDomain)
			if err != nil {
				return err
			}
			d, cached, err := loadDomain(cmd, rt, t)
			if err != nil {
				return err
			}
			rt.Infof("%s %s%s", d.Name, t.Via(), rt.CacheNote(cached))
			return rt.Render(map[string]any{"domain": d.Name, "nameservers": d.Nameservers, "target": t}, func() output.Grid {
				g := output.Grid{Headers: []string{"NAMESERVER"}, Empty: "no nameservers"}
				for _, ns := range d.Nameservers {
					g.Rows = append(g.Rows, []string{ns})
				}
				return g
			})
		},
	}
}

func newDomainNSSetCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Set the nameservers of a domain at its registrar",
		Long: "Replace the nameservers of <domain> at its registrar with the ones given.\n" + app.NameserverHelp + "\n\n" +
			app.NameserverSetHelp + "\n\nDetails: docs/commands.md#domains",
		Example: `  polyctl domain ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl domain ns set example.com ns1.example.net,ns2.example.net --dry-run`,
		Args:              app.NameserverArgsOrInteractive(rt),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := domainArgs(cmd, rt, args, app.DomainPick{Title: "Registered domain", Kinds: domainKinds})
			if err != nil {
				return err
			}
			var ns []string
			if len(args) > 1 {
				if ns, err = app.Nameservers(args[1:]); err != nil {
					return err
				}
			}
			t, err := rt.ResolveDomain(cmd.Context(), args[0], platform.ResDomain)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				// Only the registrar says how many it takes.
				if ns, err = rt.PickNameservers(cmd.Context(), t.Platform, args[0]); err != nil {
					return err
				}
			}
			if err := platform.CheckNameservers(t.Platform, ns); err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			reg, err := rt.OpenRegistrar(cmd.Context(), t)
			if err != nil {
				return err
			}
			plan, done, err := rt.PlanNameservers(cmd.Context(), "polyctl domain ns set", t.ReportTarget(), t.Domain, ns, reg.GetDomain)
			if done || err != nil {
				return err
			}
			if !plan.Same() {
				if err := reg.SetNameservers(cmd.Context(), t.Domain, ns); err != nil {
					return err
				}
			}
			d, err := reg.GetDomain(cmd.Context(), t.Domain)
			if err == nil {
				if db, err := rt.DB(); err == nil {
					cfg, _ := rt.Config()
					_ = db.Upsert(cmd.Context(), inventory.Set{Platform: t.Platform, Profile: t.Profile, Type: platform.ResDomain}, app.DomainResources([]platform.Domain{*d})[0], cfg.TTLFor(platform.ResDomain))
				}
			} else {
				d = &platform.Domain{Name: t.Domain, Nameservers: ns}
			}
			plan.Said(rt)
			if !plan.Same() {
				reindexZonesAfterNSChange(cmd.Context(), rt, t)
			}
			return rt.Render(map[string]any{"domain": d.Name, "nameservers": d.Nameservers, "target": t}, func() output.Grid {
				g := output.Grid{Headers: []string{"NAMESERVER"}}
				for _, n := range d.Nameservers {
					g.Rows = append(g.Rows, []string{n})
				}
				return g
			})
		},
	}
	return cmd
}

// reindexZonesAfterNSChange re-indexes the zones of the registrar account
// whose nameservers ns set just changed. A registrar that also hosts DNS
// (GoDaddy, name.com, Spaceship) lists a domain as a zone only while the
// domain uses its nameservers, so its zone row may now be stale: left alone,
// it would make the new DNS host's zone ambiguous or win the routing. When
// the account no longer serves the domain's DNS, a note says how to index
// the account that does.
func reindexZonesAfterNSChange(ctx context.Context, rt *app.Runtime, t *app.Target) {
	prov, err := platform.Get(t.Platform)
	if err != nil || !platform.Supports(prov, platform.ResZone) {
		return
	}
	ref := config.AccountRef{Profile: t.Profile, Platform: t.Platform}
	db, err := rt.DB()
	if err != nil {
		return
	}
	hasZone := func() bool {
		entries, err := db.LookupDomain(ctx, []string{t.Domain}, platform.ResZone)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if e.Domain == t.Domain && e.Platform == t.Platform && e.Profile == t.Profile {
				return true
			}
		}
		return false
	}
	before := hasZone()
	if err := app.SyncError(rt.SyncAccount(ctx, ref, []platform.ResourceType{platform.ResZone})); err != nil {
		rt.Infof("warning: could not re-index the zones of %s: %v; run `polyctl domain index`", ref.Label(), err)
		return
	}
	if before && !hasZone() {
		rt.Infof("note: %s no longer serves the DNS of %s; run `polyctl domain index` if the account that does is not indexed yet", ref.Label(), t.Domain)
	}
}

func newDomainWhichCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "which <domain>",
		Short: "Show which accounts hold a domain, as registrar or as DNS zone",
		Long: `Show every account that holds <domain> or a parent of it, as a
registered domain or as a DNS zone. Use it when a command goes to an
account you did not expect, or says that the owner is ambiguous.

Each owner is shown with its kind, profile and platform, and with the
account of the platform that holds it, as "polyctl domain list" does.

--profile and --platform narrow the list to their accounts. A domain
that no account holds is an empty list with a note, and exit code 0.

Details: docs/commands.md#domains`,
		Example: `  polyctl domain which www.example.com

  # only the owners on one platform
  polyctl domain which example.com --platform cf`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Validates --profile and --platform, so that a mistyped one
			// is an error and not an empty list.
			if _, err := rt.Accounts(); err != nil {
				return err
			}
			args, err := domainArgs(cmd, rt, args, app.DomainPick{})
			if err != nil {
				return err
			}
			only, err := rt.RoutePlatform()
			if err != nil {
				return err
			}
			filtered := rt.Flags.Profile != "" || only != ""
			db, err := rt.DB()
			if err != nil {
				return err
			}
			if err := platform.CheckDomain(args[0]); err != nil {
				return usageErr("%v", err)
			}
			cands := platform.Candidates(args[0])
			lookup := func() ([]inventory.IndexEntry, error) {
				entries, err := db.LookupDomain(cmd.Context(), cands, "")
				if err == nil {
					entries, err = rt.ConfiguredEntries(entries)
				}
				if err != nil || !filtered {
					return entries, err
				}
				var f []inventory.IndexEntry
				for _, e := range entries {
					if (rt.Flags.Profile == "" || e.Profile == rt.Flags.Profile) && (only == "" || e.Platform == only) {
						f = append(f, e)
					}
				}
				return f, nil
			}
			// The sets marked due are indexed before the lookup, as routing
			// does: one of them may hold a second owner of the domain. With
			// --refresh every selected account is indexed here instead.
			var indexErrs []error
			kinds := []platform.ResourceType{platform.ResZone, platform.ResDomain}
			for _, kind := range kinds {
				if err := rt.IndexDue(cmd.Context(), kind); err != nil {
					if cerr := cmd.Context().Err(); cerr != nil {
						return cerr
					}
					indexErrs = append(indexErrs, err)
				}
			}
			entries, err := lookup()
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				if err := rt.NeedAccount(); err != nil {
					return err
				}
			}
			if len(entries) == 0 && !rt.Flags.Offline {
				// Index as routing would (never built, or --refresh), then
				// re-read. Resolving an owner is not needed, so nothing is
				// asked even when several accounts hold the domain.
				for _, kind := range kinds {
					if err := rt.IndexForLookup(cmd.Context(), kind); err != nil {
						return err
					}
				}
				if entries, err = lookup(); err != nil {
					return err
				}
			}
			if len(entries) == 0 && len(indexErrs) > 0 {
				// No account of a kind could be asked: not "unknown".
				return errors.Join(indexErrs...)
			}
			if len(entries) == 0 {
				var misses []error
				for _, kind := range kinds {
					misses = append(misses, rt.Missed(cmd.Context(), args[0], kind))
				}
				if err := missFailure(misses); err != nil {
					return err
				}
				if filtered {
					return fmt.Errorf("%w: %q has no owner matching --profile / --platform%s", app.ErrDomainUnknown, args[0], rt.MissHint(cmd.Context(), args[0]))
				}
				return fmt.Errorf("%w: %q; run `polyctl domain index` or retry with --refresh%s", app.ErrDomainUnknown, args[0], rt.MissHint(cmd.Context(), args[0]))
			}
			if entries, err = rt.EntryAccounts(cmd.Context(), entries); err != nil {
				return err
			}
			title := output.Count(len(entries), "owner", "owners") + " of " + args[0]
			return rt.RenderTitled(title, entries, func() output.Grid {
				// The kind, platform, profile and account of an owner are
				// the answer: they are columns of the table whatever the
				// rows share.
				g := output.Grid{Headers: []string{"DOMAIN", "KIND", output.HeaderProfile, output.HeaderPlatform, "ACCOUNT", "RESOURCE ID", "INDEXED"}}
				for _, e := range entries {
					g.Rows = append(g.Rows, []string{e.Domain, string(e.Type), e.Profile, string(e.Platform), entryAccount(e), e.ResourceID, e.UpdatedAt.Format("2006-01-02 15:04")})
				}
				return g
			})
		},
	}
}

// entryAccount is the ACCOUNT cell of an index entry: "-" when nothing
// stored says which account holds it (a row cached before the platform
// recorded the account, until its next sync).
func entryAccount(e inventory.IndexEntry) string {
	if e.Account == "" {
		return "-"
	}
	return e.Account
}

// indexGrid is the table of domain list. Where a domain is (profile,
// platform, account) is what the list is read for, so those columns stay
// whatever the rows share. KIND is there to tell a registered domain from
// the DNS zone of the same name: it is shown when the list holds both
// kinds, and leaves without a word in the heading when it holds one.
// EXPIRES is the last day of a registration, "-" for a zone. The
// resource id is a column when two rows differ in nothing else (two hosted
// zones of one name in an account): it is long, and otherwise tells nothing.
func indexGrid(entries []inventory.IndexEntry) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "KIND", output.HeaderProfile, output.HeaderPlatform, "ACCOUNT", "EXPIRES"},
		Context: []string{"KIND"}, Said: []string{"KIND"}, Optional: []string{"EXPIRES"}}
	seen := map[string]bool{}
	same := false
	for _, e := range entries {
		row := []string{e.Domain, string(e.Type), e.Profile, string(e.Platform), entryAccount(e), cmp.Or(app.DateOf(e.ExpiresAt), "-")}
		key := strings.Join(row, "\x00")
		same = same || seen[key]
		seen[key] = true
		g.Rows = append(g.Rows, row)
	}
	if same {
		g.Headers = append(g.Headers, "RESOURCE ID")
		for i, e := range entries {
			g.Rows[i] = append(g.Rows[i], e.ResourceID)
		}
	}
	return g
}

func newDomainIndexCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "index",
		Short: "Rebuild the index of the domains and zones each account holds",
		Long: `Fetch the registered domains and the DNS zones of your accounts and
store which account holds which. The dns, domain and cert commands find
the account of a domain in this list, the domain index.

polyctl builds the index by itself the first time a domain is looked
up. Run this command when domains or zones were added, moved or removed
since. --profile and --platform narrow the accounts that are asked.

Details: docs/commands.md#domains`,
		Example: `  polyctl domain index

  # only the accounts of one profile
  polyctl domain index --profile acme`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			names, err := rt.DomainAccounts()
			if err != nil {
				return err
			}
			if len(names) == 0 {
				// Nothing to index is not a failure; the empty result is
				// still printed, so `-o json` gives a list to parse.
				if err := renderSyncReports(rt, []app.SyncReport{}, nil); err != nil {
					return err
				}
				if rt.Flags.Profile != "" || rt.Flags.Platform != "" {
					return nothingToDo("no domain-capable account matches --profile / --platform")
				}
				return nothingToDo("%s", app.NoAccounts)
			}
			var reports []app.SyncReport
			var firstErr error
			for _, n := range names {
				reps, err := rt.SyncAccount(cmd.Context(), n, []platform.ResourceType{platform.ResZone, platform.ResDomain})
				reports = append(reports, reps...)
				if err != nil {
					rt.Infof("warning: %s: %v", n.Label(), err)
					if firstErr == nil {
						firstErr = err
					}
				}
			}
			return renderSyncReports(rt, reports, firstErr)
		},
	}
}

func newDomainListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the domains and zones of every account",
		Long: `List the registered domains and the DNS zones in the domain index,
and where each of them is: the profile, the platform, and the account
of the platform that holds it.

ACCOUNT is the Cloudflare account, the Google Cloud project, the AWS or
Alibaba Cloud account id, the name.com username, or for GoDaddy and
Spaceship the credential of the login ("token 1a2b3c4d", "key abcd1234").

ACCOUNT is "-" for an entry stored before polyctl recorded the account:
run "polyctl domain index" or pass --refresh to read it.

EXPIRES is the day the registration of a domain ends, and is "-" for a
DNS zone. KIND (domain or zone) is a column when the list holds both
kinds, and RESOURCE ID when one account has two zones of the same name.
-o json has them always.

The list is the index as it stands, and a note names the logins that are
not in it yet; --refresh fetches it from the platforms first. --profile
and --platform narrow the list.

Details: docs/commands.md#domains`,
		Example: `  polyctl domain list

  # fetch from the platforms first, and show one platform only
  polyctl domain list --refresh --platform cf`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			only, err := rt.RoutePlatform()
			if err != nil {
				return err
			}
			db, err := rt.DB()
			if err != nil {
				return err
			}
			filtered := rt.Flags.Profile != "" || only != ""
			// refreshErr is set when --refresh could not sync an account:
			// the list is still printed (the index as it stands), and the
			// exit code says the refresh failed.
			var refreshErrs []error
			var refreshErr error
			if filtered || rt.Flags.Refresh {
				// Validates --profile; a selection that names no account
				// simply lists nothing.
				names, err := rt.DomainAccounts()
				if err != nil {
					return err
				}
				if rt.Flags.Refresh {
					for _, n := range names {
						if err := app.SyncError(rt.SyncAccount(cmd.Context(), n, []platform.ResourceType{platform.ResZone, platform.ResDomain})); err != nil {
							rt.Infof("warning: %s: %v", n.Label(), err)
							refreshErrs = append(refreshErrs, fmt.Errorf("%s: %w", n.Label(), err))
						}
					}
					if len(refreshErrs) > 0 {
						// As domain index: any account that failed fails
						// the run.
						refreshErr = app.IndexFailure(cmd.Context(), "domains and zones", refreshErrs, len(names))
					}
				}
			}
			entries, err := db.IndexEntries(cmd.Context())
			if err != nil {
				return err
			}
			if entries, err = rt.ConfiguredEntries(entries); err != nil {
				return err
			}
			empty := "index is empty; run `polyctl sync`"
			if !rt.HasAccount() {
				empty = app.NoAccounts
			} else if filtered {
				empty = "no indexed domain or zone matches --profile / --platform; run `polyctl sync`"
				var f []inventory.IndexEntry
				for _, e := range entries {
					if (rt.Flags.Profile == "" || e.Profile == rt.Flags.Profile) && (only == "" || e.Platform == only) {
						f = append(f, e)
					}
				}
				entries = f
			}
			// An empty index is said by the table alone, as before.
			title := ""
			if len(entries) > 0 {
				title = output.Count(len(entries), "entry", "entries") + " in the domain index"
			}
			if entries, err = rt.EntryAccounts(cmd.Context(), entries); err != nil {
				return err
			}
			if err := rt.RenderTitled(title, entries, func() output.Grid {
				g := indexGrid(entries)
				g.Empty = empty
				return g
			}); err != nil {
				return err
			}
			if len(entries) > 0 && !rt.Flags.Refresh {
				return rt.NoteUnindexed(cmd.Context(), "polyctl domain list --refresh")
			}
			return refreshErr
		},
	}
}

func newDomainNSCheckCmd(rt *app.Runtime) *cobra.Command {
	var (
		resolvers           []string
		timeout             time.Duration
		noRegistrar, noZone bool
	)
	cmd := &cobra.Command{
		Use:   "check <domain>",
		Short: "Check the delegation: registrar, hosted zone and live nameservers",
		Long: `Compare three sets of nameservers of <domain>, to tell who serves it
and whether the delegation is in place:

  registrar  the ones set at its registrar
  zone       the ones its hosted DNS zone was assigned
  live       the ones public resolvers return now

The status is ok, partial, mismatch, no-zone, no-live or unknown. A
name below a registered domain is checked as that domain.

In scripts:
  The exit code is 0 whatever the status: read "status" from -o json.
  It is 1 only when every side failed, or 3 when a side failed for
  credentials or permissions.

Details: docs/commands.md#domain-ns-check`,
		Example: `  polyctl domain ns check example.com

  # in a script: read "status" from the JSON
  polyctl domain ns check www.example.com -o json

  # ask other resolvers
  polyctl domain ns check example.com --resolver 223.5.5.5,114.114.114.114

  # registered elsewhere: compare the zone and the live nameservers only
  polyctl domain ns check example.com --no-registrar`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			args, err = domainArgs(cmd, rt, args, app.DomainPick{})
			if err != nil {
				return err
			}
			list := cfg.NSResolvers()
			if cmd.Flags().Changed("resolver") {
				list = resolvers
			}
			var addrs []string
			for _, r := range list {
				a, err := platform.ParseResolver(r)
				if err != nil {
					return usageErr("--resolver: %v", err)
				}
				addrs = append(addrs, a)
			}
			if len(addrs) == 0 {
				return usageErr("--resolver: at least one resolver is required")
			}
			t := cfg.NSTimeout()
			if cmd.Flags().Changed("timeout") {
				if timeout <= 0 {
					return usageErr("--timeout must be positive, got %s", timeout)
				}
				t = timeout
			}
			res, err := rt.NSCheck(cmd.Context(), app.NSCheckOptions{
				Domain: args[0], Resolvers: addrs, Timeout: t,
				NoRegistrar: noRegistrar, NoZone: noZone,
			})
			if err != nil {
				return err
			}
			if err := rt.Render(res, func() output.Grid { return nsCheckGrid(res) }); err != nil {
				return err
			}
			return res.Failed
		},
	}
	cmd.Flags().StringSliceVar(&resolvers, "resolver", nil, "resolvers to ask, in order: <ip> or <ip:port>, comma-separated; else dns.resolvers")
	app.FlagValue(cmd.Flags(), "resolver", "resolvers")
	cmd.Flags().DurationVar(&timeout, "timeout", platform.DefaultNSTimeout, "timeout of one DNS query, such as 3s; without it dns.timeout applies")
	cmd.Flags().BoolVar(&noRegistrar, "no-registrar", false, "skip the registrar side")
	cmd.Flags().BoolVar(&noZone, "no-zone", false, "skip the hosted zone side")
	return cmd
}

// nsCheckGrid renders an NS check as a key-value block.
func nsCheckGrid(r *app.NSCheckResult) output.Grid {
	nsList := func(ns []string) string {
		if len(ns) == 0 {
			return "(none)"
		}
		return strings.Join(ns, ", ")
	}
	side := func(v app.NSView, notes ...string) string {
		if v.Skipped {
			return v.Reason
		}
		if !v.Available {
			s := "unavailable"
			if v.Where() != "" {
				s += " [" + v.Where() + "]"
			}
			if v.Reason != "" {
				s += ": " + v.Reason
			}
			return s
		}
		if v.Where() != "" {
			notes = append([]string{v.Where()}, notes...)
		}
		s := nsList(v.NS)
		if len(notes) > 0 {
			s += "  [" + strings.Join(notes, ", ") + "]"
		}
		return s
	}
	status := strings.ToUpper(r.Status)
	var diffs []string
	for _, d := range []struct {
		eq   *bool
		name string
	}{{r.Match.RegistrarVsZone, "registrar != zone"}, {r.Match.LiveVsZone, "live != zone"}, {r.Match.RegistrarVsLive, "registrar != live"}} {
		if d.eq != nil && !*d.eq {
			diffs = append(diffs, d.name)
		}
	}
	if len(diffs) > 0 {
		status += "  (" + strings.Join(diffs, ", ") + ")"
	}
	pairs := []string{"DOMAIN", r.Domain}
	if r.CheckedDomain != r.Domain {
		pairs = append(pairs, "CHECKED DOMAIN", r.CheckedDomain+" (registered domain of "+r.Domain+")")
	}
	pairs = append(pairs, "STATUS", status, "REGISTRAR NS", side(r.Registrar))
	switch {
	case r.Zone.Skipped:
		pairs = append(pairs, "ZONE NS", r.Zone.Reason)
	case len(r.Zones) == 0:
		pairs = append(pairs, "ZONE NS", side(r.Zone))
	default:
		for _, z := range r.Zones {
			var notes []string
			if z.Status != "" {
				notes = append(notes, "zone status="+z.Status)
			}
			if len(r.Zones) > 1 && z.LiveMatch != "" {
				notes = append(notes, "live match="+z.LiveMatch)
			}
			if z.MirrorsRegistrar {
				notes = append(notes, "mirrors the registration")
			}
			pairs = append(pairs, "ZONE NS", side(z, notes...))
		}
	}
	var liveNotes []string
	if r.Live.Resolver != "" {
		liveNotes = append(liveNotes, r.Live.Resolver)
	}
	live := side(r.Live, liveNotes...)
	if r.Live.Available && len(r.Live.NS) == 0 {
		live = "(none)  [" + strings.Join(append(liveNotes, r.Live.Result), ", ") + "]"
	}
	guess := r.ProviderGuess
	if len(r.Providers) > 0 {
		guess += " (" + strings.Join(r.Providers, ", ") + ")"
	}
	pairs = append(pairs, "LIVE NS", live, "PROVIDER GUESS", guess, "CONCLUSION", r.Message)
	return output.KV(pairs...)
}
