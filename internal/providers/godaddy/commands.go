package godaddy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Command returns the `polyctl godaddy` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "godaddy",
		Short: "Manage GoDaddy domains and their DNS records",
		Long: help("", `Manage the domains registered at GoDaddy, and the DNS records GoDaddy
hosts for them.`,
			`Start here:
  polyctl godaddy domain list        list your domains
  polyctl godaddy dns list <domain>  list the DNS records of a domain
  polyctl godaddy whoami             check the credentials`,
			app.PlatformAccountHelp("GoDaddy account")),
	}
	domain := newDomainCmd(rt)
	dns := newDNSCmd(rt)
	whoami := app.WhoamiCommand(rt, platform.GoDaddy, `GoDaddy does not say who a token belongs to: the credentials are
verified by listing one domain, and the output names the login method
and the environment (production or OTE).`)
	cmd.AddCommand(whoami, domain, dns)
	return cmd
}

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/godaddy.md with the
// details ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/godaddy.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// openClient opens the GoDaddy client for the resolved profile.
func openClient(ctx context.Context, rt *app.Runtime) (*client, platform.Profile, error) {
	c, p, err := rt.OpenFor(ctx, platform.GoDaddy)
	if err != nil {
		return nil, p, err
	}
	gc, ok := c.(*client)
	if !ok {
		return nil, p, fmt.Errorf("profile %q did not open a GoDaddy client", p.Name)
	}
	return gc, p, nil
}

// at is the place of domain, "" for the account as a whole: the login and
// its GoDaddy account.
func at(ctx context.Context, rt *app.Runtime, profile, domain string) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.GoDaddy, Profile: profile, Domain: domain})
}

// ---- domain ----

func newDomainCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Inspect registered domains and change their settings",
		Long: help("commands", `List the domains registered at GoDaddy, and change their nameservers,
their transfer lock and their automatic renewal.`),
	}
	ns := &cobra.Command{
		Use:   "ns",
		Short: "Read and set the nameservers of a domain",
		Long:  help("commands", `Read and set the nameservers of a domain registered at GoDaddy.`),
	}
	ns.AddCommand(newDomainNSGetCmd(rt), newDomainNSSetCmd(rt))
	cmd.AddCommand(
		newDomainListCmd(rt),
		newDomainGetCmd(rt),
		ns,
		newDomainLockCmd(rt, true),
		newDomainLockCmd(rt, false),
		newDomainAutoRenewCmd(rt),
		newDomainCheckCmd(rt),
	)
	return cmd
}

type domainResult struct {
	platform.Held `yaml:",inline"`

	Cached  bool              `json:"cached" yaml:"cached"`
	Domains []platform.Domain `json:"domains" yaml:"domains"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r domainResult) ListRows() any { return r.Domains }

// domainDetail is one domain with the login and the account it is in.
type domainDetail struct {
	*platform.Domain `yaml:",inline"`
	platform.Held    `yaml:",inline"`
}

// nameserversResult is the output of domain ns get and domain ns set.
type nameserversResult struct {
	Domain        string   `json:"domain" yaml:"domain"`
	Nameservers   []string `json:"nameservers" yaml:"nameservers"`
	platform.Held `yaml:",inline"`
}

func domainGrid(domains []platform.Domain) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "STATUS", "EXPIRES", "AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}, Empty: "no domains",
		Optional: []string{"AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}}
	for _, d := range domains {
		g.Rows = append(g.Rows, []string{d.Name, d.Status, shortDate(d.ExpiresAt), output.Str(d.AutoRenew), output.Str(d.Locked), output.Str(d.Privacy), strings.Join(d.Nameservers, ",")})
	}
	return g
}

func domainKV(d *platform.Domain) output.Grid {
	pairs := []string{
		"Domain", d.Name,
		"Status", d.Status,
		"Expires", d.ExpiresAt,
		"Auto-renew", output.Str(d.AutoRenew),
		"Locked", output.Str(d.Locked),
		"Privacy", output.Str(d.Privacy),
		"Nameservers", strings.Join(d.Nameservers, ", "),
	}
	keys := make([]string, 0, len(d.Extra))
	for k := range d.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		pairs = append(pairs, k, output.Str(d.Extra[k]))
	}
	return output.KV(pairs...)
}

func shortDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func newDomainListCmd(rt *app.Runtime) *cobra.Command {
	var statuses []string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the domains registered in the account",
		Long: help("commands", `List the domains registered in the GoDaddy account, with their status,
expiry date, automatic renewal, transfer lock, WHOIS privacy and
nameservers.`,
			app.InventoryHelp("domains", "GoDaddy")),
		Example: `  polyctl godaddy domain list

  # only the domains that are active or expired
  polyctl godaddy domain list --status ACTIVE,EXPIRED

  # read from GoDaddy again, as JSON
  polyctl godaddy domain list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GoDaddy, func(cmd *cobra.Command, args []string) error {
			name, err := rt.ProfileFor(platform.GoDaddy)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.GoDaddy, Profile: name, Type: platform.ResDomain}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, _, err := rt.Open(ctx, name, platform.GoDaddy)
				if err != nil {
					return nil, err
				}
				return c.Sync(ctx, platform.ResDomain)
			})
			if err != nil {
				return err
			}
			want := map[string]bool{}
			for _, s := range statuses {
				want[strings.ToUpper(strings.TrimSpace(s))] = true
			}
			domains := make([]platform.Domain, 0, len(rows))
			for _, r := range rows {
				var d platform.Domain
				if err := r.Decode(&d); err != nil {
					return fmt.Errorf("decode cached domain %s: %w", r.ID, err)
				}
				if len(want) > 0 && !want[strings.ToUpper(d.Status)] {
					continue
				}
				domains = append(domains, d)
			}
			sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
			place := at(cmd.Context(), rt, name, "")
			rt.Infof("%s %s%s", output.Count(len(domains), "domain", "domains"), place.Via(), cacheNote(cached))
			return rt.Render(domainResult{Held: place.Held(), Cached: cached, Domains: domains}, func() output.Grid { return domainGrid(domains) })
		}),
	}
	cmd.Flags().StringSliceVar(&statuses, "status", nil, "only list domains with these statuses, comma-separated: ACTIVE,EXPIRED")
	app.FlagValue(cmd.Flags(), "status", "statuses")
	return cmd
}

func cacheNote(cached bool) string {
	if cached {
		return " (local inventory)"
	}
	return ""
}

// loadDomain returns one domain, from the inventory when it is fresh (or
// --offline) and from the API otherwise. The API result is cached.
func loadDomain(ctx context.Context, rt *app.Runtime, name string) (*platform.Domain, string, bool, error) {
	profile, err := rt.ProfileFor(platform.GoDaddy)
	if err != nil {
		return nil, "", false, err
	}
	name = platform.NormalizeDomain(name)
	set := inventory.Set{Platform: platform.GoDaddy, Profile: profile, Type: platform.ResDomain}
	need, err := rt.NeedsRefresh(ctx, set)
	if err != nil {
		return nil, profile, false, err
	}
	if !need {
		db, err := rt.DB()
		if err != nil {
			return nil, profile, false, err
		}
		r, err := db.Get(ctx, set, platform.ResDomain, name)
		if err == nil {
			var d platform.Domain
			if err := r.Decode(&d); err != nil {
				return nil, profile, false, err
			}
			return &d, profile, true, nil
		}
		if !errors.Is(err, platform.ErrNotFound) {
			return nil, profile, false, err
		}
		if rt.Flags.Offline {
			return nil, profile, false, fmt.Errorf("%w: domain %s is not in the local inventory of %s", platform.ErrNotFound, name, at(ctx, rt, profile, name))
		}
	}
	c, _, err := rt.Open(ctx, profile, platform.GoDaddy)
	if err != nil {
		return nil, profile, false, err
	}
	d, err := c.(*client).GetDomain(ctx, name)
	if err != nil {
		return nil, profile, false, err
	}
	cacheDomain(ctx, rt, profile, d)
	return d, profile, false, nil
}

// cacheDomain upserts a domain into the inventory (best effort).
func cacheDomain(ctx context.Context, rt *app.Runtime, profile string, d *platform.Domain) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, err := rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: platform.GoDaddy, Profile: profile, Type: platform.ResDomain}
	if err := db.Upsert(ctx, set, app.DomainResources([]platform.Domain{*d})[0], cfg.TTLFor(platform.ResDomain)); err != nil {
		rt.Verbosef("warning: cache domain %s: %v", d.Name, err)
	}
	zone := zoneFromDomain(*d)
	zset := inventory.Set{Platform: platform.GoDaddy, Profile: profile, Type: platform.ResZone}
	if zone.Status != zoneActive {
		// GoDaddy does not serve its DNS (any more): not a zone to route to.
		if err := db.Delete(ctx, zset, platform.ResZone, zone.ID); err != nil {
			rt.Verbosef("warning: forget zone %s: %v", d.Name, err)
		}
		return
	}
	if err := db.Upsert(ctx, zset, app.ZoneResources([]platform.Zone{zone})[0], cfg.TTLFor(platform.ResZone)); err != nil {
		rt.Verbosef("warning: cache zone %s: %v", d.Name, err)
	}
}

// refreshDomain re-reads a domain after a mutation and caches it; on
// failure it returns a minimal domain so the command can still render.
func refreshDomain(ctx context.Context, rt *app.Runtime, c *client, profile, name string) *platform.Domain {
	d, err := c.GetDomain(ctx, name)
	if err != nil {
		rt.Verbosef("warning: re-read domain %s: %v", name, err)
		return &platform.Domain{Name: name}
	}
	cacheDomain(ctx, rt, profile, d)
	return d
}

func newDomainGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the details of a registered domain",
		Long: help("commands", `Show what GoDaddy knows about <domain>: its status, expiry date,
automatic renewal, transfer lock, WHOIS privacy and nameservers.`,
			app.InventoryHelp("details", "GoDaddy"),
			app.DomainArgHelp),
		Example: `  polyctl godaddy domain get example.com

  # read from GoDaddy again
  polyctl godaddy domain get example.com --refresh`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			d, profile, cached, err := loadDomain(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, profile, d.Name)
			rt.Infof("domain %s %s%s", d.Name, place.Via(), cacheNote(cached))
			return rt.Render(domainDetail{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func nsGrid(ns []string) output.Grid {
	g := output.Grid{Headers: []string{"NAMESERVER"}, Empty: "no nameservers"}
	for _, n := range ns {
		g.Rows = append(g.Rows, []string{n})
	}
	return g
}

func newDomainNSGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers of a domain",
		Long: help("commands", `Show the nameservers of <domain> as they are set at GoDaddy.`,
			app.InventoryHelp("nameservers", "GoDaddy"),
			app.DomainArgHelp),
		Example: `  polyctl godaddy domain ns get example.com`,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			d, profile, cached, err := loadDomain(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, profile, d.Name)
			rt.Infof("domain %s %s%s", d.Name, place.Via(), cacheNote(cached))
			return rt.Render(nameserversResult{Domain: d.Name, Nameservers: d.Nameservers, Held: place.Held()}, func() output.Grid { return nsGrid(d.Nameservers) })
		},
	}
}

func newDomainNSSetCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Replace the nameservers of a domain",
		Long: help("commands", "Replace the nameservers of <domain> at GoDaddy with the ones given.\n"+app.NameserverHelp+"\nGoDaddy wants at least two.",
			app.NameserverSetHelp),
		Example: `  polyctl godaddy domain ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl godaddy domain ns set example.com ns1.example.net,ns2.example.net \
    --dry-run`,
		Args: app.NameserverArgsOrInteractive(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				ns, err := rt.PickNameservers(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				args = append(args, ns...)
			}
			ns, err := app.Nameservers(args[1:])
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := at(cmd.Context(), rt, p.Name, name)
			if done, err := rt.WouldWrite(place, app.NameserverChange(name, ns)); done || err != nil {
				return err
			}
			if err := c.SetNameservers(cmd.Context(), name, ns); err != nil {
				return err
			}
			d := refreshDomain(cmd.Context(), rt, c, p.Name, name)
			if len(d.Nameservers) == 0 {
				d.Nameservers = ns
			}
			rt.Infof("nameservers of %s set to %s %s", name, strings.Join(ns, ","), place.Via())
			return rt.Render(nameserversResult{Domain: d.Name, Nameservers: d.Nameservers, Held: place.Held()}, func() output.Grid { return nsGrid(d.Nameservers) })
		},
	}
	return cmd
}

func newDomainLockCmd(rt *app.Runtime, lock bool) *cobra.Command {
	use, short := "lock <domain>", "Lock a domain against transfers"
	if !lock {
		use, short = "unlock <domain>", "Unlock a domain to allow transfers"
	}
	return &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    help("commands", app.DomainLockHelp(lock)),
		Example: "  polyctl godaddy domain " + strings.Replace(use, "<domain>", "example.com", 1),
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			// lock offers the unlocked domains, unlock the locked ones.
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResDomain, func(d platform.Domain) bool {
				return (d.Locked != nil && *d.Locked) != lock
			})
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := at(cmd.Context(), rt, p.Name, name)
			if done, err := rt.WouldWrite(place, app.ResourceChange("domain", name+"/lock", platform.Updated, fmt.Sprintf("locked=%v", lock))); done || err != nil {
				return err
			}
			if err := c.SetLocked(cmd.Context(), name, lock); err != nil {
				return err
			}
			d := refreshDomain(cmd.Context(), rt, c, p.Name, name)
			if d.Locked == nil {
				d.Locked = &lock
			}
			rt.Infof("transfer lock of %s set to %v %s", name, lock, place.Via())
			return rt.Render(domainDetail{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainAutoRenewCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:       "autorenew <domain> on|off",
		Short:     "Switch the automatic renewal of a domain on or off",
		Long:      help("commands", app.DomainAutorenewHelp),
		Example:   "  polyctl godaddy domain autorenew example.com on",
		Args:      app.ArgsOrInteractive(rt, 2, nil),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			// A bad on|off is a usage error before anything is read.
			if len(args) > 1 {
				if _, err := app.ParseOnOff(args[1]); err != nil {
					return err
				}
			}
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				var cur *bool
				if d, _, _, err := loadDomain(cmd.Context(), rt, args[0]); err == nil {
					cur = d.AutoRenew
				}
				v, err := rt.PickOnOff("Automatic renewal of "+args[0], cur)
				if err != nil {
					return err
				}
				args = append(args, v)
			}
			on, err := app.ParseOnOff(args[1])
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := at(cmd.Context(), rt, p.Name, name)
			if done, err := rt.WouldWrite(place, app.ResourceChange("domain", name+"/autorenew", platform.Updated, fmt.Sprintf("autorenew=%v", on))); done || err != nil {
				return err
			}
			if err := c.SetAutoRenew(cmd.Context(), name, on); err != nil {
				return err
			}
			d := refreshDomain(cmd.Context(), rt, c, p.Name, name)
			if d.AutoRenew == nil {
				d.AutoRenew = &on
			}
			rt.Infof("auto-renew of %s set to %v %s", name, on, place.Via())
			return rt.Render(domainDetail{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainCheckCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "check <name>...",
		Short: "Check whether domain names can be registered, and their price",
		Long: help("commands", `Check whether domain names can be registered at GoDaddy. For each name
the table says whether it is available, whether that answer is
definitive, and the price with the period it is for.`,
			`On a terminal, leave the names out to type them.`),
		Example: `  polyctl godaddy domain check example.com example.net`,
		Args:    app.MinArgsOrInteractive(rt, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.NamesArgs(args)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// Availability belongs to no account: any profile answers.
			var results []Availability
			err = rt.AnyProfile(platform.GoDaddy, func() error {
				c, _, err := openClient(cmd.Context(), rt)
				if err != nil {
					return err
				}
				results = nil
				for _, n := range args {
					a, err := c.CheckAvailable(cmd.Context(), n)
					if err != nil {
						return err
					}
					results = append(results, *a)
				}
				return nil
			})
			if err != nil {
				return err
			}
			return rt.Render(results, func() output.Grid {
				g := output.Grid{Headers: []string{"DOMAIN", "AVAILABLE", "DEFINITIVE", "PRICE", "PERIOD"}, Optional: []string{"PRICE", "PERIOD"}}
				for _, a := range results {
					price := ""
					if a.Price > 0 {
						price = fmt.Sprintf("%.2f %s", float64(a.Price)/1e6, a.Currency)
					}
					period := ""
					if a.Period > 0 {
						period = fmt.Sprintf("%d year(s)", a.Period)
					}
					g.Rows = append(g.Rows, []string{a.Domain, fmt.Sprint(a.Available), fmt.Sprint(a.Definitive), price, period})
				}
				return g
			})
		},
	}
}

// ---- dns ----

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage the DNS records GoDaddy hosts for a domain",
		Long: help("dns-records", `List, add, replace and delete the DNS records GoDaddy hosts for a
domain.`,
			`GoDaddy gives records no id. polyctl makes one for each record, of the
form zone|TYPE|name|value: "dns list" shows it, and --id takes it.`,
			`To work by domain on any platform, or to bring records to a wanted
state, use "polyctl dns".`),
	}
	cmd.AddCommand(newDNSListCmd(rt), newDNSAddCmd(rt), newDNSUpsertCmd(rt), newDNSDeleteCmd(rt))
	return cmd
}

type dnsResult struct {
	platform.Held `yaml:",inline"`

	Zone    string            `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}, Empty: "no records"}
	for _, r := range recs {
		content := r.Value
		if r.Priority != nil {
			content = fmt.Sprintf("%d %s", *r.Priority, r.Value)
		}
		g.Rows = append(g.Rows, []string{r.Name, r.Type, content, platform.TTLLabel(platform.GoDaddy, r), r.ID})
	}
	return g
}

// refreshZoneCache re-reads the zone's records and replaces the cached
// scope so later reads see the mutation (best effort).
func refreshZoneCache(ctx context.Context, rt *app.Runtime, c *client, profile, zone string) {
	recs, err := c.ListRecords(ctx, zone)
	if err != nil {
		rt.Verbosef("warning: re-read records of %s: %v", zone, err)
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, err := rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: platform.GoDaddy, Profile: profile, Type: platform.ResDNSRecord, Scope: zone}
	if err := db.Replace(ctx, set, app.RecordResources(zone, zone, recs), cfg.TTLFor(platform.ResDNSRecord)); err != nil {
		rt.Verbosef("warning: cache records of %s: %v", zone, err)
	}
}

func newDNSListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <domain>",
		Short: "List the DNS records of a domain",
		Long: help("dns-records", `List the DNS records GoDaddy hosts for <domain>, sorted by name and
type.`,
			app.InventoryHelp("records", "GoDaddy"),
			app.DomainArgHelp),
		Example: `  polyctl godaddy dns list example.com

  # only the A records of www
  polyctl godaddy dns list example.com --name www --type A

  # read from GoDaddy again, as JSON
  polyctl godaddy dns list example.com --refresh -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.GoDaddy, platform.ResZone, nil)
			if err != nil {
				return err
			}
			profile, err := rt.ProfileFor(platform.GoDaddy)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			set := inventory.Set{Platform: platform.GoDaddy, Profile: profile, Type: platform.ResDNSRecord, Scope: zone}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, _, err := rt.Open(ctx, profile, platform.GoDaddy)
				if err != nil {
					return nil, err
				}
				recs, err := c.(*client).ListRecords(ctx, zone)
				if err != nil {
					return nil, err
				}
				return app.RecordResources(zone, zone, recs), nil
			})
			if err != nil {
				return err
			}
			recs := make([]platform.Record, 0, len(rows))
			for _, r := range rows {
				var rec platform.Record
				if err := r.Decode(&rec); err != nil {
					return fmt.Errorf("decode cached record %s: %w", r.ID, err)
				}
				recs = append(recs, rec)
			}
			if name != "" {
				recs = app.MatchRecords(recs, platform.FQDN(name, zone), typ, "")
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
				if recs[i].Type != recs[j].Type {
					return recs[i].Type < recs[j].Type
				}
				return recs[i].Value < recs[j].Value
			})
			place := at(cmd.Context(), rt, profile, zone)
			rt.Infof("zone %s %s%s", zone, place.Via(), cacheNote(cached))
			return rt.Render(dnsResult{Held: place.Held(), Zone: zone, Cached: cached, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only list records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only list records of this name: www, @ for the apex, or a full name")
	return cmd
}

// buildRecord is the record of name in zone with the checked value v.
func buildRecord(zone, name string, v platform.RecordValue, ttl int) platform.Record {
	return platform.Record{ZoneID: zone, Name: platform.FQDN(name, zone), Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
}

func newDNSAddCmd(rt *app.Runtime) *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "add <domain> <name> <type> <value>",
		Short: "Add one DNS record and keep the ones the name already has",
		Long: help("dns-records", `Add one DNS record to <domain>. The records the name already has are
kept: to replace them, use "polyctl godaddy dns upsert".`,
			recordArgsHelp,
			app.PlatformRecordTypesHelp(platform.GoDaddy),
			app.RecordAskHelp("domain")),
		Example: `  # one more A record for www
  polyctl godaddy dns add example.com www A 203.0.113.11

  # an MX record with its priority
  polyctl godaddy dns add example.com @ MX "10 mail.example.com"

  # a TXT record at the apex; quote a value that contains spaces
  polyctl godaddy dns add example.com @ TXT "v=spf1 mx -all"`,
		Args:              app.RecordArgsOrInteractive(rt, 1, 1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.GoDaddy), platform.GoDaddy),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>) or, in the
			// former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: 1, Platform: platform.GoDaddy, Creates: true})
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.GoDaddy, platform.ResZone, nil)
			if err != nil {
				// The record cannot be created without a zone.
				return app.RequiredPick(err, "<domain>")
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.GoDaddy, Zone: zone,
				Existing: func() ([]platform.Record, error) { return c.ListRecords(cmd.Context(), zone) }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			rec := buildRecord(zone, in.Name, checked[0], ttl)
			place := at(cmd.Context(), rt, p.Name, zone)
			if done, err := rt.WouldWrite(place, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Created, Detail: rec.Value}); done || err != nil {
				return err
			}
			out, err := c.CreateRecord(cmd.Context(), zone, rec)
			if err != nil {
				return err
			}
			refreshZoneCache(cmd.Context(), rt, c, p.Name, zone)
			rt.Infof("added %s %s -> %s %s", out.Name, out.Type, out.Value, place.Via())
			return rt.Render(dnsResult{Held: place.Held(), Zone: zone, Records: []platform.Record{*out}}, func() output.Grid { return recordGrid([]platform.Record{*out}) })
		},
	}
	app.FormerRecordFlags(cmd, false)
	cmd.Flags().IntVar(&ttl, "ttl", 0, ttlFlagHelp)
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	return cmd
}

// ttlFlagHelp is the usage text of --ttl on dns add and dns upsert.
const ttlFlagHelp = "TTL of the record, at least 600; 0 means the default of GoDaddy"

// recordArgsHelp is the paragraph of the record commands about their
// positional record.
var recordArgsHelp = app.RecordArgsHelp("domain")

func newDNSUpsertCmd(rt *app.Runtime) *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "upsert <domain> <name> <type> <value>...",
		Short: "Set the records of a name and type to the values given",
		Long: help("dns-records", `Set the records of <name> and <type> in <domain> to exactly the values
you give. Each <value> is one record; records of that name and type
with other values are deleted. To add a record and keep the others,
use "polyctl godaddy dns add".`,
			recordArgsHelp,
			app.PlatformRecordTypesHelp(platform.GoDaddy),
			app.RecordSetAskHelp("domain")),
		Example: `  # www gets exactly these two A records
  polyctl godaddy dns upsert example.com www A 203.0.113.10 203.0.113.11

  # one MX record, with a TTL of an hour
  polyctl godaddy dns upsert example.com @ MX "10 mail.example.com" --ttl 3600

  # show what would change, and change nothing
  polyctl godaddy dns upsert example.com www A 203.0.113.10 --dry-run`,
		Args:              app.RecordArgsOrInteractive(rt, 1, -1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.GoDaddy), platform.GoDaddy),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record set is positional (<name> <type> <value>...) or, in
			// the former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: -1, Platform: platform.GoDaddy, Creates: true})
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.GoDaddy, platform.ResZone, nil)
			if err != nil {
				// The record cannot be created without a zone.
				return app.RequiredPick(err, "<domain>")
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.GoDaddy, Zone: zone, WholeSet: true,
				Existing: func() ([]platform.Record, error) { return c.ListRecords(cmd.Context(), zone) }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			name, typ, values := in.Name, in.Type, in.Values
			rel := platform.RelativeName(platform.FQDN(name, zone), zone)
			recs := make([]platform.Record, 0, len(checked))
			for _, v := range checked {
				recs = append(recs, buildRecord(zone, rel, v, ttl))
			}
			place := at(cmd.Context(), rt, p.Name, zone)
			if done, err := rt.WouldWrite(place, platform.Change{Resource: app.RecordResource(platform.FQDN(rel, zone), typ), Action: platform.Updated, Detail: "set to " + strings.Join(values, ",")}); done || err != nil {
				return err
			}
			out, err := c.ReplaceRecords(cmd.Context(), zone, typ, rel, recs)
			if err != nil {
				return err
			}
			refreshZoneCache(cmd.Context(), rt, c, p.Name, zone)
			rt.Infof("set %s %s to %s %s", platform.FQDN(rel, zone), strings.ToUpper(typ), strings.Join(values, ", "), place.Via())
			return rt.Render(dnsResult{Held: place.Held(), Zone: zone, Records: out}, func() output.Grid { return recordGrid(out) })
		},
	}
	app.FormerRecordFlags(cmd, true)
	cmd.Flags().IntVar(&ttl, "ttl", 0, ttlFlagHelp)
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	return cmd
}

// deleteForm is the form of dns delete: the record by name or --id, or with
// the former --name and --type.
var deleteForm = app.RecordTargetForm{FormerFlags: []string{"name", "type"}, FormerApex: true}

// deleteResult is the output of dns delete: the ids and the records
// deleted, and the name and the type when they are those of one record set
// (as the command printed them when it deleted a record set as a whole).
type deleteResult struct {
	platform.Held `yaml:",inline"`

	Zone    string            `json:"zone" yaml:"zone"`
	Type    string            `json:"type,omitempty" yaml:"type,omitempty"`
	Name    string            `json:"name,omitempty" yaml:"name,omitempty"`
	Deleted []string          `json:"deleted" yaml:"deleted"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func newDNSDeleteCmd(rt *app.Runtime) *cobra.Command {
	var typ, name, id string
	cmd := &cobra.Command{
		Use:   "delete <domain> [<name> [<type> [<value>]]]",
		Short: "Delete the DNS records of a name, or one record by --id",
		Long: help("dns-records", `Delete the records of <name> in <domain>, or the one record of --id.`,
			deleteForm.Help("domain", "polyctl godaddy dns list"),
			app.RecordDeleteHelp("domain")),
		Example: `  # every record of www, when they all have one type
  polyctl godaddy dns delete example.com www

  # the A records of www; several are confirmed first
  polyctl godaddy dns delete example.com www A

  # only the record with this value
  polyctl godaddy dns delete example.com www A 203.0.113.10

  # one record by the id that dns list shows; quote it
  polyctl godaddy dns delete example.com --id 'example.com|A|www|203.0.113.10'`,
		Args:              deleteForm.ArgsOrInteractive(rt),
		ValidArgsFunction: deleteForm.Complete(rt, app.CompleteDomainArg(rt, platform.GoDaddy), platform.GoDaddy),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := deleteForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.GoDaddy, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, p, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			existing, err := c.ListRecords(cmd.Context(), domain)
			if err != nil {
				return err
			}
			zone := platform.Zone{ID: domain, Name: domain}
			sel := target.Select(app.RecordSelect{Zone: domain, Records: existing, ID: id, IDMatches: c.RecordIDMatches, Verb: "Delete", Grid: recordGrid})
			sel.Offer, sel.Mark = app.DeletableRecords(c, zone)
			chosen, err := rt.SelectRecords(sel)
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, p.Name, domain)
			del := app.RecordsDelete{Target: place,
				Zone: zone, DNS: c, Records: chosen.Records, Grid: recordGrid, Exact: sel.Exact(chosen)}
			if done, err := rt.DeleteRecords(cmd.Context(), del); !done || err != nil {
				return err
			}
			refreshZoneCache(cmd.Context(), rt, c, p.Name, domain)
			res := deleteResult{Held: place.Held(), Zone: domain, Records: chosen.Records}
			for _, r := range chosen.Records {
				res.Deleted = append(res.Deleted, r.ID)
			}
			if !chosen.ByID && !chosen.Listed && chosen.Type() != "" {
				res.Type, res.Name = chosen.Type(), chosen.Records[0].Name
			}
			return rt.Render(res, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "record type")
	cmd.Flags().StringVar(&name, "name", "@", "record name relative to the domain (www, @)")
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id (zone|TYPE|name|value), as dns list shows it")
	app.HideFormerRecordFlags(cmd)
	return cmd
}
