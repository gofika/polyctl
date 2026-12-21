package namecom

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Command returns the `polyctl namecom` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "namecom",
		Short: "Manage name.com domains and their DNS records",
		Long: help("", `Manage the domains registered at name.com, and the DNS records name.com
hosts for them.`,
			`Start here:
  polyctl namecom domain list        list your domains
  polyctl namecom dns list <domain>  list the DNS records of a domain
  polyctl namecom whoami             check the credentials`,
			app.PlatformAccountHelp("name.com account")),
	}
	cmd.AddCommand(
		app.WhoamiCommand(rt, platform.NameCom, `name.com answers with the user name, the environment (production or
test) and the time of its server.`),
		newDomainCmd(rt), newDNSCmd(rt))
	return cmd
}

// --- shared helpers ---------------------------------------------------------

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/namecom.md with the
// details ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/namecom.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// open resolves the name.com profile and opens an authenticated client.
func open(ctx context.Context, rt *app.Runtime) (*Client, platform.Profile, error) {
	if rt.Flags.Offline {
		return nil, platform.Profile{}, app.ErrOffline
	}
	c, p, err := rt.OpenFor(ctx, platform.NameCom)
	if err != nil {
		return nil, p, err
	}
	nc, ok := c.(*Client)
	if !ok {
		return nil, p, fmt.Errorf("profile %q did not open a name.com client", p.Name)
	}
	return nc, p, nil
}

// at is the place of domain, "" for the account as a whole: the login and
// its name.com account.
func at(ctx context.Context, rt *app.Runtime, profile, domain string) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.NameCom, Profile: profile, Domain: platform.NormalizeDomain(domain)})
}

// warnInventory reports a failed inventory write-through. The remote change
// has already succeeded at that point, so the command still succeeds, but
// the user must know the cache now lags behind name.com.
func warnInventory(rt *app.Runtime, err error) {
	if err != nil {
		rt.Infof("warning: could not update local inventory: %v (run `polyctl sync --platform namecom`)", err)
	}
}

// storeDomain upserts a domain into the inventory. The zone view is upserted
// only while name.com serves the domain's DNS; otherwise any stale zone row
// is deleted so neutral domain routing stops seeing name.com as an owner.
func storeDomain(ctx context.Context, rt *app.Runtime, profile string, d *platform.Domain) error {
	if d == nil {
		return nil
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	if err := db.Upsert(ctx, inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResDomain},
		app.DomainResources([]platform.Domain{*d})[0], cfg.TTLFor(platform.ResDomain)); err != nil {
		return fmt.Errorf("domain %s: %w", d.Name, err)
	}
	z := zoneFromDomain(d.Name, d.Nameservers)
	zset := inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResZone}
	if z.Status != zoneActive {
		if err := db.Delete(ctx, zset, platform.ResZone, z.ID); err != nil {
			return fmt.Errorf("zone %s: %w", z.ID, err)
		}
		return nil
	}
	if err := db.Upsert(ctx, zset, app.ZoneResources([]platform.Zone{z})[0], cfg.TTLFor(platform.ResZone)); err != nil {
		return fmt.Errorf("zone %s: %w", z.ID, err)
	}
	return nil
}

// storeRecord upserts a record into the inventory.
func storeRecord(ctx context.Context, rt *app.Runtime, profile, domain string, r *platform.Record) error {
	if r == nil {
		return nil
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	if err := db.Upsert(ctx, inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResDNSRecord},
		app.RecordResources(domain, domain, []platform.Record{*r})[0], cfg.TTLFor(platform.ResDNSRecord)); err != nil {
		return fmt.Errorf("record %s: %w", r.ID, err)
	}
	return nil
}

// loadDomain returns a domain from the inventory or the API according to
// --refresh/--offline/TTL, caching a fresh fetch.
func loadDomain(ctx context.Context, rt *app.Runtime, profile, name string) (*platform.Domain, bool, error) {
	name = platform.NormalizeDomain(name)
	set := inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResDomain}
	need, err := rt.NeedsRefresh(ctx, set)
	if err != nil {
		return nil, false, err
	}
	db, err := rt.DB()
	if err != nil {
		return nil, false, err
	}
	if !need {
		if r, err := db.Get(ctx, set, platform.ResDomain, name); err == nil {
			var d platform.Domain
			if err := r.Decode(&d); err == nil {
				return &d, true, nil
			}
		} else if rt.Flags.Offline {
			return nil, true, fmt.Errorf("%w: domain %q is not in the local inventory of %s", platform.ErrNotFound, name, at(ctx, rt, profile, name))
		}
	}
	c, _, err := open(ctx, rt)
	if err != nil {
		return nil, false, err
	}
	d, err := c.GetDomain(ctx, name)
	if err != nil {
		return nil, false, err
	}
	warnInventory(rt, storeDomain(ctx, rt, profile, d))
	return d, false, nil
}

func domainGrid(domains []platform.Domain) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "EXPIRES", "AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}, Empty: "no domains",
		Optional: []string{"AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}}
	for _, d := range domains {
		g.Rows = append(g.Rows, []string{d.Name, d.ExpiresAt, output.Str(d.AutoRenew), output.Str(d.Locked), output.Str(d.Privacy), strings.Join(d.Nameservers, ",")})
	}
	return g
}

func domainKV(d *platform.Domain) output.Grid {
	pairs := []string{
		"DOMAIN", d.Name,
		"STATUS", d.Status,
		"EXPIRES", d.ExpiresAt,
		"AUTORENEW", output.Str(d.AutoRenew),
		"LOCKED", output.Str(d.Locked),
		"PRIVACY", output.Str(d.Privacy),
		"NAMESERVERS", strings.Join(d.Nameservers, ","),
	}
	if v, ok := d.Extra["createDate"]; ok {
		pairs = append(pairs, "CREATED", output.Str(v))
	}
	if v, ok := d.Extra["renewalPrice"]; ok {
		pairs = append(pairs, "RENEWAL PRICE", output.Str(v))
	}
	return output.KV(pairs...)
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}, Empty: "no records"}
	for _, r := range recs {
		content := r.Value
		if r.Priority != nil {
			content = fmt.Sprintf("%d %s", *r.Priority, r.Value)
		}
		g.Rows = append(g.Rows, []string{r.Name, r.Type, content, platform.TTLLabel(platform.NameCom, r), r.ID})
	}
	return g
}

// --- result types (json/yaml) ------------------------------------------------

type domainListResult struct {
	platform.Held `yaml:",inline"`

	Cached  bool              `json:"cached" yaml:"cached"`
	Domains []platform.Domain `json:"domains" yaml:"domains"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r domainListResult) ListRows() any { return r.Domains }

type domainResult struct {
	platform.Held `yaml:",inline"`

	Cached bool             `json:"cached" yaml:"cached"`
	Domain *platform.Domain `json:"domain" yaml:"domain"`
}

type nameserversResult struct {
	platform.Held `yaml:",inline"`

	Cached      bool     `json:"cached" yaml:"cached"`
	Domain      string   `json:"domain" yaml:"domain"`
	Nameservers []string `json:"nameservers" yaml:"nameservers"`
}

type availabilityResult struct {
	Profile string         `json:"profile" yaml:"profile"`
	Results []Availability `json:"results" yaml:"results"`
}

type recordsResult struct {
	platform.Held `yaml:",inline"`

	Cached  bool              `json:"cached" yaml:"cached"`
	Domain  string            `json:"domain" yaml:"domain"`
	Records []platform.Record `json:"records" yaml:"records"`
}

// --- domain -----------------------------------------------------------------

func newDomainCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Inspect registered domains and change their settings",
		Long: help("commands", `List the domains registered at name.com, and change their nameservers,
their transfer lock and their automatic renewal.`),
	}
	ns := &cobra.Command{
		Use:   "ns",
		Short: "Read and set the nameservers of a domain",
		Long:  help("commands", `Read and set the nameservers of a domain registered at name.com.`),
	}
	ns.AddCommand(newDomainNSGetCmd(rt), newDomainNSSetCmd(rt))
	cmd.AddCommand(
		newDomainListCmd(rt),
		newDomainGetCmd(rt),
		ns,
		newDomainLockCmd(rt, true),
		newDomainLockCmd(rt, false),
		newDomainAutorenewCmd(rt),
		newDomainCheckCmd(rt),
	)
	return cmd
}

func newDomainListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the domains registered in the account",
		Long: help("commands", `List the domains registered in the name.com account, with their expiry
date, automatic renewal, transfer lock, WHOIS privacy and nameservers.`,
			app.InventoryHelp("domains", "name.com")),
		Example: `  polyctl namecom domain list

  # read from name.com again, as JSON
  polyctl namecom domain list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.NameCom, func(cmd *cobra.Command, args []string) error {
			profile, err := rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResDomain}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, _, err := open(ctx, rt)
				if err != nil {
					return nil, err
				}
				return c.Sync(ctx, platform.ResDomain)
			})
			if err != nil {
				return err
			}
			domains := make([]platform.Domain, 0, len(rows))
			for _, r := range rows {
				var d platform.Domain
				if err := r.Decode(&d); err != nil {
					return fmt.Errorf("decode cached domain %s: %w", r.ID, err)
				}
				domains = append(domains, d)
			}
			sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
			place := at(cmd.Context(), rt, profile, "")
			rt.Infof("%s", app.ListTitle(output.Count(len(domains), "domain", "domains"), place, cached))
			return rt.Render(domainListResult{Held: place.Held(), Cached: cached, Domains: domains}, func() output.Grid {
				return domainGrid(domains)
			})
		}),
	}
}

func newDomainGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the details of a registered domain",
		Long: help("commands", `Show what name.com knows about <domain>: its status, expiry date,
automatic renewal, transfer lock, WHOIS privacy and nameservers.`,
			app.InventoryHelp("details", "name.com"),
			app.DomainArgHelp),
		Example: `  polyctl namecom domain get example.com

  # read from name.com again
  polyctl namecom domain get example.com --refresh`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			profile, err := rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			d, cached, err := loadDomain(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, profile, d.Name)
			rt.Infof("domain %s %s%s", d.Name, place.Via(), output.CacheNote(cached))
			return rt.Render(domainResult{Held: place.Held(), Cached: cached, Domain: d}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainNSGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers of a domain",
		Long: help("commands", `Show the nameservers of <domain> as they are set at name.com.`,
			app.InventoryHelp("nameservers", "name.com"),
			app.DomainArgHelp),
		Example: `  polyctl namecom domain ns get example.com`,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			profile, err := rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			d, cached, err := loadDomain(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, profile, d.Name)
			rt.Infof("domain %s %s%s", d.Name, place.Via(), output.CacheNote(cached))
			res := nameserversResult{Held: place.Held(), Cached: cached, Domain: d.Name, Nameservers: d.Nameservers}
			return rt.Render(res, func() output.Grid {
				g := output.Grid{Headers: []string{"NAMESERVER"}, Empty: "no nameservers"}
				for _, n := range d.Nameservers {
					g.Rows = append(g.Rows, []string{n})
				}
				return g
			})
		},
	}
}

func newDomainNSSetCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Replace the nameservers of a domain",
		Long: help("commands", "Replace the nameservers of <domain> at name.com with the ones given.\n"+app.NameserverHelp,
			app.NameserverSetHelp),
		Example: `  polyctl namecom domain ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl namecom domain ns set example.com ns1.example.net --dry-run`,
		Args: app.NameserverArgsOrInteractive(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResDomain, nil)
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
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, p.Name, args[0])
			if done, err := rt.WouldWrite(place, app.NameserverChange(args[0], ns)); done || err != nil {
				return err
			}
			d, err := c.SetNameserversDomain(cmd.Context(), args[0], ns)
			if err != nil {
				return err
			}
			warnInventory(rt, storeDomain(cmd.Context(), rt, p.Name, d))
			rt.Infof("nameservers of %s set to %s %s", d.Name, strings.Join(d.Nameservers, ","), place.Via())
			res := nameserversResult{Held: place.Held(), Domain: d.Name, Nameservers: d.Nameservers}
			return rt.Render(res, func() output.Grid {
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

func newDomainLockCmd(rt *app.Runtime, lock bool) *cobra.Command {
	use, short := "unlock <domain>", "Unlock a domain to allow transfers"
	if lock {
		use, short = "lock <domain>", "Lock a domain against transfers"
	}
	return &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    help("commands", app.DomainLockHelp(lock)),
		Example: "  polyctl namecom domain " + strings.Replace(use, "<domain>", "example.com", 1),
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			// lock offers the unlocked domains, unlock the locked ones.
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResDomain, func(d platform.Domain) bool {
				return (d.Locked != nil && *d.Locked) != lock
			})
			if err != nil {
				return err
			}
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, p.Name, args[0])
			if done, err := rt.WouldWrite(place, app.ResourceChange("domain", platform.NormalizeDomain(args[0])+"/lock", platform.Updated, fmt.Sprintf("locked=%v", lock))); done || err != nil {
				return err
			}
			d, err := c.SetLock(cmd.Context(), args[0], lock)
			if err != nil {
				return err
			}
			warnInventory(rt, storeDomain(cmd.Context(), rt, p.Name, d))
			rt.Infof("transfer lock of %s set to %s %s", d.Name, output.Str(d.Locked), place.Via())
			return rt.Render(domainResult{Held: place.Held(), Domain: d}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainAutorenewCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:       "autorenew <domain> on|off",
		Short:     "Switch the automatic renewal of a domain on or off",
		Long:      help("commands", app.DomainAutorenewHelp),
		Example:   "  polyctl namecom domain autorenew example.com on",
		Args:      app.ArgsOrInteractive(rt, 2, nil),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			// A bad on|off is a usage error before anything is read.
			if len(args) > 1 {
				if _, err := app.ParseOnOff(args[1]); err != nil {
					return err
				}
			}
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				profile, err := rt.ProfileFor(platform.NameCom)
				if err != nil {
					return err
				}
				var cur *bool
				if d, _, err := loadDomain(cmd.Context(), rt, profile, args[0]); err == nil {
					cur = d.AutoRenew
				}
				v, err := rt.PickOnOff("Automatic renewal of "+args[0], cur)
				if err != nil {
					return err
				}
				args = append(args, v)
			}
			enabled, err := app.ParseOnOff(args[1])
			if err != nil {
				return err
			}
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			place := at(cmd.Context(), rt, p.Name, args[0])
			if done, err := rt.WouldWrite(place, app.ResourceChange("domain", platform.NormalizeDomain(args[0])+"/autorenew", platform.Updated, fmt.Sprintf("autorenew=%v", enabled))); done || err != nil {
				return err
			}
			d, err := c.SetAutorenew(cmd.Context(), args[0], enabled)
			if err != nil {
				return err
			}
			warnInventory(rt, storeDomain(cmd.Context(), rt, p.Name, d))
			rt.Infof("auto-renew of %s set to %s %s", d.Name, output.Str(d.AutoRenew), place.Via())
			return rt.Render(domainResult{Held: place.Held(), Domain: d}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainCheckCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "check <name>...",
		Short: "Check whether domain names can be registered, and their price",
		Long: help("commands", `Check whether domain names can be registered at name.com. For each
name the table says whether it can be bought, whether it is a premium
name, and what the purchase and the renewal cost.`,
			`On a terminal, leave the names out to type them.`),
		Example: `  polyctl namecom domain check example.com example.net`,
		Args:    app.MinArgsOrInteractive(rt, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.NamesArgs(args)
			if err != nil {
				return err
			}
			// Availability belongs to no account: any profile answers.
			var profile string
			var results []Availability
			err = rt.AnyProfile(platform.NameCom, func() error {
				c, p, err := open(cmd.Context(), rt)
				if err != nil {
					return err
				}
				profile = p.Name
				results, err = c.CheckAvailability(cmd.Context(), args)
				return err
			})
			if err != nil {
				return err
			}
			return rt.Render(availabilityResult{Profile: profile, Results: results}, func() output.Grid {
				g := output.Grid{Headers: []string{"DOMAIN", "PURCHASABLE", "PREMIUM", "PRICE", "RENEWAL", "TYPE"}, Empty: "no results",
					Optional: []string{"PRICE", "RENEWAL", "TYPE"}}
				for _, r := range results {
					price, renewal := "", ""
					if r.Purchasable {
						price = fmt.Sprintf("%.2f", r.PurchasePrice)
						renewal = fmt.Sprintf("%.2f", r.RenewalPrice)
					}
					g.Rows = append(g.Rows, []string{r.DomainName, fmt.Sprint(r.Purchasable), fmt.Sprint(r.Premium), price, renewal, r.PurchaseType})
				}
				return g
			})
		},
	}
}

// --- dns --------------------------------------------------------------------

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage the DNS records name.com hosts for a domain",
		Long: help("commands", `List, create, update and delete the DNS records name.com hosts for a
domain.`,
			`To work by domain on any platform, or to bring records to a wanted
state, use "polyctl dns".`),
	}
	cmd.AddCommand(newDNSListCmd(rt), newDNSCreateCmd(rt), newDNSUpdateCmd(rt), newDNSDeleteCmd(rt))
	return cmd
}

func newDNSListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <domain>",
		Short: "List the DNS records of a domain",
		Long: help("commands", `List the DNS records name.com hosts for <domain>, sorted by name and
type.`,
			app.InventoryHelp("records", "name.com"),
			app.DomainArgHelp),
		Example: `  polyctl namecom dns list example.com

  # only the A records of www
  polyctl namecom dns list example.com --name www --type A

  # read from name.com again, as JSON
  polyctl namecom dns list example.com --refresh -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			profile, err := rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.NameCom, Profile: profile, Type: platform.ResDNSRecord, Scope: domain}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, _, err := open(ctx, rt)
				if err != nil {
					return nil, err
				}
				recs, err := c.ListRecords(ctx, domain)
				if err != nil {
					return nil, err
				}
				return app.RecordResources(domain, domain, recs), nil
			})
			if err != nil {
				return err
			}
			var recs []platform.Record
			for _, r := range rows {
				var rec platform.Record
				if err := r.Decode(&rec); err != nil {
					return fmt.Errorf("decode cached record %s: %w", r.ID, err)
				}
				recs = append(recs, rec)
			}
			if name != "" {
				recs = app.MatchRecords(recs, platform.FQDN(name, domain), typ, "")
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
			place := at(cmd.Context(), rt, profile, domain)
			rt.Infof("zone %s %s%s", domain, place.Via(), output.CacheNote(cached))
			return rt.Render(recordsResult{Held: place.Held(), Cached: cached, Domain: domain, Records: recs}, func() output.Grid {
				return recordGrid(recs)
			})
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only list records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only list records of this name: www, @ for the apex, or a full name")
	rt.EmptyAnswer(cmd, func(args []string) any { return recordsResult{Domain: app.Arg(args, 0)} })
	return cmd
}

func newDNSCreateCmd(rt *app.Runtime) *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "create <domain> <name> <type> <value>",
		Short: "Create one DNS record",
		Long: help("commands", `Create one DNS record of <domain>. The records the name already has
are kept.`,
			app.RecordArgsHelp("domain"),
			app.PlatformRecordTypesHelp(platform.NameCom),
			app.RecordAskHelp("domain")),
		Example: `  # an A record for www
  polyctl namecom dns create example.com www A 203.0.113.10

  # an MX record with its priority
  polyctl namecom dns create example.com @ MX "10 mail.example.com"

  # a TXT record at the apex; quote a value that contains spaces
  polyctl namecom dns create example.com @ TXT "v=spf1 mx -all"`,
		Args:              app.RecordArgsOrInteractive(rt, 1, 1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.NameCom), platform.NameCom),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>) or, in the
			// former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: 1, Platform: platform.NameCom, Creates: true})
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.NameCom, platform.ResZone, nil)
			if err != nil {
				// The record cannot be created without a zone.
				return app.RequiredPick(err, "<domain>")
			}
			domain := platform.NormalizeDomain(args[0])
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.NameCom, Zone: domain,
				Existing: func() ([]platform.Record, error) { return c.ListRecords(cmd.Context(), domain) }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			v := checked[0]
			rec := platform.Record{ZoneID: domain, Name: platform.FQDN(in.Name, domain), Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
			place := at(cmd.Context(), rt, p.Name, domain)
			if done, err := rt.WouldWrite(place, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Created, Detail: rec.Value}); done || err != nil {
				return err
			}
			out, err := c.CreateRecord(cmd.Context(), domain, rec)
			if err != nil {
				return err
			}
			warnInventory(rt, storeRecord(cmd.Context(), rt, p.Name, domain, out))
			rt.Infof("created %s %s -> %s (id %s) %s", out.Name, out.Type, out.Value, out.ID, place.Via())
			return rt.Render(recordsResult{Held: place.Held(), Domain: domain, Records: []platform.Record{*out}}, func() output.Grid {
				return recordGrid([]platform.Record{*out})
			})
		},
	}
	app.FormerRecordFlags(cmd, false)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the record, at least 300; 0 means the default of name.com")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	return cmd
}

// recordTargetForm is the form of update and delete: the record by name,
// --id, or the former <record-id> after the first argument.
var recordTargetForm = app.RecordTargetForm{FormerID: true}

// recordTargetHelp says how update and delete find their record.
var recordTargetHelp = recordTargetForm.Help("domain", "polyctl namecom dns list")

// recordIDMatches reports whether id names r: a name.com record id is a
// number, and "0123" is the record 123.
func recordIDMatches(id string, r platform.Record) bool {
	n, err := parseRecordID(id)
	return err == nil && strconv.FormatInt(n, 10) == r.ID
}

func newDNSUpdateCmd(rt *app.Runtime) *cobra.Command {
	var typ, name, value, id string
	var ttl, priority int
	changeFlags := []string{"value", "ttl", "priority", "name", "type"}
	cmd := &cobra.Command{
		Use:   "update <domain> [<name> [<type> [<value>]]]",
		Short: "Update one DNS record in place",
		Long: help("commands", `Update one DNS record of <domain>: the record of <name>, or the one of
--id. Only what you give with a flag changes.`,
			`The arguments <type> and <value> say which record you mean; the flags
--type and --value say what it becomes.`,
			recordTargetHelp,
			app.RecordUpdateHelp("domain")),
		Example: `  # a new value for the record of www
  polyctl namecom dns update example.com www --value 203.0.113.20

  # one of several A records, named by its value
  polyctl namecom dns update example.com www A 203.0.113.10 \
    --value 203.0.113.20

  # a new priority for the MX record of the apex
  polyctl namecom dns update example.com @ MX --priority 20

  # one record by the id that dns list shows
  polyctl namecom dns update example.com --id 12345 --ttl 600`,
		Args:              recordTargetForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordTargetForm.Complete(rt, app.CompleteDomainArg(rt, platform.NameCom), platform.NameCom),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			changes, err := rt.RecordChanges(cmd, changeFlags...)
			if err != nil {
				return err
			}
			if err := app.CheckRecordChange(cmd, platform.NameCom, target.TypeOf()); err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			existing, err := c.ListRecords(cmd.Context(), domain)
			if err != nil {
				return err
			}
			chosen, err := rt.SelectRecords(target.Select(app.RecordSelect{Zone: domain, Records: existing, ID: id, IDMatches: recordIDMatches, One: true, Verb: "Update", Grid: recordGrid}))
			if err != nil {
				return err
			}
			cur := chosen.Records[0]
			rec := cur
			if !changes {
				if rec.Value, err = rt.AskNewRecordValue(platform.NameCom, cur); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("type") {
				rec.Type = strings.ToUpper(typ)
			}
			if cmd.Flags().Changed("name") {
				rec.Name = platform.FQDN(name, domain)
			}
			if cmd.Flags().Changed("value") {
				rec.Value = value
			}
			if cmd.Flags().Changed("ttl") {
				rec.TTL = ttl
			}
			if cmd.Flags().Changed("priority") {
				pr := priority
				rec.Priority = &pr
			}
			if err := app.CheckRecordUpdate(cmd, platform.NameCom, cur, &rec); err != nil {
				return err
			}
			place := at(cmd.Context(), rt, p.Name, domain)
			if done, err := rt.WouldWrite(place, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Updated, ID: cur.ID, Detail: platform.RecordUpdateNote(platform.NameCom, cur, rec)}); done || err != nil {
				return err
			}
			out, err := c.UpdateRecord(cmd.Context(), domain, rec)
			if err != nil {
				return err
			}
			warnInventory(rt, storeRecord(cmd.Context(), rt, p.Name, domain, out))
			rt.Infof("updated %s %s (id %s): %s %s", cur.Name, cur.Type, out.ID, platform.RecordUpdateNote(platform.NameCom, cur, *out), place.Via())
			return rt.Render(recordsResult{Held: place.Held(), Domain: domain, Records: []platform.Record{*out}}, func() output.Grid {
				return recordGrid([]platform.Record{*out})
			})
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "update the one record with this id, as dns list shows it")
	cmd.Flags().StringVar(&typ, "type", "", "new record type")
	cmd.Flags().StringVar(&name, "name", "", "new record name: www, or @ for the apex")
	cmd.Flags().StringVar(&value, "value", "", "new record value")
	cmd.Flags().IntVar(&ttl, "ttl", 0, "new TTL of the record, at least 300")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "new priority of an MX record")
	return cmd
}

// deleteResult is the output of dns delete. DeletedID is the id of the
// record when one was deleted, as the command printed it when it took one
// record id.
type deleteResult struct {
	platform.Held `yaml:",inline"`

	Domain    string            `json:"domain" yaml:"domain"`
	DeletedID string            `json:"deleted_id,omitempty" yaml:"deleted_id,omitempty"`
	Records   []platform.Record `json:"records" yaml:"records"`
}

func newDNSDeleteCmd(rt *app.Runtime) *cobra.Command {
	var id string
	cmd := &cobra.Command{
		Use:   "delete <domain> [<name> [<type> [<value>]]]",
		Short: "Delete the DNS records of a name, or one record by --id",
		Long: help("commands", `Delete the records of <name> in <domain>, or the one record of --id.`,
			recordTargetHelp,
			app.RecordDeleteHelp("domain")),
		Example: `  # every record of www, when they all have one type
  polyctl namecom dns delete example.com www

  # the A records of www; several are confirmed first
  polyctl namecom dns delete example.com www A

  # only the record with this value
  polyctl namecom dns delete example.com www A 203.0.113.10

  # one record by the id that dns list shows
  polyctl namecom dns delete example.com --id 12345`,
		Args:              recordTargetForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordTargetForm.Complete(rt, app.CompleteDomainArg(rt, platform.NameCom), platform.NameCom),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args, platform.NameCom, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			c, p, err := open(cmd.Context(), rt)
			if err != nil {
				return err
			}
			existing, err := c.ListRecords(cmd.Context(), domain)
			if err != nil {
				return err
			}
			zone := platform.Zone{ID: domain, Name: domain}
			sel := target.Select(app.RecordSelect{Zone: domain, Records: existing, ID: id, IDMatches: recordIDMatches, Verb: "Delete", Grid: recordGrid})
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
			res := deleteResult{Held: place.Held(), Domain: domain, Records: chosen.Records}
			if len(chosen.Records) == 1 {
				res.DeletedID = chosen.Records[0].ID
			}
			return rt.Render(res, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id, as dns list shows it")
	return cmd
}
