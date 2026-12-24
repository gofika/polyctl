package registrar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func (c *commands) domainCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "domain",
		Short: "Inspect registered domains and change their settings",
		Long: c.help("commands",
			c.para("List the domains registered at {name}, and change their nameservers, their transfer lock and their automatic renewal.")),
	}
	ns := &cobra.Command{
		Use:   "ns",
		Short: "Read and set the nameservers of a domain",
		Long:  c.help("commands", c.para("Read and set the nameservers of a domain registered at {name}.")),
	}
	ns.AddCommand(c.nsGetCmd(), c.nsSetCmd())
	cmd.AddCommand(
		c.domainListCmd(),
		c.domainGetCmd(),
		ns,
		c.lockCmd(true),
		c.lockCmd(false),
		c.autorenewCmd(),
		c.checkCmd(),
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
	for _, k := range slices.Sorted(maps.Keys(d.Extra)) {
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

func (c *commands) domainListCmd() *cobra.Command {
	var statuses []string
	long := []string{
		c.para("List the domains registered in the {name} account, with their status, expiry date, automatic renewal, transfer lock, WHOIS privacy and nameservers."),
	}
	if c.StatusHelp != "" {
		long = append(long, app.HelpFill(c.StatusHelp))
	}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the domains registered in the account",
		Long:  c.help("commands", append(long, app.InventoryHelp("domains", c.Name))...),
		Example: c.text(`  polyctl {id} domain list

  # only the domains that are {meaning}
  polyctl {id} domain list --status {statuses}

  # read from {name} again, as JSON
  polyctl {id} domain list --refresh -o json`),
		Args: cobra.NoArgs,
		RunE: app.ListRunE(c.rt, c.ID, func(cmd *cobra.Command, args []string) error {
			name, err := c.rt.ProfileFor(c.ID)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: c.ID, Profile: name, Type: platform.ResDomain}
			rows, cached, err := c.rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				pc, _, err := c.rt.Open(ctx, name, c.ID)
				if err != nil {
					return nil, err
				}
				return pc.Sync(ctx, platform.ResDomain)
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
			slices.SortFunc(domains, func(a, b platform.Domain) int { return strings.Compare(a.Name, b.Name) })
			place := c.at(cmd.Context(), name, "")
			c.rt.Infof("%s", app.ListTitle(output.Count(len(domains), "domain", "domains"), place, cached))
			return c.rt.Render(domainResult{Held: place.Held(), Cached: cached, Domains: domains}, func() output.Grid { return domainGrid(domains) })
		}),
	}
	cmd.Flags().StringSliceVar(&statuses, "status", nil, c.text("only list domains with these statuses, comma-separated: {statuses}"))
	app.FlagValue(cmd.Flags(), "status", "statuses")
	return cmd
}

// loadDomain returns one domain, from the inventory when it is fresh (or
// --offline) and from the API otherwise. The API result is cached.
func (c *commands) loadDomain(ctx context.Context, name string) (*platform.Domain, string, bool, error) {
	profile, err := c.rt.ProfileFor(c.ID)
	if err != nil {
		return nil, "", false, err
	}
	name = platform.NormalizeDomain(name)
	set := inventory.Set{Platform: c.ID, Profile: profile, Type: platform.ResDomain}
	need, err := c.rt.NeedsRefresh(ctx, set)
	if err != nil {
		return nil, profile, false, err
	}
	if !need {
		db, err := c.rt.DB()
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
		if c.rt.Flags.Offline {
			return nil, profile, false, fmt.Errorf("%w: domain %s is not in the local inventory of %s", platform.ErrNotFound, name, c.at(ctx, profile, name))
		}
	}
	rc, _, err := c.open(ctx)
	if err != nil {
		return nil, profile, false, err
	}
	d, err := rc.GetDomain(ctx, name)
	if err != nil {
		return nil, profile, false, c.missing(err, "domain", name, c.at(ctx, profile, name))
	}
	c.cacheDomain(ctx, profile, d)
	return d, profile, false, nil
}

// cacheDomain upserts a domain into the inventory (best effort).
func (c *commands) cacheDomain(ctx context.Context, profile string, d *platform.Domain) {
	db, err := c.rt.DB()
	if err != nil {
		return
	}
	cfg, err := c.rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: c.ID, Profile: profile, Type: platform.ResDomain}
	if err := db.Upsert(ctx, set, app.DomainResources([]platform.Domain{*d})[0], cfg.TTLFor(platform.ResDomain)); err != nil {
		c.rt.Verbosef("warning: cache domain %s: %v", d.Name, err)
	}
	zone := c.Zone(*d)
	zset := inventory.Set{Platform: c.ID, Profile: profile, Type: platform.ResZone}
	if zone.Status != ZoneActive {
		// The platform does not serve its DNS (any more): not a zone to
		// route to.
		if err := db.Delete(ctx, zset, platform.ResZone, zone.ID); err != nil {
			c.rt.Verbosef("warning: forget zone %s: %v", d.Name, err)
		}
		return
	}
	if err := db.Upsert(ctx, zset, app.ZoneResources([]platform.Zone{zone})[0], cfg.TTLFor(platform.ResZone)); err != nil {
		c.rt.Verbosef("warning: cache zone %s: %v", d.Name, err)
	}
}

// refreshDomain re-reads a domain after a mutation and caches it; on
// failure it returns a minimal domain so the command can still render.
func (c *commands) refreshDomain(ctx context.Context, rc Client, profile, name string) *platform.Domain {
	d, err := rc.GetDomain(ctx, name)
	if err != nil {
		c.rt.Verbosef("warning: re-read domain %s: %v", name, err)
		return &platform.Domain{Name: name}
	}
	c.cacheDomain(ctx, profile, d)
	return d
}

func (c *commands) domainGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the details of a registered domain",
		Long: c.help("commands",
			c.para("Show what {name} knows about <domain>: its status, expiry date, automatic renewal, transfer lock, WHOIS privacy and nameservers."),
			app.InventoryHelp("details", c.Name),
			app.DomainArgHelp),
		Example: c.text(`  polyctl {id} domain get example.com

  # read from {name} again
  polyctl {id} domain get example.com --refresh`),
		Args: app.ArgsOrInteractive(c.rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			d, profile, cached, err := c.loadDomain(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			place := c.at(cmd.Context(), profile, d.Name)
			c.rt.Infof("domain %s %s%s", d.Name, place.Via(), output.CacheNote(cached))
			return c.rt.Render(platform.HeldDomain{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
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

func (c *commands) nsGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers of a domain",
		Long: c.help("commands",
			c.para("Show the nameservers of <domain> as they are set at {name}."),
			app.InventoryHelp("nameservers", c.Name),
			app.DomainArgHelp),
		Example: c.text(`  polyctl {id} domain ns get example.com`),
		Args:    app.ArgsOrInteractive(c.rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			d, profile, cached, err := c.loadDomain(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			place := c.at(cmd.Context(), profile, d.Name)
			c.rt.Infof("domain %s %s%s", d.Name, place.Via(), output.CacheNote(cached))
			return c.rt.Render(nameserversResult{Domain: d.Name, Nameservers: d.Nameservers, Held: place.Held()}, func() output.Grid { return nsGrid(d.Nameservers) })
		},
	}
}

func (c *commands) nsSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Replace the nameservers of a domain",
		Long: c.help("commands",
			app.HelpFill(c.text("Replace the nameservers of <domain> at {name} with the ones given.")+" "+app.NameserverHelp+" "+c.NameserverHelp),
			app.NameserverSetHelp),
		Example: c.text(`  polyctl {id} domain ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl {id} domain ns set example.com ns1.example.net,ns2.example.net \
    --dry-run`),
		Args: app.NameserverArgsOrInteractive(c.rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				ns, err := c.rt.PickNameservers(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				args = append(args, ns...)
			}
			ns, err := app.Nameservers(args[1:])
			if err != nil {
				return err
			}
			if err := platform.CheckNameservers(c.ID, ns); err != nil {
				return err
			}
			if c.rt.Flags.Offline {
				return app.ErrOffline
			}
			rc, p, err := c.open(cmd.Context())
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := c.at(cmd.Context(), p.Name, name)
			plan, done, err := c.rt.PlanNameservers(cmd.Context(), c.text("polyctl {id} domain ns set"), place, name, ns, rc.GetDomain)
			if done || err != nil {
				return err
			}
			if !plan.Same() {
				if err := rc.SetNameservers(cmd.Context(), name, ns); err != nil {
					return c.missing(err, "domain", name, place)
				}
			}
			d := c.refreshDomain(cmd.Context(), rc, p.Name, name)
			if len(d.Nameservers) == 0 {
				d.Nameservers = ns
			}
			plan.Said(c.rt)
			return c.rt.Render(nameserversResult{Domain: d.Name, Nameservers: d.Nameservers, Held: place.Held()}, func() output.Grid { return nsGrid(d.Nameservers) })
		},
	}
}

func (c *commands) lockCmd(lock bool) *cobra.Command {
	use, short := "lock <domain>", "Lock a domain against transfers"
	if !lock {
		use, short = "unlock <domain>", "Unlock a domain to allow transfers"
	}
	return &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    c.help("commands", app.DomainLockHelp(lock)),
		Example: c.text("  polyctl {id} domain " + strings.Replace(use, "<domain>", "example.com", 1)),
		Args:    app.ArgsOrInteractive(c.rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			// lock offers the unlocked domains, unlock the locked ones.
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResDomain, func(d platform.Domain) bool {
				return (d.Locked != nil && *d.Locked) != lock
			})
			if err != nil {
				return err
			}
			if c.rt.Flags.Offline {
				return app.ErrOffline
			}
			rc, p, err := c.open(cmd.Context())
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := c.at(cmd.Context(), p.Name, name)
			if done, err := c.rt.WouldWrite(place, app.ResourceChange("domain", name+"/lock", platform.Updated, fmt.Sprintf("locked=%v", lock))); done || err != nil {
				return err
			}
			if err := rc.SetLocked(cmd.Context(), name, lock); err != nil {
				return c.missing(err, "domain", name, place)
			}
			d := c.refreshDomain(cmd.Context(), rc, p.Name, name)
			if d.Locked == nil {
				d.Locked = &lock
			}
			c.rt.Infof("transfer lock of %s set to %v %s", name, lock, place.Via())
			return c.rt.Render(platform.HeldDomain{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func (c *commands) autorenewCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "autorenew <domain> on|off",
		Short:     "Switch the automatic renewal of a domain on or off",
		Long:      c.help("commands", app.DomainAutorenewHelp),
		Example:   c.text("  polyctl {id} domain autorenew example.com on"),
		Args:      app.ArgsOrInteractive(c.rt, 2, nil),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			// A bad on|off is a usage error before anything is read.
			if len(args) > 1 {
				if _, err := app.ParseOnOff(args[1]); err != nil {
					return err
				}
			}
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				var cur *bool
				if d, _, _, err := c.loadDomain(cmd.Context(), args[0]); err == nil {
					cur = d.AutoRenew
				}
				v, err := c.rt.PickOnOff("Automatic renewal of "+args[0], cur)
				if err != nil {
					return err
				}
				args = append(args, v)
			}
			on, err := app.ParseOnOff(args[1])
			if err != nil {
				return err
			}
			if c.rt.Flags.Offline {
				return app.ErrOffline
			}
			rc, p, err := c.open(cmd.Context())
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			place := c.at(cmd.Context(), p.Name, name)
			if done, err := c.rt.WouldWrite(place, app.ResourceChange("domain", name+"/autorenew", platform.Updated, fmt.Sprintf("autorenew=%v", on))); done || err != nil {
				return err
			}
			if err := rc.SetAutoRenew(cmd.Context(), name, on); err != nil {
				return c.missing(err, "domain", name, place)
			}
			d := c.refreshDomain(cmd.Context(), rc, p.Name, name)
			if d.AutoRenew == nil {
				d.AutoRenew = &on
			}
			c.rt.Infof("auto-renew of %s set to %v %s", name, on, place.Via())
			return c.rt.Render(platform.HeldDomain{Domain: d, Held: place.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func (c *commands) checkCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check <name>...",
		Short: "Check whether domain names can be registered, and their price",
		Long: c.help("commands",
			app.HelpFill(c.text("Check whether domain names can be registered at {name}.")+" "+c.CheckHelp),
			`On a terminal, leave the names out to type them.`),
		Example: c.text(`  polyctl {id} domain check example.com example.net`),
		Args:    app.MinArgsOrInteractive(c.rt, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := c.rt.NamesArgs(args)
			if err != nil {
				return err
			}
			if c.rt.Flags.Offline {
				return app.ErrOffline
			}
			// Availability belongs to no account: any profile answers.
			var results any
			var grid output.Grid
			err = c.rt.AnyProfile(c.ID, func() error {
				rc, _, err := c.open(cmd.Context())
				if err != nil {
					return err
				}
				results, grid, err = c.Check(cmd.Context(), c.rt, rc, args)
				return err
			})
			if err != nil {
				return err
			}
			return c.rt.Render(results, func() output.Grid { return grid })
		},
	}
}
