package cloudflare

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Command returns the `polyctl cloudflare` command tree. The command is
// named after the platform id, like every other tree; `cf` is kept as an
// alias because the platform id itself accepts that short form.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "cloudflare",
		Aliases: []string{"cf"},
		Short:   "Manage Cloudflare zones, DNS, cache, rules and R2 (alias: cf)",
		Long: help("", `Manage Cloudflare resources: zones and their settings, cache and
redirect rules, the edge cache, R2 custom domains, and DNS records with
Cloudflare's options. "polyctl cf" is a short name for the same.`,
			`Start here:
  polyctl cloudflare zone list           list your zones
  polyctl cloudflare dns list <zone>     list the DNS records of a zone
  polyctl cloudflare cache purge <zone>  purge cached content of a zone`,
			`<zone> is a zone name (example.com) or a zone id.`,
			app.PlatformAccountHelp("Cloudflare login"),
			`Accounts:
  A login works on every Cloudflare account its credentials see; none
  is a default. Lists and lookups cover all of them. A new zone goes to
  the account --account <name|id> names, else to the only enabled one;
  with several, a terminal lists them and scripts pass --account.`,
			`A zone or bucket name that several accounts hold is asked about on a
terminal. In scripts it is exit code 5: pass --account, or the zone id.`),
	}
	cmd.AddCommand(
		app.WhoamiCommand(rt, platform.Cloudflare, `For an API token the output has the id, the status and the expiry of
the token; for a browser login, the scopes that were granted. It also
names the disabled accounts of the login.`),
		newR2Cmd(rt), newAccountCmd(rt))
	// The commands that work on zones take --account.
	for _, c := range []*cobra.Command{newZoneCmd(rt), newDNSCmd(rt), newCacheCmd(rt), newRedirectCmd(rt), newDevModeCmd(rt), newSSLModeCmd(rt)} {
		addAccountFlag(rt, c)
		cmd.AddCommand(c)
	}
	return cmd
}

// --- shared helpers --------------------------------------------------------

// session is an opened Cloudflare client with its profile name.
type session struct {
	client  *Client
	profile string
}

func open(ctx context.Context, rt *app.Runtime) (*session, error) {
	c, p, err := rt.OpenFor(ctx, platform.Cloudflare)
	if err != nil {
		return nil, err
	}
	cc, ok := c.(*Client)
	if !ok {
		return nil, fmt.Errorf("unexpected client type %T", c)
	}
	return &session{client: cc, profile: p.Name}, nil
}

// zoneSet is the inventory set holding the zones of a profile.
func zoneSet(profile string) inventory.Set {
	return inventory.Set{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResZone}
}

// recordSet is the inventory set holding the records of one zone.
func recordSet(profile, zoneID string) inventory.Set {
	return inventory.Set{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResDNSRecord, Scope: zoneID}
}

// cachedZones returns the zones of the resolved profile in the scope of
// the call (the enabled accounts, or the one of --account) honouring
// --refresh/--offline/TTL, and whether they came from the cache. The zones
// of a disabled account are read live and not stored.
func cachedZones(ctx context.Context, rt *app.Runtime) ([]platform.Zone, acctScope, bool, error) {
	profile, err := rt.ProfileFor(platform.Cloudflare)
	if err != nil {
		return nil, acctScope{}, false, err
	}
	sc, err := profileScope(ctx, rt, profile)
	if err != nil {
		return nil, acctScope{profile: profile}, false, err
	}
	if sc.live {
		s, err := open(ctx, rt)
		if err != nil {
			return nil, sc, false, err
		}
		zones, err := s.client.pin(sc.pin).ListZones(ctx)
		return zones, sc, false, err
	}
	rows, cached, err := rt.EnsureSet(ctx, zoneSet(profile), func(ctx context.Context) ([]platform.Resource, error) {
		s, err := open(ctx, rt)
		if err != nil {
			return nil, err
		}
		// One listing covers every enabled account.
		return s.client.Sync(ctx, platform.ResZone)
	})
	if err != nil {
		return nil, sc, cached, err
	}
	zones := make([]platform.Zone, 0, len(rows))
	for _, r := range rows {
		var z platform.Zone
		if err := r.Decode(&z); err != nil {
			return nil, sc, cached, fmt.Errorf("decode cached zone %s: %w", r.ID, err)
		}
		if !sc.keeps(rowAccount(r)) {
			continue
		}
		zones = append(zones, z)
	}
	return zones, sc, cached, nil
}

// resolveZone finds a zone by name or id in the scope of the call, in the
// profile that holds it (app.Runtime.ProfileHolding):
// inventory first, then remotely (unless --offline). A remote hit is stored
// in the inventory unless its account is disabled. A name that several
// accounts of the scope hold a zone of is a pick in the interactive flow
// and ambiguous (exit code 5) otherwise.
//
// An empty arg (the <zone> left out in the interactive flow) is asked for
// among the zones of the scope.
func resolveZone(ctx context.Context, rt *app.Runtime, arg string) (*platform.Zone, string, error) {
	// The zone of every profile is a candidate: the profile that holds the
	// zone named or picked is the one the command works with.
	if arg == "" && rt.Flags.Profile == "" && rt.Interactive() {
		if names, err := rt.ListProfiles(platform.Cloudflare); err == nil && len(names) > 1 {
			if arg, err = pickRoutedZone(ctx, rt); err != nil {
				return nil, "", err
			}
		}
	}
	if arg != "" {
		if _, err := rt.ProfileHolding(ctx, platform.Cloudflare, arg, platform.ResZone); err != nil {
			return nil, "", err
		}
	}
	zones, sc, _, err := cachedZones(ctx, rt)
	profile := sc.profile
	if err != nil {
		return nil, profile, err
	}
	if arg == "" {
		if arg, err = pickCachedZone(rt, zones, sc); err != nil {
			return nil, profile, err
		}
	}
	switch found := matchZones(zones, arg); len(found) {
	case 0:
	case 1:
		return &found[0], profile, nil
	default:
		cands := make([]zoneCand, 0, len(found))
		for _, z := range found {
			cands = append(cands, candOfZone(profile, z))
		}
		z, err := app.OneOf(rt, ambiguousZone(platform.NormalizeDomain(arg), cands, true), found, func(z platform.Zone) string { return candOfZone(profile, z).cells() })
		if err != nil {
			return nil, profile, err
		}
		return &z, profile, nil
	}
	if rt.Flags.Offline {
		return nil, profile, fmt.Errorf("%w: zone %q is not in the local inventory (profile %s)", platform.ErrNotFound, arg, profile)
	}
	s, err := open(ctx, rt)
	if err != nil {
		return nil, profile, err
	}
	az, err := findLiveZone(ctx, rt, s.client.api, sc, arg)
	if err != nil {
		return nil, profile, err
	}
	z := toZone(*az)
	if cacheable(rt, profile, az.Account.ID) {
		if db, err := rt.DB(); err == nil {
			cfg, _ := rt.Config()
			_ = db.Upsert(ctx, zoneSet(profile), zoneResources([]platform.Zone{z})[0], cfg.TTLFor(platform.ResZone))
		}
	}
	return &z, profile, nil
}

// matchZones returns the zone of the id arg, or the zones named arg.
func matchZones(zones []platform.Zone, arg string) []platform.Zone {
	name := platform.NormalizeDomain(arg)
	var named []platform.Zone
	for _, z := range zones {
		if z.ID == arg {
			return []platform.Zone{z}
		}
		if platform.NormalizeDomain(z.Name) == name {
			named = append(named, z)
		}
	}
	return named
}

// mutationSession rejects --offline and opens the client.
func mutationSession(ctx context.Context, rt *app.Runtime) (*session, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	return open(ctx, rt)
}

func cacheNote(cached bool) string {
	if cached {
		return " (local inventory)"
	}
	return ""
}

// --- output shapes ---------------------------------------------------------

type zoneListResult struct {
	Profile string          `json:"profile" yaml:"profile"`
	Cached  bool            `json:"cached" yaml:"cached"`
	Zones   []platform.Zone `json:"zones" yaml:"zones"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r zoneListResult) ListRows() any { return r.Zones }

// heldBy is the part of a result that says which login and which account
// the zone was read or changed through.
type heldBy struct {
	Profile     string `json:"profile" yaml:"profile"`
	Account     string `json:"account,omitempty" yaml:"account,omitempty"`
	AccountName string `json:"account_name,omitempty" yaml:"account_name,omitempty"`
}

func heldByOf(t platform.Target) heldBy {
	return heldBy{Profile: t.Profile, Account: t.Account, AccountName: t.AccountName}
}

// zoneTarget is the target of a command that works on z, a zone of the
// login of profile: the account is the one that holds the zone.
func zoneTarget(ctx context.Context, rt *app.Runtime, profile string, z platform.Zone) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.Cloudflare, Profile: profile, Account: zoneAccount(z), AccountName: zoneAccountName(z), Domain: z.Name})
}

type zoneResult struct {
	heldBy `yaml:",inline"`

	Zone *platform.Zone `json:"zone" yaml:"zone"`
}

type recordsResult struct {
	heldBy  `yaml:",inline"`
	Zone    *platform.Zone    `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

// zoneAccounts are the places of the accounts of the zones of a profile, by
// account id.
func zoneAccounts(ctx context.Context, rt *app.Runtime, profile string, zones []platform.Zone) map[string]platform.Target {
	out := map[string]platform.Target{}
	for _, z := range zones {
		if acc := zoneAccount(z); out[acc].Platform == "" {
			t := zoneTarget(ctx, rt, profile, z)
			t.Domain = ""
			out[acc] = t
		}
	}
	return out
}

// zoneGrid lists zones of the accounts at (zoneAccounts). The account of a
// zone is context: it is a column when the zones are of several accounts,
// and in the title otherwise.
func zoneGrid(zones []platform.Zone, at map[string]platform.Target) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "ACCOUNT", "STATUS", "PLAN", "NAMESERVERS", "ID"}, Empty: "no zones",
		Context: []string{"ACCOUNT"}, Said: []string{"ACCOUNT"}, Optional: []string{"PLAN", "NAMESERVERS"}}
	for _, z := range zones {
		g.Rows = append(g.Rows, []string{z.Name, at[zoneAccount(z)].AccountLabel(), z.Status, output.Str(z.Extra["plan"]), strings.Join(z.Nameservers, ","), z.ID})
	}
	return g
}

func zoneKV(z *platform.Zone) output.Grid {
	return output.KV(
		"name", z.Name,
		"id", z.ID,
		"status", z.Status,
		"plan", output.Str(z.Extra["plan"]),
		"paused", output.Str(z.Extra["paused"]),
		"account_id", output.Str(z.Extra["account_id"]),
		"account_name", output.Str(z.Extra["account_name"]),
		"nameservers", strings.Join(z.Nameservers, ","),
	)
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "PROXIED", "ID"}, Empty: "no records", Optional: []string{"PROXIED"}}
	for _, r := range recs {
		content := r.Value
		if r.Priority != nil {
			content = fmt.Sprintf("%d %s", *r.Priority, r.Value)
		}
		g.Rows = append(g.Rows, []string{r.Name, r.Type, content, platform.TTLLabel(platform.Cloudflare, r), output.Str(r.Proxied), r.ID})
	}
	return g
}

func sortRecords(recs []platform.Record) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		return recs[i].Type < recs[j].Type
	})
}

// --- zone ------------------------------------------------------------------

func newZoneCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "zone",
		Short: "Create, inspect, configure and delete zones",
		Long: help("zones", `Manage the zones of your Cloudflare accounts: the domains whose DNS
and traffic Cloudflare handles.`,
			`Start here:
  polyctl cloudflare zone list                 list your zones
  polyctl cloudflare zone ensure <domain>      create a zone if it is missing
  polyctl cloudflare zone setting list <zone>  list the settings of a zone`,
			`A browser login needs the zone.write scope to create or delete a zone.
An API token needs the Zone:Edit permission, at the account level to
create one.`),
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List the zones of your Cloudflare accounts",
			Long: help("zones", `List the zones of the profile's Cloudflare login: those of every enabled
account, or of the one --account names, with the account of each.`,
				app.InventoryHelp("zones", "Cloudflare")),
			Example: `  polyctl cloudflare zone list

  # read from Cloudflare again, as JSON
  polyctl cloudflare zone list --refresh -o json`,
			Args: cobra.NoArgs,
			RunE: app.ListRunE(rt, platform.Cloudflare, func(cmd *cobra.Command, args []string) error {
				zones, sc, cached, err := cachedZones(cmd.Context(), rt)
				if err != nil {
					return err
				}
				profile := sc.profile
				sort.SliceStable(zones, func(i, j int) bool { return zones[i].Name < zones[j].Name })
				// Several accounts are a column, one is in the title.
				at := zoneAccounts(cmd.Context(), rt, profile, zones)
				place := platform.Target{Platform: platform.Cloudflare, Profile: profile}
				if len(at) == 1 {
					place = at[zoneAccount(zones[0])]
				}
				title := fmt.Sprintf("%s %s%s", output.Count(len(zones), "zone", "zones"), place.Via(), cacheNote(cached))
				return rt.RenderTitled(title, zoneListResult{Profile: profile, Cached: cached, Zones: zones}, func() output.Grid { return zoneGrid(zones, at) })
			}),
		},
		&cobra.Command{
			Use:   "get <zone>",
			Short: "Show one zone",
			Long: help("zones", `Show one zone: its id, status, plan, account and nameservers.`,
				app.InventoryHelp("details", "Cloudflare"), zoneArgHelp),
			Example: `  polyctl cloudflare zone get example.com

  # by zone id, as JSON
  polyctl cloudflare zone get 023e105f4ecef8ad9ca31a8372d0c353 -o json`,
			Args:              app.ArgsOrInteractive(rt, 1, nil),
			ValidArgsFunction: completeZones(rt),
			RunE: func(cmd *cobra.Command, args []string) error {
				z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
				if err != nil {
					return err
				}
				return rt.Render(zoneResult{heldBy: heldByOf(zoneTarget(cmd.Context(), rt, profile, *z)), Zone: z}, func() output.Grid { return zoneKV(z) })
			},
		},
		newZoneCreateCmd(rt), newZoneEnsureCmd(rt), newZoneDeleteCmd(rt), newZoneSettingCmd(rt),
	)
	return cmd
}

// completeZones completes zone names from the local inventory of every
// profile, the accounts each one covers.
func completeZones(rt *app.Runtime) app.CompletionFunc {
	scopes := map[string]acctScope{}
	return app.CompleteNames(rt, platform.Cloudflare, platform.ResZone, func(ctx context.Context, r inventory.Resource) bool {
		sc, ok := scopes[r.Profile]
		if !ok {
			sc = localScope(ctx, rt, r.Profile)
			scopes[r.Profile] = sc
		}
		return sc.keeps(rowAccount(r))
	})
}

// --- dns -------------------------------------------------------------------

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage the DNS records of a zone",
		Long: help("dns-records", `List, create, update and delete the DNS records of a Cloudflare zone.`,
			`These commands take the zone by name or id, and --account. To work by
domain on any platform, or to bring records to a wanted state, use
"polyctl dns".`),
	}
	cmd.AddCommand(newDNSListCmd(rt), newDNSCreateCmd(rt), newDNSUpdateCmd(rt), newDNSDeleteCmd(rt))
	return cmd
}

// zoneRecords returns the records of a zone through the inventory; those
// of a zone in a disabled account are read live and not stored.
func zoneRecords(ctx context.Context, rt *app.Runtime, profile string, z *platform.Zone) ([]platform.Record, bool, error) {
	if !cacheable(rt, profile, zoneAccount(*z)) {
		s, err := open(ctx, rt)
		if err != nil {
			return nil, false, err
		}
		recs, err := s.client.ListRecords(ctx, z.ID)
		return recs, false, err
	}
	rows, cached, err := rt.EnsureSet(ctx, recordSet(profile, z.ID), func(ctx context.Context) ([]platform.Resource, error) {
		s, err := open(ctx, rt)
		if err != nil {
			return nil, err
		}
		recs, err := s.client.ListRecords(ctx, z.ID)
		if err != nil {
			return nil, err
		}
		return app.RecordResources(z.ID, z.Name, recs), nil
	})
	if err != nil {
		return nil, cached, err
	}
	recs := make([]platform.Record, 0, len(rows))
	for _, r := range rows {
		var rec platform.Record
		if err := r.Decode(&rec); err != nil {
			return nil, cached, fmt.Errorf("decode cached record %s: %w", r.ID, err)
		}
		recs = append(recs, rec)
	}
	return recs, cached, nil
}

func newDNSListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <zone>",
		Short: "List the DNS records of a zone",
		Long: help("dns-records", `List the DNS records of <zone>, sorted by name and type.`,
			app.InventoryHelp("records", "Cloudflare"), zoneArgHelp),
		Example: `  polyctl cloudflare dns list example.com

  # only the A records of www
  polyctl cloudflare dns list example.com --name www --type A

  # read from Cloudflare again, as JSON
  polyctl cloudflare dns list example.com --refresh -o json`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			recs, cached, err := zoneRecords(cmd.Context(), rt, profile, z)
			if err != nil {
				return err
			}
			if name != "" {
				recs = app.MatchRecords(recs, platform.FQDN(name, z.Name), typ, "")
			} else if typ != "" {
				var f []platform.Record
				for _, r := range recs {
					if strings.EqualFold(r.Type, typ) {
						f = append(f, r)
					}
				}
				recs = f
			}
			sortRecords(recs)
			target := zoneTarget(cmd.Context(), rt, profile, *z)
			rt.Infof("zone %s %s%s", z.Name, target.Via(), cacheNote(cached))
			return rt.Render(recordsResult{heldBy: heldByOf(target), Zone: z, Cached: cached, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only list records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only list records of this name: www, @ for the apex, or a full name")
	return cmd
}

// storeRecord mirrors a mutation into the inventory, unless the zone is in
// a disabled account.
func storeRecord(ctx context.Context, rt *app.Runtime, profile string, z *platform.Zone, rec platform.Record) {
	if !cacheable(rt, profile, zoneAccount(*z)) {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, recordSet(profile, ""), app.RecordResources(z.ID, z.Name, []platform.Record{rec})[0], cfg.TTLFor(platform.ResDNSRecord))
}

func newDNSCreateCmd(rt *app.Runtime) *cobra.Command {
	var comment string
	var ttl, priority int
	var proxied bool
	cmd := &cobra.Command{
		Use:   "create <zone> <name> <type> <value>",
		Short: "Create one DNS record",
		Long: help("dns-records", `Create one DNS record in <zone>, a zone name or a zone id. The records
the name already has are kept.`,
			app.RecordArgsHelp("zone"),
			app.PlatformRecordTypesHelp(platform.Cloudflare),
			app.RecordAskHelp("zone")),
		Example: `  # an A record for www, proxied through Cloudflare
  polyctl cloudflare dns create example.com www A 203.0.113.10 --proxied

  # an MX record with its priority
  polyctl cloudflare dns create example.com @ MX "10 mail.example.com"

  # a TXT record at the apex; quote a value that contains spaces
  polyctl cloudflare dns create example.com @ TXT "v=spf1 mx -all"`,
		Args:              app.ProxiedRecordArgs(app.RecordArgsOrInteractive(rt, 1, 1), 1),
		ValidArgsFunction: app.CompleteRecordArgs(completeZones(rt), platform.Cloudflare),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>) or, in the
			// former form, given with --name, --type and --value. The
			// interactive flow asks for what is missing: the zone, the
			// name, the type and the value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: 1, Platform: platform.Cloudflare, Creates: true})
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				// The record cannot be created without a zone.
				return app.RequiredPick(err, "<zone>")
			}
			s, err := mutationSession(cmd.Context(), rt)
			if err != nil {
				return err
			}
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.Cloudflare, Zone: z.Name,
				Existing: func() ([]platform.Record, error) { return s.client.ListRecords(cmd.Context(), z.ID) }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			v := checked[0]
			rec := platform.Record{ZoneID: z.ID, Name: platform.FQDN(in.Name, z.Name), Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
			if cmd.Flags().Changed("proxied") {
				px := proxied
				rec.Proxied = &px
			}
			if comment != "" {
				rec.Extra = map[string]any{"comment": comment}
			}
			target := zoneTarget(cmd.Context(), rt, profile, *z)
			if done, err := rt.WouldWrite(target, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Created, Detail: rec.Value}); done || err != nil {
				return err
			}
			out, err := s.client.CreateRecord(cmd.Context(), z.ID, rec)
			if err != nil {
				return err
			}
			storeRecord(cmd.Context(), rt, profile, z, *out)
			rt.Infof("created %s %s -> %s in zone %s %s", out.Name, out.Type, out.Value, z.Name, target.Via())
			return rt.Render(recordsResult{heldBy: heldByOf(target), Zone: z, Records: []platform.Record{*out}}, func() output.Grid { return recordGrid([]platform.Record{*out}) })
		},
	}
	app.FormerRecordFlags(cmd, false)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the record; 0 or 1 means automatic")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, when not in front of its value")
	cmd.Flags().BoolVar(&proxied, "proxied", false, "proxy the record (--proxied=false: do not); without it, Cloudflare's default")
	cmd.Flags().StringVar(&comment, "comment", "", "comment to store with the record")
	return cmd
}

// recordTargetForm is the form of update and delete: the record by name,
// --id, or the former <record-id> after the first argument.
var recordTargetForm = app.RecordTargetForm{FormerID: true}

// recordTargetHelp says how update and delete find their record.
var recordTargetHelp = recordTargetForm.Help("zone", "polyctl cloudflare dns list")

func newDNSUpdateCmd(rt *app.Runtime) *cobra.Command {
	var typ, name, value, comment, id string
	var ttl, priority int
	var proxied bool
	changeFlags := []string{"value", "ttl", "proxied", "priority", "comment", "name", "type"}
	cmd := &cobra.Command{
		Use:   "update <zone> [<name> [<type> [<value>]]]",
		Short: "Update one DNS record in place",
		Long: help("dns-records", `Update one DNS record of <zone>: the record of <name>, or the one of
--id. Only what you give with a flag changes.`,
			`The arguments <type> and <value> say which record you mean; the flags
--type and --value say what it becomes.`,
			recordTargetHelp,
			app.RecordUpdateHelp("zone")),
		Example: `  # a new value for the record of www
  polyctl cloudflare dns update example.com www --value 203.0.113.20

  # switch the proxy off on the A record of www
  polyctl cloudflare dns update example.com www A --proxied=false

  # one of several A records, named by its value
  polyctl cloudflare dns update example.com www A 203.0.113.10 \
    --value 203.0.113.20

  # one record by the id that dns list shows
  polyctl cloudflare dns update example.com --ttl 300 \
    --id 372e67954025e0ba6aaa6d586b9e0b59`,
		Args:              app.ProxiedTargetArgs(recordTargetForm.ArgsOrInteractive(rt)),
		ValidArgsFunction: recordTargetForm.Complete(rt, completeZones(rt), platform.Cloudflare),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			changes, err := rt.RecordChanges(cmd, changeFlags...)
			if err != nil {
				return err
			}
			if err := app.CheckRecordChange(cmd, platform.Cloudflare, target.TypeOf()); err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			s, err := mutationSession(cmd.Context(), rt)
			if err != nil {
				return err
			}
			existing, err := s.client.ListRecords(cmd.Context(), z.ID)
			if err != nil {
				return err
			}
			chosen, err := rt.SelectRecords(target.Select(app.RecordSelect{Zone: z.Name, Records: existing, ID: id, One: true, Verb: "Update", Grid: recordGrid}))
			if err != nil {
				return err
			}
			cur := &chosen.Records[0]
			if !changes {
				if value, err = rt.AskNewRecordValue(platform.Cloudflare, *cur); err != nil {
					return err
				}
			}
			rec := *cur
			rec.ZoneID = z.ID
			rec.Extra = make(map[string]any, len(cur.Extra))
			for k, v := range cur.Extra {
				rec.Extra[k] = v
			}
			if typ != "" {
				rec.Type = strings.ToUpper(typ)
			}
			if name != "" {
				rec.Name = platform.FQDN(name, z.Name)
			}
			if value != "" {
				rec.Value = value
				// The structured `data` of SRV/CAA/LOC/... records takes
				// precedence over `content` on write; drop the stale copy so
				// the new value is not silently ignored.
				delete(rec.Extra, "data")
			}
			if cmd.Flags().Changed("ttl") {
				rec.TTL = ttl
			}
			if cmd.Flags().Changed("priority") {
				p := priority
				rec.Priority = &p
			}
			if cmd.Flags().Changed("proxied") {
				px := proxied
				rec.Proxied = &px
			}
			if cmd.Flags().Changed("comment") {
				rec.Extra["comment"] = comment
			}
			if err := app.CheckRecordUpdate(cmd, platform.Cloudflare, *cur, &rec); err != nil {
				return err
			}
			place := zoneTarget(cmd.Context(), rt, profile, *z)
			if done, err := rt.WouldWrite(place, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Updated, ID: cur.ID, Detail: platform.RecordUpdateNote(platform.Cloudflare, *cur, rec)}); done || err != nil {
				return err
			}
			out, err := s.client.UpdateRecord(cmd.Context(), z.ID, rec)
			if err != nil {
				return err
			}
			storeRecord(cmd.Context(), rt, profile, z, *out)
			rt.Infof("updated %s %s in zone %s: %s %s", cur.Name, cur.Type, z.Name, platform.RecordUpdateNote(platform.Cloudflare, *cur, *out), place.Via())
			return rt.Render(recordsResult{heldBy: heldByOf(place), Zone: z, Records: []platform.Record{*out}}, func() output.Grid { return recordGrid([]platform.Record{*out}) })
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "update the one record with this id, as dns list shows it")
	cmd.Flags().StringVar(&typ, "type", "", "new record type")
	cmd.Flags().StringVar(&name, "name", "", "new record name: www, @ for the apex, or a full name")
	cmd.Flags().StringVar(&value, "value", "", "new record value")
	cmd.Flags().IntVar(&ttl, "ttl", 0, "new TTL of the record; 0 or 1 means automatic")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "new priority of an MX record")
	cmd.Flags().BoolVar(&proxied, "proxied", false, "proxy the record (--proxied=false: do not); without it, the setting stays")
	cmd.Flags().StringVar(&comment, "comment", "", "new comment of the record; an empty one clears it")
	return cmd
}

// deleteResult is the output of dns delete. Deleted is the id of the
// record when one was deleted, as the command printed it when it took one
// record id.
type deleteResult struct {
	heldBy  `yaml:",inline"`
	ZoneID  string            `json:"zone_id" yaml:"zone_id"`
	Zone    string            `json:"zone" yaml:"zone"`
	Deleted string            `json:"deleted,omitempty" yaml:"deleted,omitempty"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func newDNSDeleteCmd(rt *app.Runtime) *cobra.Command {
	var id string
	cmd := &cobra.Command{
		Use:   "delete <zone> [<name> [<type> [<value>]]]",
		Short: "Delete the DNS records of a name, or one record by --id",
		Long: help("dns-records", `Delete the records of <name> in <zone>, or the one record of --id.`,
			recordTargetHelp,
			app.RecordDeleteHelp("zone"),
			`The record of an R2 custom domain is deleted by unbinding the domain
from its bucket.`),
		Example: `  # every record of www, when they all have one type
  polyctl cloudflare dns delete example.com www

  # the A records of www; several are confirmed first
  polyctl cloudflare dns delete example.com www A

  # only the record with this value
  polyctl cloudflare dns delete example.com www A 203.0.113.10

  # one record by the id that dns list shows
  polyctl cloudflare dns delete example.com \
    --id 372e67954025e0ba6aaa6d586b9e0b59`,
		Args:              recordTargetForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordTargetForm.Complete(rt, completeZones(rt), platform.Cloudflare),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			s, err := mutationSession(cmd.Context(), rt)
			if err != nil {
				return err
			}
			existing, err := s.client.ListRecords(cmd.Context(), z.ID)
			if err != nil {
				return err
			}
			sel := target.Select(app.RecordSelect{Zone: z.Name, Records: existing, ID: id, Verb: "Delete", Grid: recordGrid})
			// A record owned by another service (the CNAME of an R2 custom
			// domain) is marked in a list and deleted by unbinding it there.
			sel.Offer, sel.Mark = app.DeletableRecords(s.client, *z)
			chosen, err := rt.SelectRecords(sel)
			if err != nil {
				return err
			}
			place := zoneTarget(cmd.Context(), rt, profile, *z)
			del := app.RecordsDelete{Target: place,
				Zone: *z, DNS: s.client, Records: chosen.Records, Grid: recordGrid, Exact: sel.Exact(chosen)}
			if done, err := rt.DeleteRecords(cmd.Context(), del); !done || err != nil {
				return err
			}
			res := deleteResult{heldBy: heldByOf(place), ZoneID: z.ID, Zone: z.Name, Records: chosen.Records}
			if len(chosen.Records) == 1 {
				res.Deleted = chosen.Records[0].ID
			}
			return rt.Render(res, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id, as dns list shows it")
	return cmd
}

// --- cache -----------------------------------------------------------------

type purgeOutput struct {
	heldBy  `yaml:",inline"`
	Zone    string       `json:"zone" yaml:"zone"`
	ZoneID  string       `json:"zone_id" yaml:"zone_id"`
	Request purgeRequest `json:"request" yaml:"request"`
	ID      string       `json:"id,omitempty" yaml:"id,omitempty"`
}

// purgeLabel says what a purge removes: "everything", or
// "2 URLs, 1 host".
func purgeLabel(r purgeRequest) string {
	if r.PurgeEverything {
		return "everything"
	}
	var parts []string
	for _, p := range []struct {
		n         int
		one, many string
	}{{len(r.Files), "URL", "URLs"}, {len(r.Hosts), "host", "hosts"}, {len(r.Tags), "tag", "tags"}, {len(r.Prefixes), "prefix", "prefixes"}} {
		if p.n > 0 {
			parts = append(parts, output.Count(p.n, p.one, p.many))
		}
	}
	return strings.Join(parts, ", ")
}

func newCacheCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cache",
		Short: "Purge the edge cache and manage cache rules",
		Long: help("cache-development-mode-and-ssl-mode", `Purge what Cloudflare has cached of a zone, and list or set the cache
rules that say what it caches.`),
	}
	var everything bool
	var urls, hosts, tags, prefixes []string
	purge := &cobra.Command{
		Use:   "purge <zone>",
		Short: "Purge cached content of a zone",
		Long: help("cache-development-mode-and-ssl-mode", `Remove content of <zone>, a zone name or a zone id, from Cloudflare's
cache: the next request fetches it from your origin again. Purge
everything, or only what you name:`,
			`  --everything  the whole cache of the zone
  --url         one URL, such as https://example.com/logo.png
  --host        every URL of a hostname          (Enterprise plans)
  --tag         every response with a cache tag  (Enterprise plans)
  --prefix      every URL below a prefix         (Enterprise plans)`,
			`--url, --host, --tag and --prefix are repeatable and combine;
--everything stands alone. The purge is not confirmed first.`,
			`On a terminal:
  Leave the flags out to be asked what to purge, and <zone> to choose
  the zone from a list.`,
			`In scripts:
  One of the flags is required (exit code 2 without).`),
		Example: `  # the whole cache of the zone
  polyctl cloudflare cache purge example.com --everything

  # two URLs
  polyctl cloudflare cache purge example.com \
    --url https://example.com/a.css --url https://example.com/b.js

  # show what would be purged, and purge nothing
  polyctl cloudflare cache purge example.com --everything --dry-run`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			selective := len(urls)+len(hosts)+len(tags)+len(prefixes) > 0
			if everything && selective {
				return app.UsageErrf("pass exactly one of --everything or a selection (--url, --host, --tag, --prefix)")
			}
			if !everything && !selective {
				// The interactive flow asks what to purge.
				if !rt.Interactive() {
					return app.UsageErrf("pass exactly one of --everything or a selection (--url, --host, --tag, --prefix)")
				}
				var err error
				if everything, urls, hosts, tags, prefixes, err = askPurge(rt); err != nil {
					return err
				}
			}
			req := purgeRequest{PurgeEverything: everything, Files: urls, Hosts: hosts, Tags: tags, Prefixes: prefixes}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			s, err := mutationSession(cmd.Context(), rt)
			if err != nil {
				return err
			}
			what := purgeLabel(req)
			target := zoneTarget(cmd.Context(), rt, profile, *z)
			if done, err := rt.WouldWrite(target, app.ResourceChange("cache", z.Name, platform.Updated, "purge "+what)); done || err != nil {
				return err
			}
			res, err := s.client.api.purgeCache(cmd.Context(), z.ID, req)
			if err != nil {
				return err
			}
			out := purgeOutput{heldBy: heldByOf(target), Zone: z.Name, ZoneID: z.ID, Request: req}
			if res != nil {
				out.ID = res.ID
			}
			rt.Infof("purged %s from the cache of zone %s %s", what, z.Name, target.Via())
			return rt.Render(out, func() output.Grid {
				return output.KV("zone", z.Name, "purged", what, "id", out.ID)
			})
		},
	}
	purge.Flags().BoolVar(&everything, "everything", false, "purge the whole cache of the zone")
	purge.Flags().StringArrayVar(&urls, "url", nil, "purge this URL (repeatable)")
	app.FlagValue(purge.Flags(), "url", "url")
	purge.Flags().StringArrayVar(&hosts, "host", nil, "purge every URL of this hostname (repeatable; Enterprise plans)")
	app.FlagValue(purge.Flags(), "host", "host")
	purge.Flags().StringArrayVar(&tags, "tag", nil, "purge the responses with this cache tag (repeatable; Enterprise plans)")
	app.FlagValue(purge.Flags(), "tag", "tag")
	purge.Flags().StringArrayVar(&prefixes, "prefix", nil, "purge every URL below this prefix (repeatable; Enterprise plans)")
	app.FlagValue(purge.Flags(), "prefix", "prefix")
	cmd.AddCommand(purge, newRuleCmd(rt, cacheRules))
	return cmd
}

// --- zone settings ---------------------------------------------------------

type settingOutput struct {
	heldBy  `yaml:",inline"`
	Zone    string       `json:"zone" yaml:"zone"`
	ZoneID  string       `json:"zone_id" yaml:"zone_id"`
	Setting *zoneSetting `json:"setting" yaml:"setting"`
}

func settingKV(zone string, s *zoneSetting) output.Grid {
	pairs := []string{"zone", zone, "setting", s.ID, "value", output.Str(s.Value), "editable", fmt.Sprint(s.Editable)}
	if s.TimeRemaining > 0 {
		pairs = append(pairs, "time_remaining", fmt.Sprintf("%ds", s.TimeRemaining))
	}
	if s.ModifiedOn != "" {
		pairs = append(pairs, "modified_on", s.ModifiedOn)
	}
	return output.KV(pairs...)
}

// settingCmd builds a "get or set a zone setting" command.
func settingCmd(rt *app.Runtime, use, short, long, example, setting string, allowed []string) *cobra.Command {
	return &cobra.Command{
		Use:               use,
		Short:             short,
		Long:              long,
		Example:           example,
		Args:              app.RangeArgsOrInteractive(rt, 1, 2, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			var value string
			if len(args) == 2 {
				value = strings.ToLower(args[1])
				ok := false
				for _, a := range allowed {
					ok = ok || a == value
				}
				if !ok {
					return app.UsageErrf("value must be one of: %s", strings.Join(allowed, ", "))
				}
			}
			z, profile, err := resolveZone(cmd.Context(), rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			var s *session
			var res *zoneSetting
			target := zoneTarget(cmd.Context(), rt, profile, *z)
			if value == "" {
				if s, err = open(cmd.Context(), rt); err != nil {
					return err
				}
				res, err = s.client.api.getSetting(cmd.Context(), z.ID, setting)
			} else {
				if done, err := rt.WouldWrite(target, app.ResourceChange("zone", z.Name+"/"+setting, platform.Updated, value)); done || err != nil {
					return err
				}
				if s, err = mutationSession(cmd.Context(), rt); err != nil {
					return err
				}
				res, err = s.client.api.setSetting(cmd.Context(), z.ID, setting, value)
				if err == nil {
					rt.Infof("%s of zone %s set to %s %s", setting, z.Name, output.Str(res.Value), target.Via())
				}
			}
			if err != nil {
				return err
			}
			return rt.Render(settingOutput{heldBy: heldByOf(target), Zone: z.Name, ZoneID: z.ID, Setting: res}, func() output.Grid { return settingKV(z.Name, res) })
		},
	}
}

func newDevModeCmd(rt *app.Runtime) *cobra.Command {
	return settingCmd(rt, "dev-mode <zone> [on|off]", "Show or set development mode, which bypasses the cache",
		help("cache-development-mode-and-ssl-mode", `Show whether development mode is on for <zone>, or switch it on or off.
While it is on, Cloudflare serves the zone without its cache, so that
changes at your origin show at once. Cloudflare switches it off again
after 3 hours.`, zoneArgHelp),
		`  # show whether it is on
  polyctl cloudflare dev-mode example.com

  # switch it on
  polyctl cloudflare dev-mode example.com on`,
		"development_mode", []string{"on", "off"})
}

func newSSLModeCmd(rt *app.Runtime) *cobra.Command {
	return settingCmd(rt, "ssl-mode <zone> [off|flexible|full|strict]", "Show or set the SSL/TLS encryption mode of a zone",
		help("cache-development-mode-and-ssl-mode", `Show the SSL/TLS encryption mode of <zone>, or set it. The mode says how
Cloudflare connects visitors and your origin:`,
			`  off       no HTTPS at all
  flexible  HTTPS for visitors, HTTP to the origin
  full      HTTPS to the origin, with any certificate
  strict    HTTPS to the origin, with a valid certificate`,
			zoneArgHelp),
		`  # show the mode
  polyctl cloudflare ssl-mode example.com

  # the origin has a valid certificate
  polyctl cloudflare ssl-mode example.com strict`,
		"ssl", []string{"off", "flexible", "full", "strict"})
}
