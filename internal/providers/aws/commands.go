package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Command returns the `polyctl aws` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "aws",
		Short: "Manage AWS: Route 53, EC2, ELB, ACM, RDS and CloudFront",
		Long: help("",
			`Manage AWS resources: Route 53 zones and records, registered domains,
EC2 instances with their key pairs, security groups and volumes, load
balancers, ACM certificates, RDS databases and CloudFront distributions.`,
			`Start here:
  polyctl aws whoami             check the login and show the account
  polyctl aws ec2 instance list  list the EC2 instances of your region
  polyctl aws route53 zone list  list the hosted zones
  polyctl aws account list       list the AWS accounts of the login`,
			app.PlatformAccountHelp("AWS account"),
			`Region:
  Regional commands work in the default region of your AWS login;
  --region names another one. A command that takes the name or id of
  an instance, volume, load balancer, certificate or database finds
  its account and region itself.`,
			`Most lists come from the local inventory while it is fresh; --refresh
reads them from AWS again.`),
	}
	cmd.AddCommand(
		app.WhoamiCommand(rt, platform.AWS, "On AWS it shows the account id, the ARN and the user id of the login, and\nits default region."),
		accountCmd(rt), route53Cmd(rt), route53domainsCmd(rt), ec2Cmd(rt), elbv2Cmd(rt), acmCmd(rt), rdsCmd(rt), cloudfrontCmd(rt))
	for _, sub := range cmd.Commands() {
		switch sub.Name() {
		case "route53", "route53domains", "ec2", "elbv2", "acm", "rds", "cloudfront":
			addAccountFlag(rt, sub)
		}
	}
	askFlags(rt, cmd)
	return cmd
}

// askFlags sets what a flag given without its value lists on a terminal
// (app.BareFlags): --region the enabled regions; the flags a create asks
// for when they are missing are asked for by the create.
func askFlags(rt *app.Runtime, root *cobra.Command) {
	rt.SetFlagAsker(root, "region", rt.RegionAsker(platform.AWS, func(ctx context.Context, profile string) ([]string, string, error) {
		c, err := openProfile(ctx, rt, profile)
		if err != nil {
			return nil, "", err
		}
		regions, err := c.enabledRegions(ctx)
		return regions, c.region, err
	}, func(r inventory.Resource) string {
		_, region := locationOf(r.ParentID)
		return region
	}))
	app.AskFlags(root, "ec2 instance create", "region=region", "subnet=subnet_id", "type=instance_type", "key-pair=key_name")
	app.AskFlags(root, "ec2 volume create", "az")
	app.AskFlags(root, "ec2 security-group create", "vpc=vpc_id")
	app.AskFlags(root, "elbv2 load-balancer create", "type", "subnet")
	app.AskFlags(root, "elbv2 target-group create", "vpc=vpc_id")
	app.AskFlags(root, "rds instance create", "region=region", "az")
}

// openClient opens the AWS client for the selected profile: the client of
// the account --account names, else of the login, which covers every
// enabled account (newAccount and findAccount move it to one).
func openClient(ctx context.Context, rt *app.Runtime) (*client, platform.Profile, error) {
	c, prof, err := rt.OpenFor(ctx, platform.AWS)
	if err != nil {
		return nil, prof, err
	}
	ac, ok := c.(*client)
	if !ok {
		return nil, prof, fmt.Errorf("unexpected AWS client type %T", c)
	}
	if ac, err = pinAccount(ctx, rt, ac, prof.Name); err != nil {
		return nil, prof, err
	}
	return ac, prof, nil
}

// ------------------------------------------------------------ route53

// looksLikeZoneID reports whether s is a hosted zone id rather than a name.
func looksLikeZoneID(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, hostedZonePrefix) {
		return true
	}
	if strings.Contains(s, ".") || len(s) < 8 || !strings.HasPrefix(s, "Z") {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func matchZones(zones []platform.Zone, arg string) (exact *platform.Zone, byName []platform.Zone) {
	id, name := zoneID(arg), platform.NormalizeDomain(arg)
	for i := range zones {
		z := zones[i]
		if z.ID == id {
			return &z, nil
		}
		if z.Name == name {
			byName = append(byName, z)
		}
	}
	return nil, byName
}

func pickZone(rt *app.Runtime, zones []platform.Zone, arg string) (*platform.Zone, bool, error) {
	exact, byName := matchZones(zones, arg)
	switch {
	case exact != nil:
		return exact, true, nil
	case len(byName) == 1:
		return &byName[0], true, nil
	case len(byName) > 1:
		var ids []string
		for _, z := range byName {
			ids = append(ids, fmt.Sprintf("%s (%s)", z.ID, z.Status))
		}
		amb := &app.AmbiguousError{What: fmt.Sprintf("hosted zone %q", platform.NormalizeDomain(arg)), Candidates: ids, Hint: "pass the hosted zone id"}
		// The interactive flow asks which one (a public and a private
		// zone of one name, say).
		z, err := app.OneOf(rt, amb, byName, func(z platform.Zone) string {
			count := ""
			if n, ok := z.Extra["record_count"]; ok {
				count = fmt.Sprintf("%v records", n)
			}
			return prompt.Cells(z.Name, z.ID, z.Status, count)
		})
		if err != nil {
			return nil, true, err
		}
		return &z, true, nil
	}
	return nil, false, nil
}

// fetchZones lists the hosted zones live and stores them in the
// inventory. A client of the accounts the syncs cover runs the sync of the
// zones: an account that fails keeps its stored zones (a warning tells it),
// and the zones of the others replace theirs. A client bound to one
// account of a login of several (--account) adds the zones it lists to the
// set, whose other accounts it does not read; not for a disabled account.
func fetchZones(ctx context.Context, rt *app.Runtime, profile string, c *client) ([]platform.Zone, error) {
	set := inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResZone}
	if c.cov != nil && c.cov.src.multi() && !c.multi() {
		zones, err := c.listZonesWithNameservers(ctx)
		if err != nil {
			return nil, err
		}
		if db, err := rt.DB(); err == nil && c.cacheable(ctx) {
			cfg, _ := rt.Config()
			for _, r := range c.stamp(ctx, zoneResources(zones)) {
				_ = db.Upsert(ctx, set, r, cfg.TTLFor(platform.ResZone))
			}
		}
		return zones, nil
	}
	res, err := c.Sync(ctx, platform.ResZone)
	if err := rt.StoreSync(ctx, set, res, err); err != nil {
		return nil, err
	}
	zones := make([]platform.Zone, 0, len(res))
	for _, r := range res {
		if z, ok := r.Data.(platform.Zone); ok {
			zones = append(zones, z)
		}
	}
	sortZones(zones)
	return zones, nil
}

// resolveZone turns a zone name or id into a zone, consulting the local
// inventory first and the platform when needed and allowed.
func resolveZone(ctx context.Context, rt *app.Runtime, arg string) (*platform.Zone, error) {
	profName, err := rt.ProfileFor(platform.AWS)
	if err != nil {
		return nil, err
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResZone}
	rows, err := db.List(ctx, inventory.Query{Platform: set.Platform, Profile: set.Profile, Type: set.Type})
	if err != nil {
		return nil, err
	}
	var cached []platform.Zone
	for _, r := range rows {
		var z platform.Zone
		if err := r.Decode(&z); err == nil && keepAccount(ctx, rt, profName, extraAccount(z.Extra, r.ParentID)) {
			cached = append(cached, z)
		}
	}
	if !rt.Flags.Refresh {
		if z, found, err := pickZone(rt, cached, arg); found {
			return z, err
		}
	}
	if rt.Flags.Offline {
		if looksLikeZoneID(arg) {
			return &platform.Zone{ID: zoneID(arg)}, nil
		}
		return nil, fmt.Errorf("%w: hosted zone %q is not in the local inventory (run `polyctl sync --platform aws` when online)", platform.ErrNotFound, arg)
	}
	c, prof, err := openClient(ctx, rt)
	if err != nil {
		return nil, err
	}
	zones, err := fetchZones(ctx, rt, prof.Name, c)
	if err != nil {
		return nil, err
	}
	if z, found, err := pickZone(rt, zones, arg); found {
		return z, err
	}
	if looksLikeZoneID(arg) {
		return c.GetZone(ctx, arg)
	}
	return nil, fmt.Errorf("%w: hosted zone %q in %s", platform.ErrNotFound, arg, rt.Locate(ctx, c.at(prof.Name, "")))
}

type zoneResult struct {
	platform.Held `yaml:",inline"`

	Cached bool            `json:"cached" yaml:"cached"`
	Zones  []platform.Zone `json:"zones" yaml:"zones"`
	// held are the login and the account of each zone.
	held []platform.Held
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its login and account and the other fields of the result.
func (r zoneResult) ListRows() any {
	rows := make([]zoneDetail, len(r.Zones))
	for i := range r.Zones {
		rows[i] = zoneDetail{Zone: &r.Zones[i], Held: r.held[i]}
	}
	return rows
}

func zoneGrid(zones []platform.Zone) output.Grid {
	g := output.Grid{Headers: []string{"ID", "NAME", "STATUS", "RECORDS", "NAMESERVERS"}, Empty: "no hosted zones", Optional: []string{"NAMESERVERS"}}
	for _, z := range zones {
		g.Rows = append(g.Rows, []string{z.ID, z.Name, z.Status, output.Str(z.Extra["record_count"]), strings.Join(z.Nameservers, ",")})
	}
	return g
}

func zoneKV(z *platform.Zone) output.Grid {
	return output.KV("ID", z.ID, "NAME", z.Name, "STATUS", z.Status, "RECORDS", output.Str(z.Extra["record_count"]),
		"COMMENT", output.Str(z.Extra["comment"]), "NAMESERVERS", strings.Join(z.Nameservers, ","))
}

// zoneDetail is one hosted zone with the login and the account it is in.
type zoneDetail struct {
	*platform.Zone `yaml:",inline"`
	platform.Held  `yaml:",inline"`
}

type recordResult struct {
	platform.Held `yaml:",inline"`

	Zone    *platform.Zone    `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "SET", "ID"}, Empty: "no records", Optional: []string{"SET"}}
	for _, r := range recs {
		content := r.Value
		if r.Priority != nil {
			content = fmt.Sprintf("%d %s", *r.Priority, r.Value)
		}
		if extraBool(r.Extra, "alias") {
			content = "ALIAS " + content
		}
		g.Rows = append(g.Rows, []string{r.Name, r.Type, content, platform.TTLLabel(platform.AWS, r), extraString(r.Extra, "set_identifier"), r.ID})
	}
	return g
}

func sortRecords(recs []platform.Record) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		if recs[i].Type != recs[j].Type {
			return recs[i].Type < recs[j].Type
		}
		return recs[i].Value < recs[j].Value
	})
}

func route53Cmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "route53",
		Short: "Manage Route 53 hosted zones and their record sets",
		Long: help(docRoute53,
			`Manage the hosted zones of Route 53 and the record sets in them.`,
			`Start here:
  polyctl aws route53 zone list           list the hosted zones
  polyctl aws route53 record list <zone>  list the records of a zone
  polyctl aws route53 record upsert       create or replace a record set`,
			`Route 53 keeps the records of a name and type as one record set. To
work by domain on any platform, or to bring records to a wanted state,
use "polyctl dns".`),
	}
	zone := &cobra.Command{
		Use:   "zone",
		Short: "List and show Route 53 hosted zones",
		Long: help(docRoute53,
			`List the hosted zones of the AWS account, or show one of them with its
nameservers.`),
	}
	zone.AddCommand(zoneListCmd(rt), zoneGetCmd(rt))
	record := &cobra.Command{
		Use:   "record",
		Short: "List, write and delete the record sets of a hosted zone",
		Long: help(docRoute53,
			`List the records of a hosted zone, and write or delete its record sets.
A record set is every value of one name and type: upsert writes a whole
set, delete removes one.`,
			zoneArgHelp),
	}
	record.AddCommand(recordListCmd(rt), recordUpsertCmd(rt), recordDeleteCmd(rt))
	cmd.AddCommand(zone, record)
	return cmd
}

func zoneListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the hosted zones of the account",
		Long: help(docRoute53,
			`List the hosted zones of the AWS account, with their id, number of
records and nameservers.`,
			app.InventoryHelp("zones", "AWS")),
		Example: `  polyctl aws route53 zone list

  # read from AWS again, as JSON
  polyctl aws route53 zone list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResZone}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, err := openLogin(ctx, rt)
				if err != nil {
					return nil, err
				}
				// The sync of the zones: an account that fails keeps its
				// rows.
				return c.Sync(ctx, platform.ResZone)
			})
			if err != nil {
				return err
			}
			at := listAt(cmd.Context(), rt, profName, "")
			res := zoneResult{Held: at.Held(), Cached: cached, Zones: make([]platform.Zone, 0, len(rows))}
			view := viewOf(cmd.Context(), rt, profName, "")
			var accounts []string
			for _, r := range rows {
				var z platform.Zone
				if err := r.Decode(&z); err != nil {
					return fmt.Errorf("decode cached zone %s: %w", r.ID, err)
				}
				account := extraAccount(z.Extra, r.ParentID)
				if !view.keep(account) {
					continue
				}
				res.Zones = append(res.Zones, z)
				res.held = append(res.held, rowAt(cmd.Context(), rt, profName, account, "").Held())
				accounts = append(accounts, account)
			}
			title := ""
			if len(res.Zones) > 0 {
				title = listTitle(len(res.Zones), "hosted zone", "hosted zones", at, cached)
			}
			return rt.RenderTitled(title, res, func() output.Grid { return view.withAccounts(zoneGrid(res.Zones), accounts) })
		}),
	}
}

func zoneGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <zone>",
		Short: "Show one hosted zone",
		Long: help(docRoute53,
			`Show a hosted zone: its id, status, number of records, comment and
nameservers.`,
			readLiveHelp,
			zoneArgHelp),
		Example: `  polyctl aws route53 zone get example.com

  # by id, as JSON
  polyctl aws route53 zone get Z0123456789ABCDEFGHIJ -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResZone, nil)
			if err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			// resolveZone hands out an id-only stub offline for anything
			// that looks like a hosted zone id (record listings are cached
			// under that id); for `zone get` a stub means nothing is known.
			if rt.Flags.Offline && z.Name == "" {
				return fmt.Errorf("%w: hosted zone %q is not in the local inventory (run `polyctl sync --platform aws` when online)", platform.ErrNotFound, args[0])
			}
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			var c *client
			if !rt.Flags.Offline {
				if c, _, err = openClient(cmd.Context(), rt); err != nil {
					return err
				}
				if z, err = c.GetZone(cmd.Context(), z.ID); err != nil {
					return err
				}
			}
			at := zoneAt(cmd.Context(), rt, c, profName, z)
			rt.Infof("zone %s %s%s", z.Name, at.Via(), cacheNote(c == nil))
			return rt.Render(zoneDetail{Zone: z, Held: at.Held()}, func() output.Grid { return zoneKV(z) })
		},
	}
}

func recordListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <zone>",
		Short: "List the records of a hosted zone",
		Long: help(docRoute53,
			`List the records of a hosted zone, one row per value, sorted by name and
type. The SET column is the set identifier of a routing-policy set.`,
			app.InventoryHelp("records", "AWS"),
			`--name and --type keep the records of one name, of one type, or of both.`,
			zoneArgHelp),
		Example: `  polyctl aws route53 record list example.com

  # only the A records of www
  polyctl aws route53 record list example.com --name www --type A

  # read from AWS again, as JSON
  polyctl aws route53 record list example.com --refresh -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResZone, nil)
			if err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResDNSRecord, Scope: z.ID}
			var live *client
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, _, err := openClient(ctx, rt)
				if err != nil {
					return nil, err
				}
				live = c
				recs, err := c.ListRecords(ctx, z.ID)
				if err != nil {
					return nil, err
				}
				return app.RecordResources(z.ID, z.Name, recs), nil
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
				fqdn := platform.FQDN(name, z.Name)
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
			sortRecords(recs)
			at := zoneAt(cmd.Context(), rt, live, profName, z)
			rt.Infof("zone %s %s%s", orID(z), at.Via(), cacheNote(cached))
			return rt.Render(recordResult{Held: at.Held(), Zone: z, Cached: cached, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only records of this name: relative (www), @ for the apex, or a full name")
	return cmd
}

// zoneWithName makes sure the zone name is known (ids given with --offline
// may come without one).
func zoneWithName(ctx context.Context, rt *app.Runtime, c *client, z *platform.Zone) (*platform.Zone, error) {
	if z.Name != "" {
		return z, nil
	}
	return c.GetZone(ctx, z.ID)
}

// syncRecordRows replaces the inventory rows of (name, type) in a zone.
func syncRecordRows(ctx context.Context, rt *app.Runtime, prof string, z *platform.Zone, fqdn, typ string, recs []platform.Record) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	set := inventory.Set{Platform: platform.AWS, Profile: prof, Type: platform.ResDNSRecord}
	rows, _ := db.List(ctx, inventory.Query{Platform: set.Platform, Profile: set.Profile, Type: set.Type, ParentID: z.ID, Name: fqdn})
	for _, r := range rows {
		var rec platform.Record
		if r.Decode(&rec) == nil && strings.EqualFold(rec.Type, typ) {
			_ = db.Delete(ctx, set, platform.ResDNSRecord, r.ID)
		}
	}
	for _, res := range app.RecordResources(z.ID, z.Name, recs) {
		_ = db.Upsert(ctx, set, res, cfg.TTLFor(platform.ResDNSRecord))
	}
}

func recordUpsertCmd(rt *app.Runtime) *cobra.Command {
	var setID string
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "upsert <zone> <name> <type> <value>...",
		Short: "Create or replace a whole record set",
		Long: help(docRoute53,
			`Create or replace the record set of <name> and <type> in a hosted zone.
The set becomes exactly the values you give: a value it has now and you
do not repeat is removed.`,
			recordArgsHelp,
			app.PlatformRecordTypesHelp(platform.AWS),
			setIdentifierHelp+`
The set keeps its routing policy; this command cannot create one.`,
			app.RecordSetAskHelp("zone")),
		Example: `  # two A records for www
  polyctl aws route53 record upsert example.com www A 203.0.113.10 \
    203.0.113.11

  # MX records at the apex, with their priorities and a TTL
  polyctl aws route53 record upsert example.com @ MX "10 mx1.example.net" \
    "20 mx2.example.net" --ttl 300

  # one routing-policy set of www
  polyctl aws route53 record upsert example.com www A 203.0.113.12 \
    --set-identifier eu`,
		Args:              app.RecordArgsOrInteractive(rt, 1, -1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.AWS), platform.AWS),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>...) or, in the
			// former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: -1, Platform: platform.AWS, Creates: true})
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// A record is created in the zone: an empty list is a usage
			// error naming <zone>.
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.AWS, platform.ResZone, nil)
			if err != nil {
				return app.RequiredPick(err, "<zone>")
			}
			z, err := resolveZone(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			if z, err = zoneWithName(cmd.Context(), rt, c, z); err != nil {
				return err
			}
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.AWS, Zone: z.Name, WholeSet: true,
				Existing: func() ([]platform.Record, error) { return c.ListRecords(cmd.Context(), z.ID) },
				// The value of the set being replaced, not of another
				// routing-policy set of the name and type.
				Current: func(r platform.Record) bool { return extraString(r.Extra, "set_identifier") == setID }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			// The values in zone-file form, an MX priority in front.
			typ, values := in.Type, make([]string, len(checked))
			for i, v := range checked {
				values[i] = v.ZoneValue()
			}
			fqdn := platform.FQDN(in.Name, z.Name)
			if done, err := rt.WouldWrite(zoneAt(cmd.Context(), rt, c, prof.Name, z), platform.Change{Resource: app.RecordResource(fqdn, typ), Action: platform.Updated, Detail: "set to " + strings.Join(values, ",")}); done || err != nil {
				return err
			}
			recs, err := c.ReplaceSet(cmd.Context(), z.ID, fqdn, typ, setID, values, ttl)
			var amb *app.AmbiguousError
			if setID == "" && errors.As(err, &amb) {
				// Only routing-policy sets and no --set-identifier: a list
				// on a terminal, exit code 5 with the identifiers otherwise.
				if setID, err = pickSetID(cmd.Context(), rt, c, z, fqdn, typ, amb); err == nil {
					recs, err = c.ReplaceSet(cmd.Context(), z.ID, fqdn, typ, setID, values, ttl)
				}
			}
			if err != nil {
				return err
			}
			syncRecordRows(cmd.Context(), rt, prof.Name, z, fqdn, typ, recs)
			at := zoneAt(cmd.Context(), rt, c, prof.Name, z)
			rt.Infof("set %s %s to %s in zone %s%s", fqdn, strings.ToUpper(typ), strings.Join(values, ", "), z.Name, rt.Via(at))
			return rt.Render(recordResult{Held: at.Held(), Zone: z, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	app.FormerRecordFlags(cmd, true)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the set; 0 keeps the TTL of an existing set, and a new set gets 300")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of the MX values that do not start with one")
	cmd.Flags().StringVar(&setID, "set-identifier", "", setIdentifierFlag)
	return cmd
}

// recordArgsHelp is the paragraph of the record commands about their
// positional record.
var recordArgsHelp = app.RecordArgsHelp("zone")

// recordDeleteForm is the form of record delete: the record set by name,
// or with the former --name and --type (--type alone: the zone apex).
var recordDeleteForm = app.RecordTargetForm{FormerFlags: []string{"name", "type"}, FormerApex: true, NoValue: true}

func recordDeleteCmd(rt *app.Runtime) *cobra.Command {
	var setID string
	cmd := &cobra.Command{
		Use:   "delete <zone> [<name> [<type>]]",
		Short: "Delete the record set of a name",
		Long: help(docRoute53,
			`Delete a record set of a hosted zone: every value of <name> and <type>.`,
			recordDeleteForm.Help("zone", ""),
			app.RecordSetDeleteHelp("zone"),
			setIdentifierHelp,
			`The values of the set are listed and you confirm the deletion; in
scripts that needs --yes (exit code 2 without it).`),
		Example: `  # the record set of a name that has only one
  polyctl aws route53 record delete example.com _acme-challenge

  # the TXT set of a name that has sets of several types
  polyctl aws route53 record delete example.com _acme-challenge TXT

  # one routing-policy set, in a script
  polyctl aws route53 record delete example.com www A --set-identifier eu \
    --yes`,
		Args:              recordDeleteForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordDeleteForm.Complete(rt, app.CompleteDomainArg(rt, platform.AWS), platform.AWS),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record set is positional (<name> [<type>]) or, in the
			// former form, given with --name and --type. Without either the
			// record set is chosen from a list (the non-interactive flow was
			// refused when the arguments were read).
			target, err := recordDeleteForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			var name, typ string
			typeArg, named := "--type", false
			if target != nil {
				name, typ, typeArg, named = target.Name, target.Type, target.TypeArg, true
			}
			args = args[:min(len(args), 1)]
			// A record set that is named needs --yes where nothing can be
			// asked: refused before anything is read. A name alone is read
			// first: what it means (one set, several types, nothing) comes
			// before the confirmation.
			if !rt.Flags.DryRun && typ != "" {
				if err := rt.CanConfirm(fmt.Sprintf("delete the %s record set of %s", strings.ToUpper(typ), nameOrApex(name))); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			args, err = rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResZone, nil)
			if err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, args[0])
			if err != nil {
				return err
			}
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			if z, err = zoneWithName(cmd.Context(), rt, c, z); err != nil {
				return err
			}
			fqdn := platform.FQDN(name, z.Name)
			if typ == "" {
				recs, err := c.ListRecords(cmd.Context(), z.ID)
				if err != nil {
					return err
				}
				// --set-identifier says which sets are meant: only those
				// count for the name, and only those are offered in a list.
				if setID != "" {
					recs = recordsOfSetID(recs, setID)
				}
				// pick: the record set is chosen from a list, of the zone
				// or of the name.
				pick := !named
				if named {
					// The name alone: its one record set, or, with several,
					// a list on a terminal and exit code 5 without one.
					chosen, err := rt.SelectRecords(app.RecordSelect{Zone: z.Name, Records: recs, Name: fqdn, Verb: "Delete", TypeArg: typeArg,
						List: func(_ string, recs []platform.Record) (out []platform.Record, err error) {
							fqdn, typ, setID, err = pickRecordSet(rt, z, recs)
							return recs, err
						}})
					if err != nil {
						return err
					}
					if sets := recordSetKeys(chosen.Records); !chosen.Listed {
						// One type; in several routed sets LookupSet says
						// so, and the set is chosen below.
						typ = chosen.Type()
						if len(sets) == 1 {
							setID = sets[0].setID
						}
					}
				}
				if pick {
					if fqdn, typ, setID, err = pickRecordSet(rt, z, recs); err != nil {
						return err
					}
				}
			}
			rs, err := c.LookupSet(cmd.Context(), z.ID, fqdn, typ, setID)
			var amb *app.AmbiguousError
			if setID == "" && errors.As(err, &amb) {
				// Only routing-policy sets and no --set-identifier: a list
				// on a terminal, exit code 5 with the identifiers otherwise.
				if setID, err = pickSetID(cmd.Context(), rt, c, z, fqdn, typ, amb); err == nil {
					rs, err = c.LookupSet(cmd.Context(), z.ID, fqdn, typ, setID)
				}
			}
			if err != nil {
				return err
			}
			detail := "the whole record set"
			if setID != "" {
				detail += " (set identifier " + setID + ")"
			}
			if done, err := rt.WouldWrite(zoneAt(cmd.Context(), rt, c, prof.Name, z), platform.Change{Resource: app.RecordResource(fqdn, typ), Action: platform.Deleted, Detail: detail}); done || err != nil {
				return err
			}
			// A record set is one object here: there is no way to delete one
			// of its values only, so the confirmation names none.
			cur := recordsFromSet(zoneID(z.ID), *rs)
			if err := rt.ConfirmRecordDelete(cmd.Context(), app.RecordDelete{Target: zoneAt(cmd.Context(), rt, c, prof.Name, z), Records: recordGrid(cur),
				Question: fmt.Sprintf("Delete the %s record set of %s (%d value(s))?", strings.ToUpper(typ), platform.NormalizeDomain(fqdn), len(cur)),
				Refusal:  fmt.Sprintf("delete the %s record set of %s", strings.ToUpper(typ), platform.NormalizeDomain(fqdn))}); err != nil {
				return err
			}
			recs, err := c.DeleteSet(cmd.Context(), z.ID, fqdn, typ, setID)
			if err != nil {
				return err
			}
			syncRecordRows(cmd.Context(), rt, prof.Name, z, fqdn, typ, nil)
			at := zoneAt(cmd.Context(), rt, c, prof.Name, z)
			rt.Infof("deleted %s %s (%d value(s)) from zone %s%s", fqdn, strings.ToUpper(typ), len(recs), z.Name, rt.Via(at))
			return rt.Render(recordResult{Held: at.Held(), Zone: z, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	cmd.Flags().String("type", "", "record type")
	cmd.Flags().String("name", "", "record name relative to the zone (www, @); default: the zone apex")
	cmd.Flags().StringVar(&setID, "set-identifier", "", setIdentifierFlag)
	app.HideFormerRecordFlags(cmd)
	return cmd
}

// recordSetKey tells the record sets of one name apart: the type and, for
// a routing-policy set, the set identifier.
type recordSetKey struct{ typ, setID string }

// recordSetKeys are the record sets recs (the records of one name) are in.
func recordSetKeys(recs []platform.Record) []recordSetKey {
	var keys []recordSetKey
	seen := map[recordSetKey]bool{}
	for _, r := range recs {
		k := recordSetKey{strings.ToUpper(r.Type), extraString(r.Extra, "set_identifier")}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys
}

// recordsOfSetID are the records of recs in a routing-policy set with the
// set identifier id.
func recordsOfSetID(recs []platform.Record, id string) []platform.Record {
	var out []platform.Record
	for _, r := range recs {
		if extraString(r.Extra, "set_identifier") == id {
			out = append(out, r)
		}
	}
	return out
}

// nameOrApex names --name for a message: the zone apex when it is empty.
func nameOrApex(name string) string {
	if name == "" || name == "@" {
		return "the zone apex"
	}
	return name
}

// ----------------------------------------------------- route53domains

type domainResult struct {
	platform.Held `yaml:",inline"`

	Cached  bool              `json:"cached" yaml:"cached"`
	Domains []platform.Domain `json:"domains" yaml:"domains"`
	// held are the login and the account of each domain.
	held []platform.Held
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its login and account and the other fields of the result.
func (r domainResult) ListRows() any {
	rows := make([]domainDetail, len(r.Domains))
	for i := range r.Domains {
		rows[i] = domainDetail{Domain: &r.Domains[i], Held: r.held[i]}
	}
	return rows
}

func domainGrid(domains []platform.Domain) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "EXPIRES", "AUTO_RENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}, Empty: "no registered domains",
		Optional: []string{"EXPIRES", "AUTO_RENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}}
	for _, d := range domains {
		g.Rows = append(g.Rows, []string{d.Name, d.ExpiresAt, output.Str(d.AutoRenew), output.Str(d.Locked), output.Str(d.Privacy), strings.Join(d.Nameservers, ",")})
	}
	return g
}

func domainKV(d *platform.Domain) output.Grid {
	return output.KV("NAME", d.Name, "STATUS", d.Status, "EXPIRES", d.ExpiresAt, "AUTO_RENEW", output.Str(d.AutoRenew),
		"LOCKED", output.Str(d.Locked), "PRIVACY", output.Str(d.Privacy), "NAMESERVERS", strings.Join(d.Nameservers, ","),
		"REGISTRAR", output.Str(d.Extra["registrar_name"]), "CREATED", output.Str(d.Extra["created_at"]))
}

func route53domainsCmd(rt *app.Runtime) *cobra.Command {
	// route53domains is this tree's registrar group, like `domain` in the
	// namecom, godaddy and aliyun trees: list, get and ns get|set sit
	// directly below it.
	cmd := &cobra.Command{
		Use:   "route53domains",
		Short: "Inspect registered domains and set their nameservers",
		Long: help(docRoute53,
			`Inspect the domains registered with Route 53 Domains, and replace their
nameservers.`,
			`Start here:
  polyctl aws route53domains list             list the registered domains
  polyctl aws route53domains get <domain>     show one domain
  polyctl aws route53domains ns get <domain>  show its nameservers`),
	}
	ns := &cobra.Command{
		Use:   "ns",
		Short: "Show and replace the nameservers of a registered domain",
		Long: help(docRoute53,
			`Show the nameservers a registered domain has at Route 53 Domains, or
replace them.`),
	}
	ns.AddCommand(nsGetCmd(rt), nsSetCmd(rt))
	cmd.AddCommand(domainListCmd(rt), domainGetCmd(rt), ns)
	return cmd
}

// domainDetail is one registered domain with the login and the account it
// is in.
type domainDetail struct {
	*platform.Domain `yaml:",inline"`
	platform.Held    `yaml:",inline"`
}

// nameserversResult is the output of `aws route53domains ns get`.
type nameserversResult struct {
	platform.Held `yaml:",inline"`

	Cached      bool     `json:"cached" yaml:"cached"`
	Domain      string   `json:"domain" yaml:"domain"`
	Nameservers []string `json:"nameservers" yaml:"nameservers"`
}

func nsGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers of a registered domain",
		Long: help(docRoute53,
			`Show the nameservers of <domain> as they are set at Route 53 Domains.`,
			readLiveHelp,
			app.DomainArgHelp),
		Example: `  polyctl aws route53domains ns get example.com`,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			var d *platform.Domain
			var c *client
			cached := rt.Flags.Offline
			if cached {
				if d, err = cachedDomain(cmd.Context(), rt, profName, args[0]); err != nil {
					return err
				}
			} else {
				if c, _, err = openClient(cmd.Context(), rt); err != nil {
					return err
				}
				if d, err = c.GetDomain(cmd.Context(), args[0]); err != nil {
					return err
				}
				storeDomain(cmd.Context(), rt, profName, d)
			}
			at := domainAt(cmd.Context(), rt, c, profName, d)
			rt.Infof("nameservers of %s %s%s", d.Name, at.Via(), cacheNote(cached))
			res := nameserversResult{Held: at.Held(), Cached: cached, Domain: d.Name, Nameservers: d.Nameservers}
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

func domainListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the domains registered in the account",
		Long: help(docRoute53,
			`List the domains registered in the AWS account, with their expiry date,
automatic renewal, transfer lock, WHOIS privacy and nameservers.`,
			app.InventoryHelp("domains", "AWS")),
		Example: `  polyctl aws route53domains list

  # read from AWS again, as JSON
  polyctl aws route53domains list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResDomain}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, err := openLogin(ctx, rt)
				if err != nil {
					return nil, err
				}
				// The sync of the domains: an account that fails keeps its
				// rows.
				return c.Sync(ctx, platform.ResDomain)
			})
			if err != nil {
				return err
			}
			at := listAt(cmd.Context(), rt, profName, "")
			res := domainResult{Held: at.Held(), Cached: cached, Domains: make([]platform.Domain, 0, len(rows))}
			view := viewOf(cmd.Context(), rt, profName, "")
			var accounts []string
			for _, r := range rows {
				var d platform.Domain
				if err := r.Decode(&d); err != nil {
					return fmt.Errorf("decode cached domain %s: %w", r.ID, err)
				}
				account := extraAccount(d.Extra, r.ParentID)
				if !view.keep(account) {
					continue
				}
				res.Domains = append(res.Domains, d)
				res.held = append(res.held, rowAt(cmd.Context(), rt, profName, account, "").Held())
				accounts = append(accounts, account)
			}
			title := ""
			if len(res.Domains) > 0 {
				title = listTitle(len(res.Domains), "registered domain", "registered domains", at, cached)
			}
			return rt.RenderTitled(title, res, func() output.Grid { return view.withAccounts(domainGrid(res.Domains), accounts) })
		}),
	}
}

func cachedDomain(ctx context.Context, rt *app.Runtime, profName, name string) (*platform.Domain, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	r, err := db.Get(ctx, inventory.Set{Platform: platform.AWS, Profile: profName}, platform.ResDomain, platform.NormalizeDomain(name))
	if err != nil {
		return nil, fmt.Errorf("%w: domain %q is not in the local inventory", platform.ErrNotFound, name)
	}
	var d platform.Domain
	if err := r.Decode(&d); err != nil {
		return nil, err
	}
	if !keepAccount(ctx, rt, profName, extraAccount(d.Extra, r.ParentID)) {
		return nil, fmt.Errorf("%w: domain %q is not in the local inventory of the accounts of this call", platform.ErrNotFound, name)
	}
	return &d, nil
}

// storeDomain writes a domain to the inventory, as a row of the account
// that holds it; not for a disabled account.
func storeDomain(ctx context.Context, rt *app.Runtime, profName string, d *platform.Domain) {
	if accountDisabled(ctx, rt, profName, extraAccount(d.Extra, "")) {
		return
	}
	if db, err := rt.DB(); err == nil {
		cfg, _ := rt.Config()
		_ = db.Upsert(ctx, inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResDomain},
			stampRows("", app.DomainResources([]platform.Domain{*d}))[0], cfg.TTLFor(platform.ResDomain))
	}
}

func domainGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the details of a registered domain",
		Long: help(docRoute53,
			`Show what Route 53 Domains knows about <domain>: its status, expiry date,
automatic renewal, transfer lock, WHOIS privacy, nameservers and
registrar.`,
			readLiveHelp,
			app.DomainArgHelp),
		Example: `  polyctl aws route53domains get example.com

  # as JSON
  polyctl aws route53domains get example.com -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			var d *platform.Domain
			var c *client
			if rt.Flags.Offline {
				if d, err = cachedDomain(cmd.Context(), rt, profName, args[0]); err != nil {
					return err
				}
			} else {
				if c, _, err = openClient(cmd.Context(), rt); err != nil {
					return err
				}
				if d, err = c.GetDomain(cmd.Context(), args[0]); err != nil {
					return err
				}
				storeDomain(cmd.Context(), rt, profName, d)
			}
			at := domainAt(cmd.Context(), rt, c, profName, d)
			rt.Infof("domain %s %s%s", d.Name, at.Via(), cacheNote(c == nil))
			return rt.Render(domainDetail{Domain: d, Held: at.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
}

func nsSetCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Replace the nameservers of a registered domain",
		Long: help(docRoute53,
			"Replace the nameservers of <domain> at Route 53 Domains with the ones given.\n"+app.NameserverHelp,
			app.NameserverSetHelp),
		Example: `  polyctl aws route53domains ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl aws route53domains ns set example.com ns1.example.net --dry-run`,
		Args: app.NameserverArgsOrInteractive(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.AWS, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			if len(args) < 2 {
				more, err := rt.PickNameservers(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				args = append(args, more...)
			}
			ns, err := app.Nameservers(args[1:])
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			at := domainAt(cmd.Context(), rt, c, prof.Name, &platform.Domain{Name: name})
			if at.Account == "" {
				// The row of the inventory names the account, when there is one.
				if row, err := cachedDomain(cmd.Context(), rt, prof.Name, name); err == nil {
					at = domainAt(cmd.Context(), rt, c, prof.Name, row)
				}
			}
			if done, err := rt.WouldWrite(at, app.NameserverChange(name, ns)); done || err != nil {
				return err
			}
			if err := c.SetNameservers(cmd.Context(), name, ns); err != nil {
				return err
			}
			// SetNameservers found the account that holds the domain.
			at = domainAt(cmd.Context(), rt, c, prof.Name, &platform.Domain{Name: name})
			rt.Infof("nameservers of %s set to %s%s", name, strings.Join(ns, ","), rt.Via(at))
			d, err := c.GetDomain(cmd.Context(), name)
			if err != nil {
				rt.Infof("note: could not re-read the domain: %v", err)
				d = &platform.Domain{Name: name, Nameservers: ns}
			} else {
				storeDomain(cmd.Context(), rt, prof.Name, d)
			}
			return rt.Render(domainDetail{Domain: d, Held: at.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
	return cmd
}

// ---------------------------------------------------------------- ec2

type instanceResult struct {
	Profile   string         `json:"profile" yaml:"profile"`
	Region    string         `json:"region" yaml:"region"`
	Cached    bool           `json:"cached" yaml:"cached"`
	Instances []instanceInfo `json:"instances" yaml:"instances"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r instanceResult) ListRows() any { return r.Instances }

// listTitle is the title of a list table, "3 volumes via aws/acme, region
// us-east-1": what the rows are, how many, and the place they were read
// from (listAt), with "(local inventory)" when the inventory
// answered.
func listTitle(n int, one, many string, where platform.Target, cached bool) string {
	return output.Count(n, one, many) + " " + where.Via() + cacheNote(cached)
}

// cacheNote marks the status line of an answer of the inventory.
func cacheNote(cached bool) string {
	if cached {
		return " (local inventory)"
	}
	return ""
}

// orID is the name of a zone, or its id when the name is not known.
func orID(z *platform.Zone) string {
	if z.Name != "" {
		return z.Name
	}
	return z.ID
}

func instanceGrid(instances []instanceInfo) output.Grid {
	g := output.Grid{Headers: []string{"ID", "NAME", "STATE", "TYPE", "AZ", "PRIVATE_IP", "PUBLIC_IP"}, Empty: "no instances",
		Context: []string{"AZ"}, Optional: []string{"NAME", "PRIVATE_IP", "PUBLIC_IP"}}
	for _, i := range instances {
		g.Rows = append(g.Rows, []string{i.ID, i.Name, i.State, i.Type, i.AZ, i.PrivateIP, i.PublicIP})
	}
	return g
}

// instanceGridOf is instanceGrid with the account of each instance when
// the login covers several accounts; the zone then says the region.
func instanceGridOf(v accountView, instances []instanceInfo) output.Grid {
	accounts := make([]string, len(instances))
	for i, in := range instances {
		accounts[i] = in.Account
	}
	return v.withAccounts(instanceGrid(instances), accounts)
}

func ec2Cmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ec2",
		Short: "Manage EC2 instances, key pairs, security groups and EBS volumes",
		Long: help(docInstances,
			`Manage EC2: instances, the key pairs and security groups they use, and
EBS volumes with their snapshots.`,
			`Start here:
  polyctl aws ec2 instance list           list the instances of your region
  polyctl aws ec2 instance create <name>  create an instance
  polyctl aws ec2 instance get <name|id>  show one instance`),
	}
	instance := &cobra.Command{
		Use:   "instance",
		Short: "Create, inspect, resize, start, stop and delete EC2 instances",
		Long: help(docInstances,
			`Manage EC2 instances: create, inspect, start, stop, resize and delete
them, and manage how you log in to them.`,
			`An instance is named by its Name tag or its id (i-...). polyctl finds its
account and region itself, in the AWS accounts of all your profiles.
--profile limits the search to one account.`,
			`A name that several instances have is asked about on a terminal. In
scripts it is exit code 5: pass the id, or --profile.`,
			`Log in:
  - ssh-key lists, adds and removes the SSH keys of a Linux instance.
  - password shows the login of a Windows instance polyctl created.`),
	}
	instance.AddCommand(ec2ListCmd(rt), ec2GetCmd(rt), ec2CreateCmd(rt), ec2DeleteCmd(rt), ec2RebootCmd(rt), ec2ResizeCmd(rt),
		ec2StateCmd(rt, "start"), ec2StateCmd(rt, "stop"), ec2PasswordCmd(rt), ec2SSHKeyCmd(rt), ec2AccessCmd(rt))
	cmd.AddCommand(instance, keyPairCmd(rt), securityGroupCmd(rt), volumeCmd(rt), snapshotCmd(rt))
	return cmd
}

func ec2ListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	var filters instanceFilters
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the EC2 instances of a region",
		Long: help(docInstances,
			`List the EC2 instances of your default region, in every state.`,
			regionListHelp("instances", "--region and the filters always ask"),
			`Filters:
  --state  one or more states, comma-separated: running, stopped,
           stopping, pending, terminated, shutting-down
  --type   one or more instance types, comma-separated
  --name   Name tags that contain the value; * and ? make it a pattern`,
			`An instance must match every filter you give.`),
		Example: `  polyctl aws ec2 instance list

  # the running instances whose name contains web, as JSON
  polyctl aws ec2 instance list --state running --name web -o json

  # another region
  polyctl aws ec2 instance list --region eu-west-1`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			for _, s := range filters.States {
				if !slices.Contains(instanceStates, s) {
					return app.UsageErrf("--state %q: expected one of %s", s, strings.Join(instanceStates, ", "))
				}
			}
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			res := instanceResult{Profile: profName, Region: region}
			if region != "" || !filters.empty() {
				if rt.Flags.Offline {
					return app.ErrOffline
				}
				c, _, err := openClient(cmd.Context(), rt)
				if err != nil {
					return err
				}
				res.Region = c.regionOr(region)
				// Every enabled account is asked, each in --region or in
				// the region of its profile.
				if res.Instances, err = sweepAccounts(cmd.Context(), c, func(ctx context.Context, ac *client) ([]instanceInfo, error) {
					got, err := ac.listInstancesFiltered(ctx, ac.regionOr(region), filters)
					for i := range got {
						got[i].Account = ac.ownerAccount(ctx)
					}
					return got, err
				}); err != nil {
					return err
				}
				v := viewOf(cmd.Context(), rt, profName, res.Region)
				where := liveAt(cmd.Context(), rt, c, profName, res.Region)
				if c.multi() && region == "" {
					where.Region = ""
				}
				title := ""
				if len(res.Instances) == 0 {
					rt.Infof("no matching instances %s", where.Via())
				} else {
					title = listTitle(len(res.Instances), "instance", "instances", where, false)
				}
				return rt.RenderTitled(title, res, func() output.Grid { return instanceGridOf(v, res.Instances) })
			}
			set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResInstance}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, err := openLogin(ctx, rt)
				if err != nil {
					return nil, err
				}
				res.Region = c.region
				return c.Sync(ctx, platform.ResInstance)
			})
			if err != nil {
				return err
			}
			res.Cached = cached
			if res.Region == "" {
				res.Region = profileRegion(rt, profName)
			}
			// The inventory holds the instances of every enabled region of
			// every enabled account; the list shows those of the region of
			// the profile of each account.
			v := viewOf(cmd.Context(), rt, profName, res.Region)
			for _, r := range rows {
				var i instanceInfo
				if err := r.Decode(&i); err != nil {
					return fmt.Errorf("decode cached instance %s: %w", r.ID, err)
				}
				if i.Account == "" {
					i.Account = rowAccount(r)
				}
				if !v.keep(i.Account) {
					continue
				}
				if res.Region == "" {
					res.Region, v.region = i.Region, i.Region
				}
				if want := v.regionOf(i.Account, false); i.Region != "" && i.Region != want {
					continue
				}
				res.Instances = append(res.Instances, i)
			}
			where := listAt(cmd.Context(), rt, profName, res.Region)
			if v.multi() {
				where.Region = ""
			}
			// The same title whether the inventory or the platform answered;
			// an empty answer of the platform is the Empty text alone.
			title := ""
			if cached || len(res.Instances) > 0 {
				title = listTitle(len(res.Instances), "instance", "instances", where, cached)
			}
			return rt.RenderTitled(title, res, func() output.Grid { return instanceGridOf(v, res.Instances) })
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", listRegionFlag)
	cmd.Flags().StringSliceVar(&filters.States, "state", nil, "only instances in these states, comma-separated, such as running,stopped")
	app.FlagValue(cmd.Flags(), "state", "states")
	cmd.Flags().StringSliceVar(&filters.Types, "type", nil, "only instances of these types (comma-separated)")
	app.FlagValue(cmd.Flags(), "type", "types")
	cmd.Flags().StringVar(&filters.Name, "name", "", "only instances whose Name tag contains this value; * and ? make it a pattern")
	return cmd
}

func ec2StateCmd(rt *app.Runtime, action string) *cobra.Command {
	var region string
	var force bool
	var wf app.WaitFlags
	want := stateRunning
	if action == "stop" {
		want = stateStopped
	}
	short, example := "Start a stopped EC2 instance", `  polyctl aws ec2 instance start web-01

  # wait until it runs, and print its addresses
  polyctl aws ec2 instance start web-01 --wait`
	long := help(docInstances,
		`Start a stopped EC2 instance. An instance that runs already is reported
unchanged.`,
		instanceArgHelp,
		`The instance gets a new public IP unless it has an Elastic IP. --wait
waits until the instance runs and prints its addresses.`)
	if action == "stop" {
		short, example = "Stop a running EC2 instance", `  polyctl aws ec2 instance stop web-01

  # in a script: no question, and wait until it is stopped
  polyctl aws ec2 instance stop web-01 --yes --wait`
		long = help(docInstances,
			`Stop a running EC2 instance. It is unavailable until you start it again;
an instance that is stopped already is reported unchanged.`,
			instanceArgHelp,
			confirmHelp("  You confirm the stop."),
			`--force stops the instance without a clean shutdown of its system.
--wait waits until the instance is stopped.`)
	}
	cmd := &cobra.Command{
		Use:     action + " <name|id>",
		Short:   short,
		Long:    long,
		Example: example,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			what, keep := "stopped AWS instance", statesIn(stateStopped)
			if action == "stop" {
				what, keep = "running AWS instance", statesIn(stateRunning, statePending)
			}
			if args, err = instanceArg(ctx, rt, args, region, what, keep); err != nil {
				return err
			}
			// The non-interactive flow without --yes is refused before any
			// lookup; a dry run stops nothing and needs no confirmation.
			if action == "stop" && !rt.DryRun() {
				if err := rt.CanConfirm("stop instance " + args[0]); err != nil {
					return err
				}
			}
			l, err := resolveInstance(ctx, rt, args[0], region, false)
			if err != nil {
				return err
			}
			target := l.target()
			label := instanceLabel(l.inst)
			cur := instanceState(l.inst)
			if cur == want {
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource(), Action: platform.Unchanged, ID: l.id(), Detail: cur}}})
			}
			change := platform.Change{Resource: l.resource(), Action: platform.Updated, ID: l.id(), Detail: action}
			if force {
				change.Detail = "stop (forced)"
			}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			if action == "stop" {
				ok, cerr := rt.Confirm(ctx, fmt.Sprintf("Stop instance %s (%s, %s)? It is unavailable until it is started again.", label, l.where(), cur), false)
				if cerr != nil {
					return cerr
				}
				if !ok {
					return fmt.Errorf("%w: cancelled; instance %s was not stopped", platform.ErrNothingToDo, label)
				}
				if cur == statePending {
					// StopInstances refuses an instance that never ran:
					// wait (at most --timeout) until it is running.
					rt.Infof("instance %s is pending; waiting until it is running before it is stopped", label)
					if _, werr := l.c.waitInstanceState(ctx, l.region, l.id(), l.name(), stateRunning, timeout); werr != nil {
						return fmt.Errorf("instance %s was not stopped: %w", label, werr)
					}
				}
				err = l.c.stopInstanceChecked(ctx, l.region, l.id(), force)
			} else {
				err = l.c.startInstanceChecked(ctx, l.region, l.id())
			}
			if err != nil {
				return err
			}
			rt.Infof("%s of %s requested%s (was %s)", action, label, rt.Via(target), cur)
			if wait {
				in, err := l.c.waitInstanceState(ctx, l.region, l.id(), l.name(), want, timeout)
				if err != nil {
					return fmt.Errorf("%s of %s was requested: %w", action, label, err)
				}
				l.inst = in
				if want == stateRunning {
					pub := awssdk.ToString(in.PublicIpAddress)
					change.Detail += "; running, public ip " + orNone(pub)
					change.Attrs = map[string]string{"public_ip": pub, "private_ip": awssdk.ToString(in.PrivateIpAddress)}
					rt.Infof("instance %s is running: public ip %s, private ip %s", label, orNone(pub), orNone(awssdk.ToString(in.PrivateIpAddress)))
				} else {
					change.Detail += "; stopped"
					rt.Infof("instance %s is stopped", label)
				}
				storeInstance(ctx, rt, l.profile, l.c, l.region, in)
			} else {
				l.reread(ctx, rt)
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&region, "region", "", instanceRegionFlag)
	if action == "stop" {
		cmd.Flags().BoolVar(&force, "force", false, "stop the instance without a clean shutdown of its system")
	}
	app.AddWaitFlags(cmd, &wf, false, defaultInstanceTimeout)
	return cmd
}

// pickRecordSet asks for the record set record delete deletes, from the
// sets of the zone (one option per name, type and set identifier, with its
// values and TTL; those of name only when it is given; the apex NS and SOA,
// which the zone cannot do without, left out). It returns the name, type
// and set identifier. None is nothing to do.
func pickRecordSet(rt *app.Runtime, z *platform.Zone, recs []platform.Record) (string, string, string, error) {
	apex := platform.NormalizeDomain(z.Name)
	type set struct {
		name, typ, setID string
		values           []string
		ttl              int
	}
	var sets []*set
	byKey := map[string]*set{}
	for _, r := range recs {
		n := platform.NormalizeDomain(r.Name)
		if n == apex && (r.Type == "NS" || r.Type == "SOA") {
			continue
		}
		setID := extraString(r.Extra, "set_identifier")
		key := n + "|" + r.Type + "|" + setID
		s := byKey[key]
		if s == nil {
			s = &set{name: r.Name, typ: r.Type, setID: setID, ttl: r.TTL}
			byKey[key] = s
			sets = append(sets, s)
		}
		s.values = append(s.values, r.Value)
	}
	chosen, err := app.PickOf(rt, app.Choice{Title: "Record set to delete from " + z.Name, Arg: "<name> [<type>]",
		Empty: app.NothingToDof("zone %s has no record set to delete", z.Name)}, sets,
		func(s *set) string { return recordSetLabel(s.name, s.typ, s.setID, s.values, s.ttl) })
	if err != nil {
		return "", "", "", err
	}
	return platform.FQDN(chosen.name, z.Name), chosen.typ, chosen.setID, nil
}

// pickSetID settles amb, the answer of LookupSet for a name and type that
// hold only routing-policy sets when no set identifier was given: a
// terminal lists the sets to choose one, and the non-interactive flow gets
// amb, which names the identifiers and --set-identifier (exit code 5).
func pickSetID(ctx context.Context, rt *app.Runtime, c *client, z *platform.Zone, fqdn, typ string, amb *app.AmbiguousError) (string, error) {
	if !rt.Interactive() {
		return "", amb
	}
	sets, err := c.recordSets(ctx, zoneID(z.ID), fqdn, typ)
	if err != nil {
		return "", err
	}
	rs, err := app.OneOf(rt, amb, sets, func(rs r53types.ResourceRecordSet) string {
		recs := recordsFromSet(zoneID(z.ID), rs)
		values := make([]string, len(recs))
		ttl := 0
		for i, r := range recs {
			values[i], ttl = r.Value, r.TTL
		}
		return recordSetLabel(platform.NormalizeDomain(fqdn), strings.ToUpper(typ), awssdk.ToString(rs.SetIdentifier), values, ttl)
	})
	if err != nil {
		return "", err
	}
	return awssdk.ToString(rs.SetIdentifier), nil
}

// recordSetLabel: "www.example.com  A  set us  198.51.100.2, 198.51.100.3
// ttl 60", the values of the set as one cell. The set identifier is all that
// tells the routed sets of one name and type apart, so it comes before the
// values: they can be longer than the terminal is wide, and a label is cut
// at its end.
func recordSetLabel(name, typ, setID string, values []string, ttl int) string {
	id, t := "", ""
	if setID != "" {
		id = "set " + setID
	}
	if ttl > 0 {
		t = fmt.Sprintf("ttl %d", ttl)
	}
	return prompt.Cells(name, typ, id, strings.Join(values, ", "), t)
}
