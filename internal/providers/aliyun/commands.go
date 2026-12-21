package aliyun

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Command returns the `polyctl aliyun` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "aliyun",
		Short: "Manage Alibaba Cloud: DNS, domains, ECS, VPCs, EIPs, ALB and CAS",
		Long: help("",
			`Manage Alibaba Cloud resources: Alibaba Cloud DNS domains and records,
registered domains, ECS instances with their security groups and key
pairs, VPCs and vSwitches, elastic IP addresses, Application Load
Balancers and the certificates uploaded to CAS.`,
			`Start here:
  polyctl aliyun whoami             check the login and show the account
  polyctl aliyun ecs instance list  list the instances of your region
  polyctl aliyun dns domain list    list the DNS domains
  polyctl aliyun account list       list the accounts of the login`,
			app.PlatformAccountHelp("Alibaba Cloud account"),
			`Region:
  Regional commands work in the region of your login (of each aliyun
  CLI profile with the aliyun CLI); --region names another one. An
  instance or a load balancer named finds its account and region.`,
			`Names:
  Alibaba Cloud does not keep names unique. A name that several
  resources have is asked about on a terminal. In scripts it is exit
  code 5: pass the id.`,
			`Most lists come from the local inventory while it is fresh; --refresh
reads them from Alibaba Cloud again.`),
	}
	cmd.AddCommand(
		app.WhoamiCommand(rt, platform.Aliyun, "On Alibaba Cloud it shows the account id, the ARN and the identity type of\nthe login, and how many accounts a login made with the aliyun CLI works\non."),
		accountCmd(rt), newDNSCmd(rt), newDomainCmd(rt), newECSCmd(rt), newVPCCmd(rt), newEIPCmd(rt), newALBCmd(rt), newCASCmd(rt))
	for _, sub := range cmd.Commands() {
		switch sub.Name() {
		case "dns", "domain", "ecs", "vpc", "eip", "alb", "cas":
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
	rt.SetFlagAsker(root, "region", rt.RegionAsker(platform.Aliyun, func(ctx context.Context, profile string) ([]string, string, error) {
		c, err := openLogin(rt, ctx, profile)
		if err != nil {
			return nil, "", err
		}
		regions, err := c.enabledRegions(ctx)
		return regions, c.region, err
	}, regionOfRow))
	app.AskFlags(root, "ecs instance create", "region=region", "type=ecs_instance_type", "vswitch", "security-group", "key-pair=ecs_key_pair")
	app.AskFlags(root, "ecs instance ensure", "region=region", "key-pair=ecs_key_pair")
	app.AskFlags(root, "vpc vswitch create", "zone", "vpc")
}

// openClient opens the aliyun client for the selected profile: the client
// of the account --account names, else of the login, which may cover
// several accounts (oneAccount, findAccount and the sweeps move it to
// one).
func openClient(rt *app.Runtime, ctx context.Context) (*client, platform.Profile, error) {
	c, p, err := rt.OpenFor(ctx, platform.Aliyun)
	if err != nil {
		return nil, p, err
	}
	ac, ok := c.(*client)
	if !ok {
		return nil, p, fmt.Errorf("profile %q did not open an Alibaba Cloud client", p.Name)
	}
	ac, err = pinAccount(ctx, rt, ac, p.Name)
	return ac, p, err
}

// openLogin opens a specific profile without --account: the client that
// refreshes a resource set of the inventory, which holds the rows of every
// enabled account whatever account a call names (its lists then keep the
// rows of that account).
func openLogin(rt *app.Runtime, ctx context.Context, name string) (*client, error) {
	c, _, err := rt.Open(ctx, name, platform.Aliyun)
	if err != nil {
		return nil, err
	}
	ac, ok := c.(*client)
	if !ok {
		return nil, fmt.Errorf("profile %q did not open an Alibaba Cloud client", name)
	}
	return ac, nil
}

// openNamed opens a specific profile, bound to the account --account
// names.
func openNamed(rt *app.Runtime, ctx context.Context, name string) (*client, error) {
	c, err := openLogin(rt, ctx, name)
	if err != nil {
		return nil, err
	}
	return pinAccount(ctx, rt, c, name)
}

// openRow opens the profile of a cached row, bound to the account of the
// row (in a login of several accounts).
func openRow(rt *app.Runtime, ctx context.Context, r inventory.Resource) (*client, error) {
	c, err := openLogin(rt, ctx, r.Profile)
	if err != nil {
		return nil, err
	}
	if c.multi() {
		account := rowAccount(r)
		if account == "" {
			// A row an earlier login of one account stored.
			return nil, fmt.Errorf("%w: the cached %s %s of aliyun/%s names no Alibaba Cloud account (cached by an earlier login); run polyctl sync --platform aliyun --profile %s",
				platform.ErrNotFound, r.Type, r.ID, r.Profile, r.Profile)
		}
		rt.SettleAccount(platform.Aliyun, r.Profile, account)
		return c.inAccount(ctx, account)
	}
	return pinAccount(ctx, rt, c, r.Profile)
}

func mustPositive(flag string, v int) error {
	if v < 0 {
		return fmt.Errorf("--%s must not be negative", flag)
	}
	return nil
}

// ---- dns -------------------------------------------------------------------

type zoneList struct {
	platform.Held `yaml:",inline"`

	Cached bool            `json:"cached" yaml:"cached"`
	Zones  []platform.Zone `json:"zones" yaml:"zones"`
	// held are the login and the account of each zone.
	held []platform.Held
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its login and account and the other fields of the result.
func (r zoneList) ListRows() any { return platform.HeldZones(r.Zones, r.held) }

type recordList struct {
	platform.Held `yaml:",inline"`

	Zone    string            `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{Use: "dns", Short: "Manage Alibaba Cloud DNS domains and their records",
		Long: help(docDNS,
			`Manage the domains hosted on Alibaba Cloud DNS (Alidns) and their
records.`,
			`Start here:
  polyctl aliyun dns domain list             list the DNS domains
  polyctl aliyun dns record list <domain>    list the records of one
  polyctl aliyun dns record create <domain>  add a record to it`)}
	domain := &cobra.Command{Use: "domain", Short: "List the domains hosted on Alibaba Cloud DNS",
		Long: help(docDNS,
			`List the domains hosted on Alibaba Cloud DNS. A DNS domain is what
other platforms call a zone.`)}
	domain.AddCommand(newDNSDomainListCmd(rt))
	record := &cobra.Command{Use: "record", Short: "List, create, update and delete the records of a DNS domain",
		Long: help(docDNS,
			`List, create, update and delete the records of a domain hosted on
Alibaba Cloud DNS.`,
			`A record can exist once per resolution line (default, telecom, unicom,
mobile, oversea, ...): the line says which visitors get the record.`)}
	record.AddCommand(newDNSRecordListCmd(rt), newDNSRecordCreateCmd(rt), newDNSRecordUpdateCmd(rt), newDNSRecordDeleteCmd(rt))
	cmd.AddCommand(domain, record)
	return cmd
}

func newDNSDomainListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the DNS domains of the account",
		Long: help(docDNS,
			`List the domains hosted on Alibaba Cloud DNS, with their edition,
record count and nameservers.`,
			inventoryHelp("domains")),
		Example: `  polyctl aliyun dns domain list

  # read from Alibaba Cloud again, as JSON
  polyctl aliyun dns domain list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			name, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			rows, cached, err := accountRows(cmd.Context(), rt, name, platform.ResZone, func(ctx context.Context, c *client) ([]platform.Resource, error) {
				zones, err := c.ListZones(ctx)
				if err != nil {
					return nil, err
				}
				return app.ZoneResources(zones), nil
			})
			if err != nil {
				return err
			}
			at := listAt(cmd.Context(), rt, name, len(rows))
			res := zoneList{Held: at.Held(), Cached: cached, Zones: make([]platform.Zone, 0, len(rows))}
			accounts := make([]string, 0, len(rows))
			for _, r := range rows {
				var z platform.Zone
				if err := r.Decode(&z); err != nil {
					return fmt.Errorf("decode cached zone %s: %w", r.ID, err)
				}
				account := rowAccount(r)
				res.Zones = append(res.Zones, z)
				res.held = append(res.held, rowAt(cmd.Context(), rt, name, account, "").Held())
				accounts = append(accounts, account)
			}
			view := viewOf(cmd.Context(), rt, name)
			rt.Infof("%s", app.ListTitle(output.Count(len(res.Zones), "domain", "domains"), at, cached))
			return rt.Render(res, func() output.Grid {
				g := output.Grid{Headers: []string{"DOMAIN", "VERSION", "RECORDS", "NAMESERVERS"}, Empty: "no domains",
					Optional: []string{"VERSION", "RECORDS", "NAMESERVERS"}}
				for _, z := range res.Zones {
					g.Rows = append(g.Rows, []string{z.Name, z.Status, output.Str(z.Extra["record_count"]), strings.Join(z.Nameservers, ",")})
				}
				return view.withAccounts(g, accounts)
			})
		}),
	}
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "LINE", "STATUS", "ID"}, Empty: "no records",
		Context: []string{"LINE"}, Optional: []string{"STATUS"}}
	for _, r := range recs {
		content := r.Value
		if r.Priority != nil {
			content = fmt.Sprintf("%d %s", *r.Priority, r.Value)
		}
		g.Rows = append(g.Rows, []string{r.Name, r.Type, content, platform.TTLLabel(platform.Aliyun, r), output.Str(r.Extra["line"]), output.Str(r.Extra["status"]), r.ID})
	}
	return g
}

func newDNSRecordListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <domain>",
		Short: "List the records of a DNS domain",
		Long: help(docDNS,
			`List the records of a DNS domain, with the value, TTL, resolution line,
status and id of each.`,
			inventoryHelp("records"),
			`--name and --type keep the records of one name, of one type, or of both.`,
			app.DomainArgHelp),
		Example: `  polyctl aliyun dns record list example.com

  # only the A records of www
  polyctl aliyun dns record list example.com --name www --type A

  # read from Alibaba Cloud again, as JSON
  polyctl aliyun dns record list example.com --refresh -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResZone, nil)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			set := inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: platform.ResDNSRecord, Scope: zone}
			rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				c, err := openNamed(rt, ctx, prof)
				if err != nil {
					return nil, err
				}
				if c, err = zoneAccount(ctx, rt, c, prof, zone); err != nil {
					return nil, err
				}
				recs, err := c.ListRecords(ctx, zone)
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
				return recs[i].Type < recs[j].Type
			})
			at := heldAt(cmd.Context(), rt, prof, platform.ResZone, zone)
			title := app.ListTitle(output.Count(len(recs), "record", "records")+" in "+zone, at, cached)
			return rt.RenderTitled(title, recordList{Held: at.Held(), Zone: zone, Cached: cached, Records: recs}, func() output.Grid {
				return recordGrid(recs)
			})
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only the records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only the records of this name: relative (www), @ or a full name")
	rt.EmptyAnswer(cmd, func(args []string) any { return recordList{Zone: app.Arg(args, 0)} })
	return cmd
}

// upsertRecord mirrors a mutated record into the inventory.
func upsertRecord(rt *app.Runtime, ctx context.Context, prof, zone string, rec platform.Record) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: platform.ResDNSRecord},
		app.RecordResources(zone, zone, []platform.Record{rec})[0], cfg.TTLFor(platform.ResDNSRecord))
}

func newDNSRecordCreateCmd(rt *app.Runtime) *cobra.Command {
	var line string
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "create <domain> <name> <type> <value>",
		Short: "Create a record in a DNS domain",
		Long: help(docDNS,
			`Create one DNS record in <domain>. The records the name already has
are kept.`,
			app.RecordArgsHelp("domain"),
			app.PlatformRecordTypesHelp(platform.Aliyun),
			app.RecordAskHelp("domain")),
		Example: `  polyctl aliyun dns record create example.com www A 203.0.113.10

  # an MX record at the apex, with its priority in front
  polyctl aliyun dns record create example.com @ MX "10 mail.example.com"

  # a record that only visitors on one resolution line get
  polyctl aliyun dns record create example.com www CNAME cdn.example.net \
    --line telecom`,
		Args:              app.RecordArgsOrInteractive(rt, 1, 1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.Aliyun), platform.Aliyun),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>) or, in the
			// former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: 1, Platform: platform.Aliyun, Creates: true})
			if err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], platform.Aliyun, platform.ResZone, nil)
			if err != nil {
				return app.RequiredPick(err, "<domain>")
			}
			if err := mustPositive("ttl", ttl); err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			c, p, err := openClient(rt, cmd.Context())
			if err != nil {
				return err
			}
			if c, err = zoneAccount(cmd.Context(), rt, c, p.Name, zone); err != nil {
				return err
			}
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.Aliyun, Zone: zone,
				Existing: func() ([]platform.Record, error) { return c.ListRecords(cmd.Context(), zone) }}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			v := checked[0]
			rec := platform.Record{ZoneID: zone, Name: platform.FQDN(in.Name, zone), Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
			if line != "" {
				rec.Extra = map[string]any{"line": line}
			}
			at := c.domainAt(p.Name, zone)
			if done, err := rt.WouldWrite(at, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Created, Detail: rec.Value}); done || err != nil {
				return err
			}
			out, err := c.CreateRecord(cmd.Context(), zone, rec)
			if err != nil {
				return err
			}
			upsertRecord(rt, cmd.Context(), p.Name, zone, *out)
			title := fmt.Sprintf("created %s %s -> %s (id %s)%s", out.Name, out.Type, out.Value, out.ID, rt.Via(at))
			return rt.RenderTitled(title, recordList{Held: at.Held(), Zone: zone, Records: []platform.Record{*out}}, func() output.Grid {
				return recordGrid([]platform.Record{*out})
			})
		},
	}
	app.FormerRecordFlags(cmd, false)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the record; 0 takes the default of Alibaba Cloud DNS, 600")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of an MX record, 1-50, when not in front of its value")
	cmd.Flags().StringVar(&line, "line", "", "resolution line: default, telecom, unicom, mobile, oversea, ...")
	return cmd
}

// recordTargetForm is the form of update and delete: the record by name,
// --id, or the former <record-id> after the first argument.
var recordTargetForm = app.RecordTargetForm{FormerID: true}

// recordTargetHelp says how update and delete find their record.
var recordTargetHelp = recordTargetForm.Help("domain", "polyctl aliyun dns record list")

// lineQualifier is the resolution line as one more way to tell records
// apart: alidns holds a record of one name, type and value once per line.
// flag is the flag of the command that says which line is meant.
func lineQualifier(flag, line string) []app.RecordQualifier {
	return []app.RecordQualifier{{Flag: flag, Noun: "line", Value: line, Of: recordLine}}
}

// lineMark notes the line of a record in a list when it is not the default
// one.
func lineMark(r platform.Record) string {
	if l := recordLine(r); l != "" && l != defaultLine {
		return "line " + l
	}
	return ""
}

// lineWithID refuses a line beside --id, which names the record already.
func lineWithID(cmd *cobra.Command, flag string) error {
	if cmd.Flags().Changed("id") && cmd.Flags().Changed(flag) {
		return app.UsageErrf("--id selects one record; it cannot be combined with --%s", flag)
	}
	return nil
}

func newDNSRecordUpdateCmd(rt *app.Runtime) *cobra.Command {
	var typ, name, value, line, id, currentLine string
	var ttl, priority int
	changeFlags := []string{"value", "ttl", "priority", "line", "name", "type"}
	cmd := &cobra.Command{
		Use:   "update <domain> [<name> [<type> [<value>]]]",
		Short: "Update one record of a DNS domain",
		Long: help(docDNS,
			`Update one DNS record of <domain>: the record of <name>, or the one of
--id. Only what you give with a flag changes: the arguments <type> and
<value> say which record you mean, --type and --value what it becomes.`,
			recordTargetHelp,
			`A record can exist once per resolution line: --current-line says which
line the record you mean is on, and --line moves it to another line.`,
			app.RecordUpdateHelp("domain")),
		Example: `  # the only record of www gets a new value
  polyctl aliyun dns record update example.com www --value 203.0.113.20

  # one of several A records of www, named by its value
  polyctl aliyun dns record update example.com www A 203.0.113.10 \
    --value 203.0.113.20

  # the record on one resolution line gets a new TTL
  polyctl aliyun dns record update example.com www A \
    --current-line telecom --ttl 900

  # by id, as "dns record list" shows it: move it to another line
  polyctl aliyun dns record update example.com --id 9001 --line unicom`,
		Args:              recordTargetForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordTargetForm.Complete(rt, app.CompleteDomainArg(rt, platform.Aliyun), platform.Aliyun),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			if err := lineWithID(cmd, "current-line"); err != nil {
				return err
			}
			changes, err := rt.RecordChanges(cmd, changeFlags...)
			if err != nil {
				return err
			}
			if err := mustPositive("ttl", ttl); err != nil {
				return err
			}
			if err := app.CheckRecordChange(cmd, platform.Aliyun, target.TypeOf()); err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResZone, nil)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			c, p, err := openClient(rt, cmd.Context())
			if err != nil {
				return err
			}
			if c, err = zoneAccount(cmd.Context(), rt, c, p.Name, zone); err != nil {
				return err
			}
			existing, err := c.ListRecords(cmd.Context(), zone)
			if err != nil {
				return err
			}
			chosen, err := rt.SelectRecords(target.Select(app.RecordSelect{Zone: zone, Records: existing, ID: id, One: true, Verb: "Update",
				Qualifiers: lineQualifier("--current-line", currentLine), Mark: lineMark, Grid: recordGrid}))
			if err != nil {
				return err
			}
			cur := chosen.Records[0]
			if !changes {
				if value, err = rt.AskNewRecordValue(platform.Aliyun, cur); err != nil {
					return err
				}
			}
			rec := cur
			rec.Extra = make(map[string]any, len(cur.Extra)+1)
			for k, v := range cur.Extra {
				rec.Extra[k] = v
			}
			if typ != "" {
				rec.Type = strings.ToUpper(typ)
			}
			if cmd.Flags().Changed("name") {
				rec.Name = platform.FQDN(name, zone)
			}
			if value != "" {
				rec.Value = value
			}
			if cmd.Flags().Changed("ttl") {
				rec.TTL = ttl
			}
			if cmd.Flags().Changed("priority") {
				pr := priority
				rec.Priority = &pr
			}
			if line != "" {
				rec.Extra["line"] = line
			}
			if err := app.CheckRecordUpdate(cmd, platform.Aliyun, cur, &rec); err != nil {
				return err
			}
			at := c.domainAt(p.Name, zone)
			if done, err := rt.WouldWrite(at, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Updated, ID: cur.ID, Detail: platform.RecordUpdateNote(platform.Aliyun, cur, rec)}); done || err != nil {
				return err
			}
			out, err := c.UpdateRecord(cmd.Context(), zone, rec)
			if err != nil {
				return err
			}
			upsertRecord(rt, cmd.Context(), p.Name, zone, *out)
			title := fmt.Sprintf("updated %s %s (id %s): %s%s", out.Name, out.Type, out.ID, platform.RecordUpdateNote(platform.Aliyun, cur, *out), rt.Via(at))
			return rt.RenderTitled(title, recordList{Held: at.Held(), Zone: zone, Records: []platform.Record{*out}}, func() output.Grid {
				return recordGrid([]platform.Record{*out})
			})
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "update the one record with this id, as dns record list shows it")
	cmd.Flags().StringVar(&currentLine, "current-line", "", "resolution line the record is on, to tell records apart")
	cmd.Flags().StringVar(&typ, "type", "", "new record type")
	cmd.Flags().StringVar(&name, "name", "", "new record name, relative to the domain (www, @)")
	cmd.Flags().StringVar(&value, "value", "", "new record value")
	cmd.Flags().IntVar(&ttl, "ttl", 0, "new TTL of the record")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "new priority of an MX record, 1-50")
	cmd.Flags().StringVar(&line, "line", "", "new resolution line")
	return cmd
}

// recordDeleteResult is the output of dns record delete. Deleted is the id
// of the record when one was deleted, as the command printed it when it took
// one record id.
type recordDeleteResult struct {
	platform.Held `yaml:",inline"`

	Zone    string            `json:"zone" yaml:"zone"`
	Deleted string            `json:"deleted,omitempty" yaml:"deleted,omitempty"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func newDNSRecordDeleteCmd(rt *app.Runtime) *cobra.Command {
	var id, line string
	cmd := &cobra.Command{
		Use:   "delete <domain> [<name> [<type> [<value>]]]",
		Short: "Delete records of a DNS domain by name, or one record by id",
		Long: help(docDNS,
			`Delete the records of <name> in <domain>, or the one record with --id.`,
			recordTargetHelp,
			`A record can exist once per resolution line. --line deletes the records
on that line only, when records of the name differ in nothing else.`,
			app.RecordDeleteHelp("domain")),
		Example: `  # every record of www, when they are of one type
  polyctl aliyun dns record delete example.com www

  # the A records of www, or one of them by its value
  polyctl aliyun dns record delete example.com www A
  polyctl aliyun dns record delete example.com www A 203.0.113.10

  # only the record on one resolution line
  polyctl aliyun dns record delete example.com www A --line telecom

  # by id, as "dns record list" shows it
  polyctl aliyun dns record delete example.com --id 9001`,
		Args:              recordTargetForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordTargetForm.Complete(rt, app.CompleteDomainArg(rt, platform.Aliyun), platform.Aliyun),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := recordTargetForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			if err := lineWithID(cmd, "line"); err != nil {
				return err
			}
			args, err = rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			c, p, err := openClient(rt, cmd.Context())
			if err != nil {
				return err
			}
			if c, err = zoneAccount(cmd.Context(), rt, c, p.Name, domain); err != nil {
				return err
			}
			existing, err := c.ListRecords(cmd.Context(), domain)
			if err != nil {
				return err
			}
			zone := platform.Zone{ID: domain, Name: domain}
			sel := target.Select(app.RecordSelect{Zone: domain, Records: existing, ID: id, Verb: "Delete",
				Qualifiers: lineQualifier("--line", line), Mark: lineMark, Grid: recordGrid})
			sel.Offer, _ = app.DeletableRecords(c, zone)
			chosen, err := rt.SelectRecords(sel)
			if err != nil {
				return err
			}
			del := app.RecordsDelete{Target: c.domainAt(p.Name, domain),
				Zone: zone, DNS: c, Records: chosen.Records, Grid: recordGrid, Exact: sel.Exact(chosen)}
			if done, err := rt.DeleteRecords(cmd.Context(), del); !done || err != nil {
				return err
			}
			res := recordDeleteResult{Held: del.Target.Held(), Zone: domain, Records: chosen.Records}
			if len(chosen.Records) == 1 {
				res.Deleted = chosen.Records[0].ID
			}
			return rt.Render(res, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id, as dns record list shows it")
	cmd.Flags().StringVar(&line, "line", "", "only the records on this resolution line, to tell records apart")
	return cmd
}

// ---- domain (registrar) ----------------------------------------------------

type domainList struct {
	platform.Held `yaml:",inline"`

	Cached  bool              `json:"cached" yaml:"cached"`
	Domains []platform.Domain `json:"domains" yaml:"domains"`
	// held are the login and the account of each domain.
	held []platform.Held
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its login and account and the other fields of the result.
func (r domainList) ListRows() any {
	rows := make([]platform.HeldDomain, len(r.Domains))
	for i := range r.Domains {
		rows[i] = platform.HeldDomain{Domain: &r.Domains[i], Held: r.held[i]}
	}
	return rows
}

func newDomainCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{Use: "domain", Short: "Inspect registered domains and set their nameservers",
		Long: help(docDNS,
			`Inspect the domains registered with Alibaba Cloud, and set their
nameservers.`,
			`Start here:
  polyctl aliyun domain list             list the registered domains
  polyctl aliyun domain get <domain>     show one domain
  polyctl aliyun domain ns get <domain>  show its nameservers`)}
	ns := &cobra.Command{Use: "ns", Short: "Show and replace the nameservers of a registered domain",
		Long: help(docDNS,
			`Show the nameservers a registered domain has at the registrar, or
replace them.`)}
	ns.AddCommand(newDomainNSGetCmd(rt), newDomainNSSetCmd(rt))
	cmd.AddCommand(newDomainListCmd(rt), newDomainGetCmd(rt), ns)
	return cmd
}

// nameserversResult is the output of `aliyun domain ns get`.
type nameserversResult struct {
	platform.Held `yaml:",inline"`

	Cached      bool     `json:"cached" yaml:"cached"`
	Domain      string   `json:"domain" yaml:"domain"`
	Nameservers []string `json:"nameservers" yaml:"nameservers"`
}

func newDomainNSGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the nameservers of a registered domain",
		Long: help(docDNS,
			`Show the nameservers a registered domain has at the registrar.`,
			inventoryHelp("nameservers"),
			app.DomainArgHelp),
		Example: `  polyctl aliyun domain ns get example.com`,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			d, cached, err := loadDomain(rt, cmd.Context(), prof, platform.NormalizeDomain(args[0]))
			if err != nil {
				return err
			}
			at := heldAt(cmd.Context(), rt, prof, platform.ResDomain, d.Name)
			rt.Infof("nameservers of %s %s%s", d.Name, at.Via(), output.CacheNote(cached))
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

func newDomainListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the domains registered in the account",
		Long: help(docDNS,
			`List the domains registered with Alibaba Cloud in the account, with
their status, expiry date and nameservers.`,
			inventoryHelp("domains")),
		Example: `  polyctl aliyun domain list

  # read from Alibaba Cloud again, as JSON
  polyctl aliyun domain list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			rows, cached, err := accountRows(cmd.Context(), rt, prof, platform.ResDomain, func(ctx context.Context, c *client) ([]platform.Resource, error) {
				domains, err := c.ListDomains(ctx)
				if err != nil {
					return nil, err
				}
				return app.DomainResources(domains), nil
			})
			if err != nil {
				return err
			}
			at := listAt(cmd.Context(), rt, prof, len(rows))
			res := domainList{Held: at.Held(), Cached: cached, Domains: make([]platform.Domain, 0, len(rows))}
			accounts := make([]string, 0, len(rows))
			for _, r := range rows {
				var d platform.Domain
				if err := r.Decode(&d); err != nil {
					return fmt.Errorf("decode cached domain %s: %w", r.ID, err)
				}
				account := rowAccount(r)
				res.Domains = append(res.Domains, d)
				res.held = append(res.held, rowAt(cmd.Context(), rt, prof, account, "").Held())
				accounts = append(accounts, account)
			}
			view := viewOf(cmd.Context(), rt, prof)
			rt.Infof("%s", app.ListTitle(output.Count(len(res.Domains), "domain", "domains"), at, cached))
			return rt.Render(res, func() output.Grid {
				g := output.Grid{Headers: []string{"DOMAIN", "STATUS", "EXPIRES", "NAMESERVERS"}, Empty: "no domains",
					Optional: []string{"EXPIRES", "NAMESERVERS"}}
				for _, d := range res.Domains {
					g.Rows = append(g.Rows, []string{d.Name, d.Status, d.ExpiresAt, strings.Join(d.Nameservers, ",")})
				}
				return view.withAccounts(g, accounts)
			})
		}),
	}
}

func domainKV(d *platform.Domain) output.Grid {
	pairs := []string{"DOMAIN", d.Name, "STATUS", d.Status, "EXPIRES", d.ExpiresAt, "NAMESERVERS", strings.Join(d.Nameservers, ","),
		"LOCKED", output.Str(d.Locked), "PRIVACY", output.Str(d.Privacy)}
	keys := make([]string, 0, len(d.Extra))
	for k := range d.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		pairs = append(pairs, strings.ToUpper(k), output.Str(d.Extra[k]))
	}
	return output.KV(pairs...)
}

// domainDetail is the output of `aliyun domain get`: the domain plus where
// it came from.
type domainDetail struct {
	platform.HeldDomain `yaml:",inline"`
	Cached              bool `json:"cached" yaml:"cached"`
}

// loadDomain returns the registrar record of a domain from the local
// inventory when it is fresh (or --offline), otherwise from the registrar
// (mirroring it into the inventory).
func loadDomain(rt *app.Runtime, ctx context.Context, prof, name string) (*platform.Domain, bool, error) {
	set := inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: platform.ResDomain}
	need, err := rt.NeedsRefresh(ctx, set)
	if err != nil {
		return nil, false, err
	}
	if need {
		c, err := openNamed(rt, ctx, prof)
		if err != nil {
			return nil, false, err
		}
		if c, err = domainAccount(ctx, rt, c, prof, name); err != nil {
			return nil, false, err
		}
		d, err := c.GetDomain(ctx, name)
		if err != nil {
			return nil, false, err
		}
		upsertDomain(rt, ctx, prof, d)
		return d, false, nil
	}
	db, err := rt.DB()
	if err != nil {
		return nil, false, err
	}
	r, err := db.Get(ctx, set, platform.ResDomain, name)
	if err != nil {
		return nil, false, fmt.Errorf("domain %s in the local inventory of %s: %w", name, rowAt(ctx, rt, prof, "", ""), err)
	}
	var d platform.Domain
	if err := r.Decode(&d); err != nil {
		return nil, false, fmt.Errorf("decode cached domain %s: %w", name, err)
	}
	return &d, true, nil
}

// upsertDomain mirrors a registrar record into the inventory.
func upsertDomain(rt *app.Runtime, ctx context.Context, prof string, d *platform.Domain) {
	account, ok := storeAccount(ctx, rt, prof)
	if !ok {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	row := app.DomainResources([]platform.Domain{*d})[0]
	if account != "" {
		dd := *d
		dd.Extra = withAccountExtra(dd.Extra, account)
		row.Data, row.ParentID = dd, account
	}
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: platform.ResDomain}, row, cfg.TTLFor(platform.ResDomain))
}

func newDomainGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the details of a registered domain",
		Long: help(docDNS,
			`Show a registered domain: its status, expiry date, nameservers,
transfer lock and WHOIS privacy.`,
			inventoryHelp("details"),
			app.DomainArgHelp),
		Example: `  polyctl aliyun domain get example.com

  # as JSON
  polyctl aliyun domain get example.com -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResDomain, nil)
			if err != nil {
				return err
			}
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			d, cached, err := loadDomain(rt, cmd.Context(), prof, platform.NormalizeDomain(args[0]))
			if err != nil {
				return err
			}
			at := heldAt(cmd.Context(), rt, prof, platform.ResDomain, d.Name)
			rt.Infof("domain %s %s%s", d.Name, at.Via(), output.CacheNote(cached))
			return rt.Render(domainDetail{HeldDomain: platform.HeldDomain{Domain: d, Held: at.Held()}, Cached: cached}, func() output.Grid { return domainKV(d) })
		},
	}
}

func newDomainNSSetCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <domain> <nameserver>...",
		Short: "Replace the nameservers of a registered domain",
		Long: help(docDNS,
			"Replace the nameservers of <domain> at the registrar with the ones given.\n"+app.NameserverHelp,
			app.NameserverSetHelp),
		Example: `  polyctl aliyun domain ns set example.com ns1.example.net ns2.example.net

  # show the change and make none
  polyctl aliyun domain ns set example.com ns1.example.net,ns2.example.net \
    --dry-run`,
		Args: app.NameserverArgsOrInteractive(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := rt.DomainArg(cmd.Context(), args, platform.Aliyun, platform.ResDomain, nil)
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
			c, p, err := openClient(rt, cmd.Context())
			if err != nil {
				return err
			}
			name := platform.NormalizeDomain(args[0])
			if c, err = domainAccount(cmd.Context(), rt, c, p.Name, name); err != nil {
				return err
			}
			at := c.domainAt(p.Name, name)
			if done, err := rt.WouldWrite(at, app.NameserverChange(name, ns)); done || err != nil {
				return err
			}
			// SetNameservers waits for the registrar task; on ErrTaskPending
			// (or any failure) nothing is mirrored into the inventory.
			if err := c.SetNameservers(cmd.Context(), name, ns); err != nil {
				return err
			}
			rt.Infof("nameservers of %s set to %s%s", name, strings.Join(ns, ","), rt.Via(at))
			d, err := c.GetDomain(cmd.Context(), name)
			if err != nil {
				return rt.Render(nameserversResult{Held: at.Held(), Domain: name, Nameservers: ns}, func() output.Grid {
					return output.KV("DOMAIN", name, "NAMESERVERS", strings.Join(ns, ","))
				})
			}
			upsertDomain(rt, cmd.Context(), p.Name, d)
			return rt.Render(platform.HeldDomain{Domain: d, Held: at.Held()}, func() output.Grid { return domainKV(d) })
		},
	}
	return cmd
}

// ---- ecs -------------------------------------------------------------------

type instanceList struct {
	platform.Held `yaml:",inline"`

	Region    string     `json:"region,omitempty" yaml:"region,omitempty"`
	Cached    bool       `json:"cached" yaml:"cached"`
	Instances []Instance `json:"instances" yaml:"instances"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r instanceList) ListRows() any { return r.Instances }

func instanceGrid(list []Instance) output.Grid {
	g := output.Grid{Headers: []string{"ID", "NAME", "STATUS", "TYPE", "ZONE", "PRIVATE IP", "PUBLIC IP"}, Empty: "no instances",
		Context: []string{"ZONE"}, Optional: []string{"NAME", "PRIVATE IP", "PUBLIC IP"}}
	for _, in := range list {
		g.Rows = append(g.Rows, []string{in.ID, in.Name, in.Status, in.Type, in.Zone, in.PrivateIP, in.PublicIP})
	}
	return g
}

func newECSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{Use: "ecs", Short: "Manage ECS instances, security groups, key pairs and images",
		Long: help(docInstances,
			`Manage Elastic Compute Service (ECS): instances, the security groups
and key pairs they use, and the public images they are created from.`,
			`Start here:
  polyctl aliyun ecs instance list           list the instances
  polyctl aliyun ecs instance ensure <name>  create one with all it needs
  polyctl aliyun ecs instance get <name|id>  show one instance`)}
	instance := &cobra.Command{Use: "instance", Short: "Create, inspect, resize, start, stop and delete ECS instances",
		Long: help(docInstances,
			`Manage ECS instances: create, inspect, start, stop, resize and delete
them, and manage how you log in to them.`,
			`An instance is named by its name or its id (i-...). polyctl finds its
account and region itself, in the Alibaba Cloud accounts of all your
profiles. --profile limits the search to one account.`,
			sameNameHelp("instances", "the id"),
			`Create:
  - ensure creates the instance with all it needs: key pair, VPC,
    vSwitches, security group and EIP.
  - create uses a vSwitch and a security group that exist.`,
			`Log in:
  - ssh-key lists, adds and removes the SSH keys of a Linux instance.
  - password shows the login of a Windows instance polyctl created.`)}
	instance.AddCommand(newECSListCmd(rt), ecsGetCmd(rt), ecsCreateCmd(rt), ecsDeleteCmd(rt), ecsRebootCmd(rt), ecsResizeCmd(rt),
		newECSStartCmd(rt), newECSStopCmd(rt), ecsEnsureCmd(rt), ecsPasswordCmd(rt), ecsSSHKeyCmd(rt), ecsAccessCmd(rt))
	cmd.AddCommand(instance, newSecurityGroupCmd(rt), newKeyPairCmd(rt), newImageCmd(rt))
	return cmd
}

func newECSListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the ECS instances of a region",
		Long: help(docInstances,
			`List the ECS instances of the region of your login, or of --region, in
every state.`,
			inventoryHelp("instances")),
		Example: `  polyctl aliyun ecs instance list

  # another region, as JSON
  polyctl aliyun ecs instance list --region cn-hongkong -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			// The sets are always scoped to a region (of an account): an
			// unscoped read would return the instances of every region
			// listed before.
			rows, cached, regions, err := regionalRows(cmd.Context(), rt, prof, region, platform.ResInstance, func(ctx context.Context, c *client, region string) ([]platform.Resource, error) {
				return c.instanceResources(ctx, region)
			})
			if err != nil {
				return err
			}
			list := make([]Instance, 0, len(rows))
			accounts := make([]string, 0, len(rows))
			for _, r := range rows {
				var in Instance
				if err := r.Decode(&in); err != nil {
					return fmt.Errorf("decode cached instance %s: %w", r.ID, err)
				}
				list = append(list, in)
				accounts = append(accounts, rowAccount(r))
			}
			at := listAt(cmd.Context(), rt, prof, len(rows))
			title := listTitle(output.CountOrNo(len(list), "instance", "instances", "instances"), at, regions, cached)
			view := viewOf(cmd.Context(), rt, prof)
			return rt.RenderTitled(title, instanceList{Held: at.Held(), Region: regionsLabel(regions), Cached: cached, Instances: list}, func() output.Grid {
				return view.withAccounts(instanceGrid(list), accounts)
			})
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// resolveRegion returns the explicit region or the profile's region
// (metadata "region", else DefaultRegion), as the client would use.
func resolveRegion(rt *app.Runtime, prof, region string) (string, error) {
	if region != "" {
		return region, nil
	}
	cfg, err := rt.Config()
	if err != nil {
		return "", err
	}
	p, err := cfg.Account(prof, platform.Aliyun)
	if err != nil {
		return "", err
	}
	if r := strings.TrimSpace(p.Metadata[metaRegion]); r != "" {
		return r, nil
	}
	return DefaultRegion, nil
}

// refreshInstance re-reads an instance after start/stop and mirrors it into the inventory.
func refreshInstance(rt *app.Runtime, ctx context.Context, c *client, prof, region, id string) *Instance {
	in, err := c.describeInstance(ctx, region, id)
	if err != nil {
		return nil
	}
	storeInstance(ctx, rt, prof, *in)
	return in
}

func newECSStartCmd(rt *app.Runtime) *cobra.Command { return newECSPowerCmd(rt, "start") }

func newECSStopCmd(rt *app.Runtime) *cobra.Command { return newECSPowerCmd(rt, "stop") }

// newECSPowerCmd builds `ecs instance start` and `stop`.
func newECSPowerCmd(rt *app.Runtime, verb string) *cobra.Command {
	var region string
	var force bool
	var w app.WaitFlags
	want := instRunning
	if verb == "stop" {
		want = instStopped
	}
	short, long, example := "Start a stopped ECS instance", help(docInstances,
		`Start a stopped ECS instance. An instance that runs already is reported
unchanged.`,
		instanceArgHelp,
		`--wait waits until the instance runs.`), `  polyctl aliyun ecs instance start site-a

  # wait until it runs
  polyctl aliyun ecs instance start site-a --wait`
	if verb == "stop" {
		short, long, example = "Stop a running ECS instance", help(docInstances,
			`Stop a running ECS instance. It is unavailable until you start it again;
an instance that is stopped already is reported unchanged.`,
			instanceArgHelp,
			confirmHelp("  You confirm the stop."),
			`--force cuts the power instead of shutting the system down.
--wait waits until the instance is stopped.`), `  polyctl aliyun ecs instance stop site-a

  # in a script: no question, and wait until it is stopped
  polyctl aliyun ecs instance stop site-a --yes --wait`
	}
	cmd := &cobra.Command{
		Use:     verb + " <name|id>",
		Short:   short,
		Long:    long,
		Example: example,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := w.Resolve(cmd)
			if err != nil {
				return err
			}
			// start offers the Stopped instances, stop the running ones.
			keep, what := statusIn(instStopped), "Stopped aliyun instance"
			if verb == "stop" {
				keep, what = statusIn(instRunning, instStarting), "Running aliyun instance"
			}
			if args, err = instanceArg(ctx, rt, args, region, what, keep); err != nil {
				return err
			}
			// Before anything else: the non-interactive flow without --yes
			// is refused without needing credentials or the network. A dry
			// run stops nothing, so it needs no confirmation.
			if verb == "stop" && !rt.DryRun() {
				if err := rt.CanConfirm("stop instance " + args[0]); err != nil {
					return err
				}
			}
			s, in, err := resolveECSInstance(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			label := instanceLabel(in)
			if in.Status == want {
				return rt.RenderReport(platform.Report{Target: s.target(), DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: "instance/" + label, Action: platform.Unchanged, ID: in.ID, Detail: in.Status}}})
			}
			change := platform.Change{Resource: "instance/" + label, Action: platform.Updated, ID: in.ID, Detail: verb}
			if force {
				change.Detail = "stop (forced)"
			}
			if done, err := rt.WouldWrite(s.target(), change); done || err != nil {
				return err
			}
			if verb == "stop" {
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Stop instance %s (%s)? It is unavailable until it is started again.", label, in.Status), false)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%w: cancelled; instance %s was not stopped", platform.ErrNothingToDo, label)
				}
				err = s.c.StopInstance(ctx, s.region, in.ID, force)
			} else {
				err = s.c.StartInstance(ctx, s.region, in.ID)
			}
			if err != nil {
				return err
			}
			rt.Infof("%s of %s requested%s (was %s)", verb, label, rt.Via(s.target()), in.Status)
			if wait {
				if verb == "start" {
					took, err := waitInstanceRunning(ctx, s, in.ID, label, timeout)
					if err != nil {
						return fmt.Errorf("start of %s was requested: %w", label, err)
					}
					rt.Infof("instance %s is Running (waited %s)", label, took.Round(time.Second))
				} else {
					if err := waitInstanceStatus(ctx, s, in.ID, label, instStopped, timeout); err != nil {
						return fmt.Errorf("stop of %s was requested: %w", label, err)
					}
					rt.Infof("instance %s is Stopped", label)
				}
				change.Detail += "; " + want
			}
			if after := refreshInstance(rt, ctx, s.c, s.profile, s.region, in.ID); after != nil && verb == "start" && wait {
				change.Attrs = map[string]string{"public_ip": after.PublicIP, "private_ip": after.PrivateIP}
			}
			return rt.RenderReport(platform.Report{Target: s.target(), Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&region, "region", "", instanceRegionFlag)
	if verb == "stop" {
		cmd.Flags().BoolVar(&force, "force", false, "cut the power instead of shutting the system down")
	}
	app.AddWaitFlags(cmd, &w, false, defaultInstanceTimeout)
	return cmd
}
