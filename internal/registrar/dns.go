package registrar

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func (c *commands) dnsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: c.text("Manage the DNS records {name} hosts for a domain"),
		Long: c.help("dns-records",
			c.para("List, add, replace and delete the DNS records {name} hosts for a domain."),
			app.HelpFill(c.RecordIDHelp),
			`To work by domain on any platform, or to bring records to a wanted
state, use "polyctl dns".`),
	}
	cmd.AddCommand(c.dnsListCmd(), c.dnsAddCmd(), c.dnsUpsertCmd(), c.dnsDeleteCmd())
	return cmd
}

type dnsResult struct {
	platform.Held `yaml:",inline"`

	Zone    string            `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func (c *commands) recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}, Empty: "no records", Wide: []string{"ID"}}
	for _, r := range recs {
		g.Rows = append(g.Rows, []string{r.Name, r.Type, r.Shown(), platform.TTLLabel(c.ID, r), r.ID})
	}
	return g
}

// refreshRecords re-reads the records of a zone and replaces the cached
// ones, so that later reads see the mutation (best effort).
func (c *commands) refreshRecords(ctx context.Context, rc Client, profile, zone string) {
	recs, err := rc.ListRecords(ctx, zone)
	if err != nil {
		c.rt.Verbosef("warning: re-read records of %s: %v", zone, err)
		return
	}
	db, err := c.rt.DB()
	if err != nil {
		return
	}
	cfg, err := c.rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: c.ID, Profile: profile, Type: platform.ResDNSRecord, Scope: zone}
	if err := db.Replace(ctx, set, app.RecordResources(zone, zone, recs), cfg.TTLFor(platform.ResDNSRecord)); err != nil {
		c.rt.Verbosef("warning: cache records of %s: %v", zone, err)
	}
}

func (c *commands) dnsListCmd() *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <domain>",
		Short: "List the DNS records of a domain",
		Long: c.help("dns-records",
			c.para("List the DNS records {name} hosts for <domain>, sorted by name and type."),
			app.InventoryHelp("records", c.Name),
			app.DomainArgHelp),
		Example: c.text(`  polyctl {id} dns list example.com

  # only the A records of www
  polyctl {id} dns list example.com --name www --type A

  # read from {name} again, as JSON
  polyctl {id} dns list example.com --refresh -o json`),
		Args: app.ArgsOrInteractive(c.rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := c.rt.DomainArg(cmd.Context(), args, c.ID, platform.ResZone, nil)
			if err != nil {
				return err
			}
			profile, err := c.rt.ProfileFor(c.ID)
			if err != nil {
				return err
			}
			zone := platform.NormalizeDomain(args[0])
			set := inventory.Set{Platform: c.ID, Profile: profile, Type: platform.ResDNSRecord, Scope: zone}
			rows, cached, err := c.rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
				rc, _, err := c.open(ctx)
				if err != nil {
					return nil, err
				}
				recs, err := rc.ListRecords(ctx, zone)
				if err != nil {
					return nil, c.missing(err, "zone", zone, c.at(ctx, profile, zone))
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
				recs = slices.DeleteFunc(recs, func(r platform.Record) bool { return !strings.EqualFold(r.Type, typ) })
			}
			slices.SortStableFunc(recs, func(a, b platform.Record) int {
				return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Type, b.Type), strings.Compare(a.Value, b.Value))
			})
			place := c.at(cmd.Context(), profile, zone)
			c.rt.Infof("zone %s %s%s", zone, place.Via(), output.CacheNote(cached))
			return c.rt.Render(dnsResult{Held: place.Held(), Zone: zone, Cached: cached, Records: recs}, func() output.Grid { return c.recordGrid(recs) })
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only list records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only list records of this name: www, @ for the apex, or a full name")
	c.rt.EmptyAnswer(cmd, func(args []string) any { return dnsResult{Zone: app.Arg(args, 0)} })
	return cmd
}

// buildRecord is the record of name in zone with the checked value v.
func buildRecord(zone, name string, v platform.RecordValue, ttl int) platform.Record {
	return platform.Record{ZoneID: zone, Name: platform.FQDN(name, zone), Type: v.Type, Value: v.Value, Priority: v.Priority, TTL: ttl}
}

// write is what dns add and dns upsert work out before they write.
type write struct {
	client Client
	place  platform.Target
	zone   string
	// values are the values as they were given, recs the records of them.
	values []string
	recs   []platform.Record
}

// prepare reads the record of a command that writes one, or a whole set of
// them (many), and asks for what is left out on a terminal.
func (c *commands) prepare(cmd *cobra.Command, args []string, many bool, ttl int) (*write, error) {
	form := app.RecordForm{MinValues: 1, MaxValues: 1, Platform: c.ID, Creates: true}
	if many {
		form.MaxValues = -1
	}
	// The record is positional (<name> <type> <value>...) or, in the former
	// form, given with --name, --type and --value.
	in, err := c.rt.RecordInput(cmd, args, form)
	if err != nil {
		return nil, err
	}
	if err := platform.CheckTTL(c.ID, ttl); err != nil {
		return nil, err
	}
	args, err = c.rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], c.ID, platform.ResZone, nil)
	if err != nil {
		// The record cannot be created without a zone.
		return nil, app.RequiredPick(err, "<domain>")
	}
	if c.rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	rc, p, err := c.open(cmd.Context())
	if err != nil {
		return nil, err
	}
	zone := platform.NormalizeDomain(args[0])
	place := c.at(cmd.Context(), p.Name, zone)
	existing := func() ([]platform.Record, error) {
		recs, err := rc.ListRecords(cmd.Context(), zone)
		return recs, c.missing(err, "zone", zone, place)
	}
	if err := c.rt.CompleteRecord(in, app.RecordPrompt{Platform: c.ID, Zone: zone, WholeSet: many, Existing: existing}); err != nil {
		return nil, err
	}
	checked, err := in.Check(cmd, "")
	if err != nil {
		return nil, err
	}
	w := &write{client: rc, place: place, zone: zone, values: in.Values}
	for _, v := range checked {
		w.recs = append(w.recs, buildRecord(zone, in.Name, v, ttl))
	}
	return w, nil
}

// writeFlags adds the flags of dns add and dns upsert.
func (c *commands) writeFlags(cmd *cobra.Command, many bool, ttl, priority *int) {
	if c.FormerFlags {
		app.FormerRecordFlags(cmd, many)
	}
	cmd.Flags().IntVar(ttl, "ttl", 0, c.TTLHelp)
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(priority, "priority", 0, "priority of an MX record, when not in front of its value")
}

func (c *commands) dnsAddCmd() *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "add <domain> <name> <type> <value>",
		Short: "Add one DNS record and keep the ones the name already has",
		Long: c.help("dns-records",
			c.para(`Add one DNS record to <domain>. The records the name already has are kept: to replace them, use "polyctl {id} dns upsert".`),
			app.RecordArgsHelp("domain"),
			app.PlatformRecordTypesHelp(c.ID),
			app.RecordAskHelp("domain")),
		Example: c.text(`  # one more A record for www
  polyctl {id} dns add example.com www A 203.0.113.11

  # an MX record with its priority
  polyctl {id} dns add example.com @ MX "10 mail.example.com"

  # a TXT record at the apex; quote a value that contains spaces
  polyctl {id} dns add example.com @ TXT "v=spf1 mx -all"`),
		Args:              app.RecordArgsOrInteractive(c.rt, 1, 1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(c.rt, c.ID), c.ID),
		RunE: func(cmd *cobra.Command, args []string) error {
			w, err := c.prepare(cmd, args, false, ttl)
			if err != nil {
				return err
			}
			rec := w.recs[0]
			existing, err := w.client.ListRecords(cmd.Context(), w.zone)
			if err != nil {
				return c.missing(err, "zone", w.zone, w.place)
			}
			if have, ok := platform.SameRecord(existing, rec); ok {
				if err := c.rt.RecordExists(cmd.Context(), w.place, have, rec); err != nil || c.rt.DryRun() {
					return err
				}
				recs := []platform.Record{have}
				return c.rt.Render(dnsResult{Held: w.place.Held(), Zone: w.zone, Records: recs}, func() output.Grid { return c.recordGrid(recs) })
			}
			if done, err := c.rt.WouldWrite(w.place, platform.Change{Resource: app.RecordResource(rec.Name, rec.Type), Action: platform.Created, Detail: rec.Value}); done || err != nil {
				return err
			}
			out, err := w.client.CreateRecord(cmd.Context(), w.zone, rec)
			if err != nil {
				return c.missing(err, "zone", w.zone, w.place)
			}
			c.refreshRecords(cmd.Context(), w.client, w.place.Profile, w.zone)
			c.rt.Infof("added %s %s -> %s %s", out.Name, out.Type, out.Shown(), w.place.Via())
			recs := []platform.Record{*out}
			return c.rt.Render(dnsResult{Held: w.place.Held(), Zone: w.zone, Records: recs}, func() output.Grid { return c.recordGrid(recs) })
		},
	}
	c.writeFlags(cmd, false, &ttl, &priority)
	return cmd
}

func (c *commands) dnsUpsertCmd() *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "upsert <domain> <name> <type> <value>...",
		Short: "Set the records of a name and type to the values given",
		Long: c.help("dns-records",
			c.para(`Set the records of <name> and <type> in <domain> to exactly the values you give. Each <value> is one record; records of that name and type with other values are deleted. To add a record and keep the others, use "polyctl {id} dns add".`),
			app.RecordArgsHelp("domain"),
			app.PlatformRecordTypesHelp(c.ID),
			app.RecordSetAskHelp("domain")),
		Example: c.text(`  # www gets exactly these two A records
  polyctl {id} dns upsert example.com www A 203.0.113.10 203.0.113.11

  # one MX record, with a TTL of an hour
  polyctl {id} dns upsert example.com @ MX "10 mail.example.com" --ttl 3600

  # show what would change, and change nothing
  polyctl {id} dns upsert example.com www A 203.0.113.10 --dry-run`),
		Args:              app.RecordArgsOrInteractive(c.rt, 1, -1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(c.rt, c.ID), c.ID),
		RunE: func(cmd *cobra.Command, args []string) error {
			w, err := c.prepare(cmd, args, true, ttl)
			if err != nil {
				return err
			}
			name, typ := w.recs[0].Name, w.recs[0].Type
			existing, err := w.client.ListRecords(cmd.Context(), w.zone)
			if err != nil {
				return c.missing(err, "zone", w.zone, w.place)
			}
			set := app.ReplacedSet{Args: []string{string(c.ID), "dns", "upsert", w.zone, platform.InputName(w.zone, name), typ}, Was: app.MatchRecords(existing, name, typ, "")}
			if done, err := c.rt.WouldWrite(w.place, platform.Change{Resource: app.RecordResource(name, typ), Action: platform.Updated, Detail: set.Detail(w.values)}); done || err != nil {
				return err
			}
			out, err := w.client.ReplaceRecords(cmd.Context(), w.zone, w.recs)
			if err != nil {
				return c.missing(err, "zone", w.zone, w.place)
			}
			c.refreshRecords(cmd.Context(), w.client, w.place.Profile, w.zone)
			c.rt.Infof("set %s %s to %s %s", name, typ, strings.Join(w.values, ", "), w.place.Via())
			c.rt.NoteSetBack(w.place, set, out)
			return c.rt.Render(dnsResult{Held: w.place.Held(), Zone: w.zone, Records: out}, func() output.Grid { return c.recordGrid(out) })
		},
	}
	c.writeFlags(cmd, true, &ttl, &priority)
	return cmd
}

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

func (c *commands) dnsDeleteCmd() *cobra.Command {
	var id string
	// The record is given by name or with --id, or with the former --name
	// and --type.
	var form app.RecordTargetForm
	if c.FormerFlags {
		form = app.RecordTargetForm{FormerFlags: []string{"name", "type"}, FormerApex: true}
	}
	cmd := &cobra.Command{
		Use:   "delete <domain> [<name> [<type> [<value>]]]",
		Short: "Delete the DNS records of a name, or one record by --id",
		Long: c.help("dns-records", `Delete the records of <name> in <domain>, or the one record of --id.`,
			form.Help("domain", c.text("polyctl {id} dns list")),
			app.RecordDeleteHelp("domain")),
		Example: c.text(`  # every record of www, when they all have one type
  polyctl {id} dns delete example.com www

  # the A records of www; several are confirmed first
  polyctl {id} dns delete example.com www A

  # only the record with this value
  polyctl {id} dns delete example.com www A 203.0.113.10

  # one record by the id that dns list shows; quote it
  polyctl {id} dns delete example.com \
    --id 'example.com|A|www|203.0.113.10'`),
		Args:              form.ArgsOrInteractive(c.rt),
		ValidArgsFunction: form.Complete(c.rt, app.CompleteDomainArg(c.rt, c.ID), c.ID),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := form.Parse(cmd, args)
			if err != nil {
				return err
			}
			args, err = c.rt.DomainArg(cmd.Context(), args[:min(len(args), 1)], c.ID, platform.ResZone, nil)
			if err != nil {
				return err
			}
			domain := platform.NormalizeDomain(args[0])
			if c.rt.Flags.Offline {
				return app.ErrOffline
			}
			rc, p, err := c.open(cmd.Context())
			if err != nil {
				return err
			}
			place := c.at(cmd.Context(), p.Name, domain)
			existing, err := rc.ListRecords(cmd.Context(), domain)
			if err != nil {
				return c.missing(err, "zone", domain, place)
			}
			zone := platform.Zone{ID: domain, Name: domain}
			sel := target.Select(app.RecordSelect{Zone: domain, Records: existing, ID: id, IDMatches: rc.RecordIDMatches, Verb: "Delete", Grid: c.recordGrid})
			sel.Offer, sel.Mark = app.DeletableRecords(rc, zone)
			chosen, err := c.rt.SelectRecords(sel)
			if err != nil {
				return err
			}
			del := app.RecordsDelete{Target: place,
				Zone: zone, DNS: rc, Records: chosen.Records, Grid: c.recordGrid, Exact: sel.Exact(chosen)}
			if done, err := c.rt.DeleteRecords(cmd.Context(), del); !done || err != nil {
				return err
			}
			c.refreshRecords(cmd.Context(), rc, p.Name, domain)
			res := deleteResult{Held: place.Held(), Zone: domain, Records: chosen.Records}
			for _, r := range chosen.Records {
				res.Deleted = append(res.Deleted, r.ID)
			}
			if !chosen.ByID && !chosen.Listed && chosen.Type() != "" {
				res.Type, res.Name = chosen.Type(), chosen.Records[0].Name
			}
			return c.rt.Render(res, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "delete the one record with this id (zone|TYPE|name|value), as dns list shows it")
	if c.FormerFlags {
		cmd.Flags().String("type", "", "record type")
		cmd.Flags().String("name", "@", "record name relative to the domain (www, @)")
		app.HideFormerRecordFlags(cmd)
	}
	return cmd
}
