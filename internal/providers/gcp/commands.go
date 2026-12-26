package gcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Command returns the `polyctl gcp` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gcp",
		Short: "Manage Google Cloud: DNS, Compute Engine, load balancers, Cloud SQL",
		Long: help("",
			`Manage Google Cloud resources: Cloud DNS managed zones and record
sets, Compute Engine instances, firewall rules, SSL certificates and
load balancers, and Cloud SQL instances with their backups.`,
			`Start here:
  polyctl gcp whoami                 check the login and show the account
  polyctl gcp compute instance list  list the instances
  polyctl gcp dns zone list          list the managed zones
  polyctl gcp sql instance list      list the Cloud SQL instances
  polyctl gcp backup check           check that everything is backed up`,
			app.PlatformAccountHelp("GCP account"),
			`Projects:
  One account works on every project its credentials see, unless you
  disabled it with "gcp project disable". Lists and lookups cover every
  enabled project. No project is a default: a create goes to the
  project --project <id> names, else to the only enabled one; with
  several, a terminal lists them and scripts pass --project (exit code
  5 without it).`),
	}
	dns, compute, sql, redis := newDNSCmd(rt), newComputeCmd(rt), newSQLCmd(rt), newRedisCmd(rt)
	noteSameName(dns, sameZoneHelp)
	noteSameName(compute, sameNameHelp)
	noteSameName(sql, sameSQLHelp)
	noteSameName(redis, sameNameHelp)
	cmd.AddCommand(
		app.WhoamiCommand(rt, platform.GCP, "On Google Cloud it shows the project the login checks the credentials\nagainst, the disabled projects, the signed-in account and the login method."),
		newProjectCmd(rt), dns, compute, sql, redis, newBackupCmd(rt))
	// A flag of create given without its value is asked for
	// (app.BareFlags), its default of config.yaml skipped.
	app.AskFlags(cmd, "compute instance create", "zone=zone", "machine-type=machine_type", "network=network", "subnet=subnet")
	return cmd
}

// looksUpByName reports whether a command of the dns, compute, sql or redis
// tree finds an existing resource by the name it is given: every command
// with a positional argument, but the ones that create what the argument names.
func looksUpByName(c *cobra.Command) bool {
	if c.HasSubCommands() || !strings.Contains(c.Use, "<") {
		return false
	}
	switch c.Name() {
	case "create":
		// sql backup create <instance> and sql database create <instance>
		// <database> look the instance up; the others create what the
		// argument names.
		return strings.Contains(c.Use, "<instance>")
	case "ensure":
		// firewall ensure [<name>] creates the rule; load-balancer ensure
		// <instance> looks the instance up.
		return strings.Contains(c.Use, "<instance>")
	}
	return true
}

// noteSameName adds paragraph, which says what happens to a name that is
// held more than once, to the help of every command below c that looks a
// resource up by name. The password command says it itself, in the list
// of the exit codes a script meets; a hidden command is run by polyctl
// with exact names.
func noteSameName(c *cobra.Command, paragraph string) {
	if !c.Hidden && looksUpByName(c) && c.Name() != "password" {
		addParagraph(c, paragraph)
	}
	for _, sub := range c.Commands() {
		noteSameName(sub, paragraph)
	}
}

// openClient opens the gcp profile and returns the concrete client.
func openClient(ctx context.Context, rt *app.Runtime) (*client, platform.Profile, error) {
	if rt.Flags.Offline {
		return nil, platform.Profile{}, app.ErrOffline
	}
	c, prof, err := rt.OpenFor(ctx, platform.GCP)
	if err != nil {
		return nil, prof, err
	}
	gc, ok := c.(*client)
	if !ok {
		return nil, prof, fmt.Errorf("unexpected client type %T for gcp", c)
	}
	if pin := pinnedProject(rt); pin != "" {
		gc = gc.pin(pin)
	}
	return gc, prof, nil
}

// ---------------------------------------------------------------- dns

func newDNSCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Manage Cloud DNS managed zones and their record sets",
		Long: help(docDNS,
			`Manage Cloud DNS: managed zones and the record sets they hold. A record
set is every value of one name and type.`,
			`Start here:
  polyctl gcp dns zone list           list the managed zones
  polyctl gcp dns record list <zone>  list the records of a zone
  polyctl gcp dns record upsert       create or replace a record set`,
			`A zone is named by its managed zone name (example-zone), its DNS name
(example.com) or its id, <project>/<managed zone>.`,
			`To work by domain name, on any platform, use "polyctl dns".`),
	}
	zone := &cobra.Command{
		Use:   "zone",
		Short: "List and show Cloud DNS managed zones",
		Long: help(docDNS,
			`List and show the Cloud DNS managed zones of your projects. polyctl only
reads them: create and delete zones in Google Cloud.`),
	}
	zone.AddCommand(newZoneListCmd(rt), newZoneGetCmd(rt))
	record := &cobra.Command{
		Use:   "record",
		Short: "List, write and delete the record sets of a managed zone",
		Long: help(docDNS,
			`List, write and delete the record sets of a managed zone. Cloud DNS
keeps every value of one name and type in one record set: upsert writes
the whole set, delete removes it or one value of it.`),
	}
	record.AddCommand(newRecordListCmd(rt), newRecordUpsertCmd(rt), newRecordDeleteCmd(rt))
	cmd.AddCommand(zone, record)
	addProjectFlag(rt, cmd)
	return cmd
}

// zoneRef is a resolved managed zone: its id ("<project>/<managed zone>"),
// its DNS name, and the two parts of the id.
type zoneRef struct {
	ID      string
	Name    string
	Project string
	Zone    string
}

// at is the place of the zone.
func (z *zoneRef) at(profile string) platform.Target {
	t := placeOf(profile, z.Project, "")
	t.Domain = z.Name
	return t
}

func zoneRefOf(z platform.Zone) *zoneRef {
	project, zone := splitZoneID(z.ID)
	return &zoneRef{ID: z.ID, Name: z.Name, Project: project, Zone: zone}
}

// cachedZones serves the zone list through the inventory (honouring
// --refresh / --offline / TTL): the zones of every enabled project, or of
// the project of --project. A pinned project that is disabled is not in
// the inventory, and neither is one the syncs of the account do not
// cover or skipped because Cloud DNS is not enabled in it: when the
// inventory holds no zone of the pinned project its zones are read live
// and not stored, so that the answer of that project is kept.
func cachedZones(ctx context.Context, rt *app.Runtime, profile string) ([]platform.Zone, bool, error) {
	live := func() ([]platform.Zone, bool, error) {
		c, err := openProfile(ctx, rt, profile)
		if err != nil {
			return nil, false, err
		}
		zones, err := c.ListZones(ctx)
		return zones, false, err
	}
	if pinDisabled(rt, profile) {
		return live()
	}
	set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResZone}
	rows, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
		c, err := openAccount(ctx, rt, profile)
		if err != nil {
			return nil, err
		}
		return c.Sync(ctx, platform.ResZone)
	})
	if err != nil {
		return nil, cached, err
	}
	zones := make([]platform.Zone, 0, len(rows))
	for _, r := range rows {
		var z platform.Zone
		if err := r.Decode(&z); err != nil {
			return nil, cached, fmt.Errorf("decode cached zone %s: %w", r.ID, err)
		}
		if project, _ := splitZoneID(z.ID); !keepProject(rt, profile, project) {
			continue
		}
		zones = append(zones, z)
	}
	if len(zones) == 0 && pinUnheld(rt) {
		return live()
	}
	return zones, cached, nil
}

// resolveZone finds the managed zone arg names: its id
// ("<project>/<managed zone>"), its managed zone name or its DNS name,
// among the zones of the enabled projects (of the project of --project).
// The inventory is consulted first; online, an unknown managed zone name
// is asked of each project.
//
// A managed zone name wins over a DNS name. A name that several zones
// answer to (the same managed zone name in two projects, a split-horizon
// pair of one DNS name) is ambiguous: the interactive flow asks which one,
// the non-interactive flow fails with exit code 5, naming --project or the
// zone ids.
func resolveZone(ctx context.Context, rt *app.Runtime, profile, arg string) (*zoneRef, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, fmt.Errorf("zone is required")
	}
	// A zone id names its project: with --project it must be that one, so
	// that a call pinned to one project never works on a zone of another.
	if p, _ := splitZoneID(arg); p != "" {
		if pin := pinnedProject(rt); pin != "" && p != pin {
			return nil, app.UsageErrf("zone %q is of project %s, not of --project %s: drop --project or name a zone of that project", arg, p, pin)
		}
	}
	zones, _, err := cachedZones(ctx, rt, profile)
	if err != nil && !errors.Is(err, inventory.ErrNeverSynced) {
		return nil, err
	}
	if found := matchZones(zones, arg); len(found) > 0 {
		return chooseZone(rt, profile, arg, found)
	}
	full := strings.Contains(arg, "/")
	if rt.Flags.Offline || (strings.Contains(arg, ".") && !full) {
		return nil, fmt.Errorf("%w: managed zone %q in %s (run with --refresh if it was created recently)", platform.ErrNotFound, arg, placeOf(profile, pinnedProject(rt), ""))
	}
	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	if full {
		z, err := c.GetZone(ctx, arg)
		if err != nil {
			return nil, err
		}
		return zoneRefOf(*z), nil
	}
	projects, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	// Every project is asked for a zone of that name; one without Cloud
	// DNS holds none.
	var first error
	var mu sync.Mutex
	found, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]platform.Zone, error) {
		z, err := pc.GetZone(ctx, zoneID(pc.project, arg))
		switch {
		case err == nil:
			return []platform.Zone{*z}, nil
		case absent(err):
			mu.Lock()
			if first == nil {
				first = err
			}
			mu.Unlock()
			return nil, nil
		}
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		if len(projects) == 1 && first != nil {
			return nil, first
		}
		return nil, fmt.Errorf("%w: managed zone %q in the enabled projects of gcp/%s (%s)", platform.ErrNotFound, arg, profile, projectNames(projects))
	}
	return chooseZone(rt, profile, arg, found)
}

// matchZones returns the zones arg names: the one of that id, else those
// of that managed zone name, else those of that DNS name.
func matchZones(zones []platform.Zone, arg string) []platform.Zone {
	var byName, byDNS []platform.Zone
	dnsName := platform.NormalizeDomain(arg)
	for _, z := range zones {
		_, name := splitZoneID(z.ID)
		switch {
		case z.ID == arg:
			return []platform.Zone{z}
		case name == arg:
			byName = append(byName, z)
		case z.Name == dnsName:
			byDNS = append(byDNS, z)
		}
	}
	if len(byName) > 0 {
		return byName
	}
	return byDNS
}

// chooseZone settles the zones a name stands for: one is used, several
// are ambiguous.
func chooseZone(rt *app.Runtime, profile, arg string, found []platform.Zone) (*zoneRef, error) {
	if len(found) == 1 {
		return zoneRefOf(found[0]), nil
	}
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	cands := make([]cand, 0, len(found))
	for _, z := range found {
		project, name := splitZoneID(z.ID)
		cands = append(cands, cand{profile: profile, project: project, id: "zone " + name, detail: prompt.Cells(z.Name, z.Status)})
	}
	z, err := app.OneOf(rt, ambiguous("managed zone", arg, cands, "", "the zone id <project>/<managed zone>"), found, func(z platform.Zone) string {
		return zoneLabel(z)
	})
	if err != nil {
		return nil, err
	}
	return zoneRefOf(z), nil
}

// zoneLabel: "example-zone  example.com  public  4 nameservers  project
// p1".
func zoneLabel(z platform.Zone) string {
	project, name := splitZoneID(z.ID)
	return prompt.Cells(name, z.Name, z.Status, fmt.Sprintf("%d nameservers", len(z.Nameservers)), "project "+project)
}

type zoneResult struct {
	Profile string          `json:"profile" yaml:"profile"`
	Cached  bool            `json:"cached" yaml:"cached"`
	Zones   []platform.Zone `json:"zones" yaml:"zones"`
	// held are the login and the project of each zone.
	held []platform.Held
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its login and project and the other fields of the result.
func (r zoneResult) ListRows() any { return platform.HeldZones(r.Zones, r.held) }

func zoneGrid(zones []platform.Zone) output.Grid {
	g := output.Grid{Headers: []string{"ZONE", headerProject, "DNS_NAME", "VISIBILITY", "NAMESERVERS", "DESCRIPTION"}, Empty: "no managed zones",
		Context: []string{headerProject}, Optional: []string{"NAMESERVERS", "DESCRIPTION"}}
	for _, z := range zones {
		project, name := splitZoneID(z.ID)
		g.Rows = append(g.Rows, []string{name, project, z.Name, z.Status, strings.Join(z.Nameservers, ","), output.Str(z.Extra["description"])})
	}
	return g
}

func newZoneListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the managed zones of the enabled projects",
		Long: help(docDNS,
			`List the Cloud DNS managed zones of every enabled project, with their
DNS name, visibility and nameservers.`,
			inventoryHelp("zones")),
		Example: `  polyctl gcp dns zone list

  # read from Google Cloud again, as JSON
  polyctl gcp dns zone list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			zones, cached, err := cachedZones(cmd.Context(), rt, profile)
			if err != nil {
				return err
			}
			title := fmt.Sprintf("%s via gcp/%s%s", output.CountOrNo(len(zones), "managed zone", "managed zones", "managed zones"), profile, rt.CacheNote(cached)) + emptyProject(rt, len(zones))
			res := zoneResult{Profile: profile, Cached: cached, Zones: zones}
			for _, z := range zones {
				res.held = append(res.held, zoneRefOf(z).at(profile).Held())
			}
			return rt.RenderTitled(title, res, func() output.Grid { return zoneGrid(zones) })
		}),
	}
}

func newZoneGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <zone>",
		Short: "Show one managed zone",
		Long: help(docDNS,
			`Show one managed zone: its DNS name, visibility, nameservers, DNSSEC
state and creation time.`,
			inventoryHelp("details"),
			zonePickHelp),
		Example: `  polyctl gcp dns zone get example-zone

  # by DNS name, as JSON
  polyctl gcp dns zone get example.com -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			profile, err := zoneProfile(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			if args, err = zoneArg(cmd.Context(), rt, args, profile, false); err != nil {
				return err
			}
			ref, err := resolveZone(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			place := ref.at(profile)
			var z *platform.Zone
			cached := false
			if rt.Flags.Offline || !rt.Flags.Refresh {
				zones, fromCache, err := cachedZones(cmd.Context(), rt, profile)
				if err != nil && !errors.Is(err, inventory.ErrNeverSynced) {
					return err
				}
				for i := range zones {
					if zones[i].ID == ref.ID {
						z, cached = &zones[i], fromCache
						break
					}
				}
			}
			if z == nil {
				if rt.Flags.Offline {
					return fmt.Errorf("%w: managed zone %q in %s", platform.ErrNotFound, args[0], place)
				}
				c, err := openProfile(cmd.Context(), rt, profile)
				if err != nil {
					return err
				}
				if z, err = c.GetZone(cmd.Context(), ref.ID); err != nil {
					return err
				}
			}
			rt.Infof("zone %s %s%s", ref.Zone, place.Via(), rt.CacheNote(cached))
			return rt.Render(platform.HeldZone{Zone: z, Held: place.Held()}, func() output.Grid {
				return output.KV(
					"zone", ref.Zone,
					"project", ref.Project,
					"dns_name", z.Name,
					"visibility", z.Status,
					"nameservers", strings.Join(z.Nameservers, ","),
					"description", output.Str(z.Extra["description"]),
					"id", output.Str(z.Extra["id"]),
					"dnssec", output.Str(z.Extra["dnssec"]),
					"created", output.Str(z.Extra["creation_time"]),
				)
			})
		},
	}
}

type recordResult struct {
	platform.Held `yaml:",inline"`

	Zone    zoneRef           `json:"zone" yaml:"zone"`
	Cached  bool              `json:"cached" yaml:"cached"`
	Records []platform.Record `json:"records" yaml:"records"`
}

func recordGrid(recs []platform.Record) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}, Empty: "no records", Wide: []string{"ID"}}
	for _, r := range recs {
		g.Rows = append(g.Rows, []string{r.Name, r.Type, r.Shown(), platform.TTLLabel(platform.GCP, r), r.ID})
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

// cachedRecords serves one zone's records through the inventory. The
// records of a zone the inventory does not hold (a zone of a disabled
// project, or of one the syncs do not cover, named with --project) are
// read live and not stored.
func cachedRecords(ctx context.Context, rt *app.Runtime, profile string, z *zoneRef) ([]platform.Record, bool, error) {
	fetch := func(ctx context.Context) ([]platform.Resource, error) {
		recs, err := liveRecords(ctx, rt, profile, z)
		if err != nil {
			return nil, err
		}
		return app.RecordResources(z.ID, z.Name, recs), nil
	}
	if !zoneCached(ctx, rt, nil, profile, z) {
		if rt.Flags.Offline {
			return nil, false, app.ErrOffline
		}
		res, err := fetch(ctx)
		if err != nil {
			return nil, false, err
		}
		recs := make([]platform.Record, 0, len(res))
		for _, r := range res {
			recs = append(recs, r.Data.(platform.Record))
		}
		return recs, false, nil
	}
	set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResDNSRecord, Scope: z.ID}
	rows, cached, err := rt.EnsureSet(ctx, set, fetch)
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

// zoneCached reports whether the inventory holds the records of the zone:
// a zone of the home project, or of another project that is not disabled
// and that the syncs of the account cover. The zone row tells
// that without the network; only for a zone the inventory does not know
// yet is the account asked for its projects: c, its opened client, when
// the caller has one.
func zoneCached(ctx context.Context, rt *app.Runtime, c *client, profile string, z *zoneRef) bool {
	home, disabled, err := accountMeta(rt, profile)
	if err != nil || slices.Contains(disabled, z.Project) {
		return false
	}
	if z.Project == home {
		return true
	}
	if db, err := rt.DB(); err == nil {
		set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResZone}
		if r, err := db.Get(ctx, set, platform.ResZone, z.ID); err == nil && r != nil {
			return true
		}
	}
	if rt.Flags.Offline {
		return false
	}
	if c == nil {
		if c, err = openAccount(ctx, rt, profile); err != nil {
			return false
		}
	}
	ok, err := c.covers(ctx, z.Project)
	return err == nil && ok
}

// liveRecords reads the records of a zone from Cloud DNS, past the
// inventory: for a command that decides on them what to delete.
func liveRecords(ctx context.Context, rt *app.Runtime, profile string, z *zoneRef) ([]platform.Record, error) {
	c, err := openAccount(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	return c.ListRecords(ctx, z.ID)
}

// refreshRecords re-reads a zone after a mutation so the inventory matches.
func refreshRecords(ctx context.Context, rt *app.Runtime, c *client, profile string, z *zoneRef) {
	if !zoneCached(ctx, rt, c, profile, z) {
		return
	}
	recs, err := c.ListRecords(ctx, z.ID)
	if err != nil {
		rt.Verbosef("warning: refresh inventory for zone %s: %v", z.ID, err)
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResDNSRecord, Scope: z.ID}
	if err := db.Replace(ctx, set, app.RecordResources(z.ID, z.Name, recs), cfg.TTLFor(platform.ResDNSRecord)); err != nil {
		rt.Verbosef("warning: update inventory for zone %s: %v", z.ID, err)
	}
}

func newRecordListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name string
	cmd := &cobra.Command{
		Use:   "list <zone>",
		Short: "List the records of a managed zone",
		Long: help(docDNS,
			`List the records of a managed zone, one row per value. The ID column is
what "record delete --id" takes.`,
			inventoryHelp("records"),
			`--name and --type keep the records of one name, of one type, or of both.`,
			zonePickHelp),
		Example: `  polyctl gcp dns record list example-zone

  # only the A records of www
  polyctl gcp dns record list example-zone www --type A

  # read from Google Cloud again, as JSON
  polyctl gcp dns record list example-zone --refresh -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			profile, err := zoneProfile(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			if args, err = zoneArg(cmd.Context(), rt, args, profile, false); err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			recs, cached, err := cachedRecords(cmd.Context(), rt, profile, z)
			if err != nil {
				return err
			}
			if recs, err = app.FilterRecords(recs, z.Name, name, typ); err != nil {
				return err
			}
			sortRecords(recs)
			place := z.at(profile)
			rt.Infof("zone %s (%s) %s%s", z.Zone, z.Name, place.Via(), rt.CacheNote(cached))
			return rt.Render(recordResult{Held: place.Held(), Zone: *z, Cached: cached, Records: recs}, func() output.Grid {
				return app.Searched(recordGrid(recs), z.Name, name, typ)
			})
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "only records of this type")
	cmd.Flags().StringVar(&name, "name", "", "only records of this name: relative (www), @ for the apex, or a full name")
	rt.EmptyAnswer(cmd, func(args []string) any { return recordResult{Zone: zoneRef{Name: app.Arg(args, 0)}} })
	return app.RecordListName(cmd, &name)
}

func newRecordUpsertCmd(rt *app.Runtime) *cobra.Command {
	var ttl, priority int
	cmd := &cobra.Command{
		Use:   "upsert <zone> <name> <type> <value>...",
		Short: "Create or replace a record set of a managed zone",
		Long: help(docDNS,
			`Create or replace a record set of a managed zone: every value of <name>
and <type>. The set becomes exactly the values you give, one argument
each.`,
			recordArgsHelp,
			app.PlatformRecordTypesHelp(platform.GCP),
			`An MX value starts with its priority ("10 mail.example.com") or takes it
from --priority. Hostnames get the final dot Cloud DNS expects, and TXT
and SPF values are quoted for you.`,
			app.RecordSetAskHelp("zone")),
		Example: `  # an A record set with two values
  polyctl gcp dns record upsert example-zone www A 203.0.113.10 203.0.113.11

  # the MX records of the apex, with a TTL
  polyctl gcp dns record upsert example-zone @ MX "10 mx1.example.net" \
    "20 mx2.example.net" --ttl 300

  # a TXT record: quote a value that contains spaces
  polyctl gcp dns record upsert example-zone @ TXT \
    "v=spf1 include:_spf.example.net ~all"`,
		Args:              app.RecordArgsOrInteractive(rt, 1, -1),
		ValidArgsFunction: app.CompleteRecordArgs(app.CompleteDomainArg(rt, platform.GCP), platform.GCP),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> <type> <value>...) or, in the
			// former form, given with --name, --type and --value.
			in, err := rt.RecordInput(cmd, args, app.RecordForm{MinValues: 1, MaxValues: -1, Platform: platform.GCP, Creates: true})
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			profile, err := zoneProfile(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			if args, err = zoneArg(cmd.Context(), rt, args[:min(len(args), 1)], profile, true); err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			if err := rt.CompleteRecord(in, app.RecordPrompt{Platform: platform.GCP, Zone: z.Name, WholeSet: true, ValueOf: platform.Record.Shown,
				Existing: func() ([]platform.Record, error) {
					recs, _, err := cachedRecords(cmd.Context(), rt, profile, z)
					return recs, err
				}}); err != nil {
				return err
			}
			checked, err := in.Check(cmd, "")
			if err != nil {
				return err
			}
			typ, values := in.Type, in.Values
			fqdn := platform.FQDN(in.Name, z.Name)
			raw := make([]string, 0, len(checked))
			for _, v := range checked {
				rd, err := rrdataFromRecord(platform.Record{Name: fqdn, Type: v.Type, Value: v.Value, Priority: v.Priority})
				if err != nil {
					return err
				}
				raw = append(raw, rd)
			}
			c, _, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			set := app.ReplacedSet{Args: []string{"gcp", "dns", "record", "upsert", z.ID, platform.InputName(z.Name, fqdn), strings.ToUpper(typ)}}
			if set.Was, err = c.RRSetRecords(cmd.Context(), z.ID, fqdn, typ); err != nil && !errors.Is(err, platform.ErrNotFound) {
				return err
			}
			if done, err := rt.WouldWrite(z.at(profile), platform.Change{Resource: app.RecordResource(fqdn, typ), Action: platform.Updated, Detail: set.Detail(values)}); done || err != nil {
				return err
			}
			if err := c.SetRRSet(cmd.Context(), z.ID, fqdn, typ, int64(ttl), raw); err != nil {
				return err
			}
			rs, err := c.getRRSet(cmd.Context(), z.ID, dnsName(fqdn), typ)
			if err != nil {
				return err
			}
			recs := recordsFromRRSet(z.ID, rs)
			refreshRecords(cmd.Context(), rt, c, profile, z)
			place := z.at(profile)
			rt.Infof("set %s %s to %s in zone %s %s", fqdn, strings.ToUpper(typ), strings.Join(values, ", "), z.Zone, place.Via())
			rt.NoteSetBack(place, set, recs)
			return rt.Render(recordResult{Held: place.Held(), Zone: *z, Records: recs}, func() output.Grid { return recordGrid(recs) })
		},
	}
	app.FormerRecordFlags(cmd, true)
	cmd.Flags().IntVar(&ttl, "ttl", 0, "TTL of the set; 0 keeps the TTL of an existing set, and a new set gets 300")
	app.FlagValue(cmd.Flags(), "ttl", "seconds")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of the MX values that do not start with one")
	return cmd
}

// recordArgsHelp is the paragraph of the record commands about their
// positional record.
var recordArgsHelp = app.RecordArgsHelp("zone")

// recordDeleteForm is the form of record delete: the record by name or
// --id, or with the former --name, --type and --value.
var recordDeleteForm = app.RecordTargetForm{FormerFlags: []string{"name", "type", "value"}}

func newRecordDeleteCmd(rt *app.Runtime) *cobra.Command {
	var id string
	var priority int
	cmd := &cobra.Command{
		Use:   "delete <zone> [<name> [<type> [<value>]]]",
		Short: "Delete a record set of a managed zone, or one value of it",
		Long: help(docDNS,
			`Delete a record set of a managed zone, or one value of it.`,
			recordArgsHelp,
			`<type> is needed only to tell the record sets of a name apart. With
<value>, or with --id, only that value is removed from its set.`,
			app.RecordSetDeleteHelp("zone"),
			`The values of a set are listed and you confirm the deletion; in scripts
that needs --yes (exit code 2 without it). Removing one value asks
nothing.`),
		Example: `  # the record set of a name that has only one
  polyctl gcp dns record delete example-zone _acme-challenge

  # the TXT set of a name that has sets of several types, in a script
  polyctl gcp dns record delete example-zone _acme-challenge TXT --yes

  # one value of a set; the others stay
  polyctl gcp dns record delete example-zone www A 203.0.113.11

  # one value, by the id that "record list" shows
  polyctl gcp dns record delete example-zone \
    --id 'acme-prod/example-zone|A|www.example.com|203.0.113.11'`,
		Args:              recordDeleteForm.ArgsOrInteractive(rt),
		ValidArgsFunction: recordDeleteForm.Complete(rt, app.CompleteDomainArg(rt, platform.GCP), platform.GCP),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The record is positional (<name> [<type> [<value>]]) or, in
			// the former form, given with --name, --type and --value.
			target, err := recordDeleteForm.Parse(cmd, args)
			if err != nil {
				return err
			}
			var name, typ, value string
			typeArg := "--type"
			if target != nil {
				name, typ, value, typeArg = target.Name, target.Type, target.Value(), target.TypeArg
			}
			args = args[:min(len(args), 1)]
			if id != "" && cmd.Flags().Changed("priority") {
				// The id names the value, with its priority.
				return app.UsageErrf("--id selects one record value; it cannot be combined with --priority")
			}
			// byName: the name alone says which record set, when it has one.
			// pick: without a name the record set is chosen from a list (the
			// non-interactive flow was refused when the arguments were read).
			byName := id == "" && name != "" && typ == ""
			pick := id == "" && name == ""
			// A whole record set that is named needs --yes where nothing can
			// be asked: refused before anything is read. A name alone is read
			// first: what it means (one set, several types, nothing) comes
			// before the confirmation.
			if !rt.Flags.DryRun && !pick && !byName && id == "" && value == "" {
				if err := rt.CanConfirm(fmt.Sprintf("delete the %s record set of %s", strings.ToUpper(typ), platform.FQDN(name, "<zone>"))); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			profile, err := zoneProfile(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			if args, err = zoneArg(cmd.Context(), rt, args, profile, false); err != nil {
				return err
			}
			z, err := resolveZone(cmd.Context(), rt, profile, args[0])
			if err != nil {
				return err
			}
			// onlyValue narrows the deletion to one value picked from a set.
			onlyValue := func(one *platform.Record) {
				if one == nil {
					return
				}
				value = one.Value
				if one.Priority != nil {
					priority = *one.Priority
					_ = cmd.Flags().Set("priority", strconv.Itoa(priority))
				}
			}
			if byName {
				// What the name means is decided on the zone as it is now,
				// not on the inventory: a cached list may miss a record set.
				recs, err := liveRecords(cmd.Context(), rt, profile, z)
				if err != nil {
					return err
				}
				// Record sets of several types: a list on a terminal (a
				// record set, then the whole set or one value), exit code 5
				// without one.
				chosen, err := rt.SelectRecords(app.RecordSelect{Zone: z.Name, Records: recs, Name: platform.FQDN(name, z.Name), Value: value, Verb: "Delete", TypeArg: typeArg,
					List: func(_ string, recs []platform.Record) ([]platform.Record, error) {
						set, one, err := pickRecordToDelete(rt, z, recs)
						if err != nil {
							return nil, err
						}
						typ = set.Type
						onlyValue(one)
						return recs, nil
					}})
				if err != nil {
					return err
				}
				if !chosen.Listed {
					typ = chosen.Type()
				}
			}
			if pick {
				recs, _, err := cachedRecords(cmd.Context(), rt, profile, z)
				if err != nil {
					return err
				}
				if typ != "" {
					var f []platform.Record
					for _, r := range recs {
						if strings.EqualFold(r.Type, typ) {
							f = append(f, r)
						}
					}
					recs = f
				}
				set, one, err := pickRecordToDelete(rt, z, recs)
				if err != nil {
					return err
				}
				name, typ = set.Name, set.Type
				onlyValue(one)
			}
			change := platform.Change{Resource: app.RecordResource(platform.FQDN(name, z.Name), typ), Action: platform.Deleted, Detail: "the whole record set"}
			switch {
			case id != "":
				change = platform.Change{Resource: "record/" + id, Action: platform.Deleted, ID: id}
			case value != "":
				change.Detail = value
			}
			if done, err := rt.WouldWrite(z.at(profile), change); done || err != nil {
				return err
			}
			c, _, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			// A record id with a bare managed zone name (--id) is of the
			// project of the zone, not of the home project.
			c = c.inProject(z.Project)
			var what string
			switch {
			case id != "":
				if err := c.DeleteRecord(cmd.Context(), z.ID, id); err != nil {
					return err
				}
				what = id
			case value != "":
				rec := platform.Record{Name: platform.FQDN(name, z.Name), Type: typ, Value: value}
				if cmd.Flags().Changed("priority") {
					p := priority
					rec.Priority = &p
				}
				raw, err := rrdataFromRecord(rec)
				if err != nil {
					return err
				}
				rid := encodeRecordID(z.ID, typ, rec.Name, raw)
				if err := c.DeleteRecord(cmd.Context(), z.ID, rid); err != nil {
					return err
				}
				what = fmt.Sprintf("%s %s value %q", rec.Name, strings.ToUpper(typ), raw)
			default:
				fqdn := platform.FQDN(name, z.Name)
				if !rt.Flags.Yes {
					recs, err := c.RRSetRecords(cmd.Context(), z.ID, fqdn, typ)
					if err != nil {
						return err
					}
					if err := rt.ConfirmRecordDelete(cmd.Context(), app.RecordDelete{Target: z.at(profile), Records: recordGrid(recs), Exact: app.ExactRecordHint(typeArg, true, true),
						Question: fmt.Sprintf("Delete the %s record set of %s (%s)?", strings.ToUpper(typ), fqdn, output.Count(len(recs), "value", "values")),
						Refusal:  fmt.Sprintf("delete the %s record set of %s", strings.ToUpper(typ), fqdn)}); err != nil {
						return err
					}
				}
				if err := c.DeleteRRSet(cmd.Context(), z.ID, fqdn, typ); err != nil {
					return err
				}
				what = fmt.Sprintf("record set %s %s", fqdn, strings.ToUpper(typ))
			}
			refreshRecords(cmd.Context(), rt, c, profile, z)
			rt.Infof("deleted %s in zone %s%s", what, z.Zone, rt.Via(z.at(profile)))
			return rt.Render(map[string]string{"deleted": what, "zone": z.ID, "profile": profile, "project": z.Project}, func() output.Grid { return output.Grid{} })
		},
	}
	cmd.Flags().String("type", "", "record type")
	cmd.Flags().String("name", "", "record name relative to the zone (www, @) or FQDN")
	cmd.Flags().String("value", "", "only remove this value from the set")
	cmd.Flags().IntVar(&priority, "priority", 0, "priority of the MX or SRV <value>, when the value does not start with one")
	cmd.Flags().StringVar(&id, "id", "", "id of the one value to delete, as record list shows it: <project>/<zone>|TYPE|name|value")
	app.HideFormerRecordFlags(cmd)
	return cmd
}

// ---------------------------------------------------------------- compute

func newComputeCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compute",
		Short: "Manage Compute Engine: instances, firewall rules and load balancers",
		Long: help(docCommon,
			`Manage Compute Engine: instances with their disks and snapshots, the
firewall rules and networks around them, SSL certificates and load
balancers.`,
			`Start here:
  polyctl gcp compute instance list           list the instances
  polyctl gcp compute instance create <name>  create an instance
  polyctl gcp compute load-balancer list      list the load balancers`,
			`Lists and lookups cover every enabled project of your account. A create
goes to the project --project <id> names, else to the only enabled one;
with several, a terminal lists them and scripts pass --project.`),
	}
	instance := &cobra.Command{
		Use:   "instance",
		Short: "Create, inspect, resize, reinstall, start, stop and delete instances",
		Long: help(docInstances,
			`Manage Compute Engine instances: create, inspect, start, stop, resize,
reinstall and delete them, attach their disks, read their metadata and
serial output, and manage how you log in to them.`,
			`An instance is named by its name or its numeric id. polyctl finds its
project and zone itself, in the GCP accounts of all your profiles.
--profile, --project and --zone limit the search.`,
			`Log in:
  - ssh-key lists, adds and removes the SSH keys of a Linux instance.
  - password shows or resets the login of a Windows instance.`),
	}
	instance.AddCommand(newComputeListCmd(rt), computeGetCmd(rt), computeCreateCmd(rt), computeDeleteCmd(rt),
		computeResizeCmd(rt), computeReinstallCmd(rt), computeRebootCmd(rt), computeUpdateCmd(rt),
		newComputePowerCmd(rt, "start"), newComputePowerCmd(rt, "stop"), computeAttachDiskCmd(rt), computeDetachDiskCmd(rt),
		computeMetadataCmd(rt), computeSerialOutputCmd(rt), computeSSHCmd(rt), computeIAPStdioCmd(rt), computePasswordCmd(rt), computeSSHKeyCmd(rt), computeAccessCmd(rt), computeFirewallCmd(rt), computeNICCmd(rt))
	cmd.AddCommand(instance, newDiskCmd(rt), newSnapshotCmd(rt), newScheduleCmd(rt), newAddressCmd(rt), newFirewallCmd(rt), newNetworkCmd(rt), newSubnetCmd(rt), newSSLCertificateCmd(rt), newLoadBalancerCmd(rt),
		newBackendServiceCmd(rt), newForwardingRuleCmd(rt), newHealthCheckCmd(rt), newInstanceGroupCmd(rt))
	addProjectFlag(rt, cmd)
	return cmd
}

type instanceResult struct {
	Profile   string     `json:"profile" yaml:"profile"`
	Cached    bool       `json:"cached" yaml:"cached"`
	Instances []Instance `json:"instances" yaml:"instances"`
}

// ListRows gives the rows of the list (output.Listed): a list prints
// them, each with its profile and the other fields of the result.
func (r instanceResult) ListRows() any { return r.Instances }

// cachedInstances serves the instance list through the inventory (see
// cachedRows).
func cachedInstances(ctx context.Context, rt *app.Runtime, profile string) ([]Instance, bool, error) {
	return cachedRows(ctx, rt, profile, platform.ResInstance, (*client).syncInstances, func(in *Instance) *string { return &in.Project })
}

// cachedRows serves a list through the inventory: the rows of type t of
// every enabled project, or of the project of --project (read live with
// sync and not stored when it is disabled, or when the inventory holds no
// row of it: the syncs do not cover it, or skipped it because the API is
// not enabled in it, and the command on that one project keeps its
// answer). project points at the project of a row: a row stored before
// rows carried it has the home project of the account.
func cachedRows[T any](ctx context.Context, rt *app.Runtime, profile string, t platform.ResourceType,
	sync func(c *client, ctx context.Context) ([]platform.Resource, error), project func(*T) *string) ([]T, bool, error) {
	live := func() ([]T, bool, error) {
		c, err := openProfile(ctx, rt, profile)
		if err != nil {
			return nil, false, err
		}
		res, err := sync(c, ctx)
		if err != nil {
			// Unreachable scopes leave the rows of the others.
			if platform.AsRegionSyncError(err) == nil {
				return nil, false, err
			}
			rt.Infof("warning: %s: %v", c.at(""), err)
		}
		out := make([]T, 0, len(res))
		for _, r := range res {
			out = append(out, r.Data.(T))
		}
		return out, false, nil
	}
	if pinDisabled(rt, profile) {
		return live()
	}
	set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: t}
	rows, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
		c, err := openAccount(ctx, rt, profile)
		if err != nil {
			return nil, err
		}
		return c.Sync(ctx, t)
	})
	if err != nil {
		return nil, cached, err
	}
	def := homeProject(rt, profile)
	out := make([]T, 0, len(rows))
	for _, r := range rows {
		var v T
		if err := r.Decode(&v); err != nil {
			return nil, cached, fmt.Errorf("decode cached %s %s: %w", t, r.ID, err)
		}
		p := project(&v)
		if !keepProject(rt, profile, *p) {
			continue
		}
		if *p == "" {
			*p = def
		}
		out = append(out, v)
	}
	if len(out) == 0 && pinUnheld(rt) {
		return live()
	}
	return out, cached, nil
}

func newComputeListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the Compute Engine instances of the enabled projects",
		Long: help(docInstances,
			`List the Compute Engine instances of every enabled project, in every
zone and status, with their machine type and addresses.`,
			inventoryHelp("instances")),
		Example: `  polyctl gcp compute instance list

  # read from Google Cloud again, as JSON
  polyctl gcp compute instance list --refresh -o json

  # the instances of one project
  polyctl gcp compute instance list --project acme-prod`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			list, cached, err := cachedInstances(cmd.Context(), rt, profile)
			if err != nil {
				return err
			}
			sort.Slice(list, func(i, j int) bool {
				if list[i].Project != list[j].Project {
					return list[i].Project < list[j].Project
				}
				if list[i].Zone != list[j].Zone {
					return list[i].Zone < list[j].Zone
				}
				return list[i].Name < list[j].Name
			})
			title := fmt.Sprintf("%s via gcp/%s%s", output.CountOrNo(len(list), "instance", "instances", "instances"), profile, rt.CacheNote(cached)) + emptyProject(rt, len(list))
			return rt.RenderTitled(title, instanceResult{Profile: profile, Cached: cached, Instances: list}, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", headerProject, headerZone, "MACHINE_TYPE", "STATUS", "INTERNAL_IP", "EXTERNAL_IP", "ID"}, Empty: "no instances",
					Context: []string{headerProject, headerZone}, Optional: []string{"INTERNAL_IP", "EXTERNAL_IP"}, Wide: []string{"ID"}}
				for _, in := range list {
					g.Rows = append(g.Rows, []string{in.Name, in.Project, in.Zone, in.MachineType, in.Status, in.InternalIP, in.ExternalIP, in.ID})
				}
				return g
			})
		}),
	}
}

func newComputePowerCmd(rt *app.Runtime, verb string) *cobra.Command {
	var zone string
	var wf app.WaitFlags
	want := statusRunning
	if verb == "stop" {
		want = statusTerminated
	}
	short, example := "Start a stopped Compute Engine instance", `  polyctl gcp compute instance start web-1

  # wait until it runs, and print its addresses
  polyctl gcp compute instance start web-1 --wait`
	long := help(docInstancePower,
		`Start a stopped Compute Engine instance. An instance that runs already is
reported unchanged.`,
		instanceArgHelp,
		`--wait waits until the instance runs, and prints its addresses.`)
	if verb == "stop" {
		short, example = "Stop a running Compute Engine instance", `  polyctl gcp compute instance stop web-1

  # in a script: no question, and wait until it is stopped
  polyctl gcp compute instance stop web-1 --yes --wait`
		long = help(docInstancePower,
			`Stop a running Compute Engine instance. It is unavailable until you start
it again, and it loses an external IP that is not static. An instance
that is stopped already is reported unchanged.`,
			instanceArgHelp,
			confirmHelp("  You confirm the stop."),
			`--wait waits until the instance is stopped.`)
	}
	cmd := &cobra.Command{
		Use:     verb + " <name|id>",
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
			what, keep := "stopped GCP instance", stoppedInstance
			if verb == "stop" {
				what, keep = "running GCP instance", statusIn(statusRunning)
			}
			if args, err = instanceArg(ctx, rt, args, zone, what, keep); err != nil {
				return err
			}
			// The non-interactive flow without --yes is refused before any
			// lookup; a dry run stops nothing and needs no confirmation.
			if verb == "stop" && !rt.DryRun() {
				if err := rt.CanConfirm("stop instance " + args[0]); err != nil {
					return err
				}
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			id := strconv.FormatUint(l.inst.Id, 10)
			cur := l.inst.Status
			if cur == want {
				return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource(), Action: platform.Unchanged, ID: id, Detail: cur}}})
			}
			change := platform.Change{Resource: l.resource(), Action: platform.Updated, ID: id, Detail: verb}
			if done, err := rt.WouldWrite(l.target(), change); done || err != nil {
				return err
			}
			if verb == "stop" {
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Stop instance %s (%s)? It is unavailable until it is started again.", l.label(), cur), false)
				if err != nil {
					return err
				}
				if !ok {
					return platform.Declinedf("instance %s was not stopped", l.name())
				}
			}
			if !wait {
				timeout = 0 // no deadline: the call returns once the operation is requested
			}
			wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "the "+verb+" operation to finish")
			defer cancel()
			var res *OperationResult
			if verb == "start" {
				res, err = l.c.StartInstance(wctx, l.zone, l.name(), wait)
			} else {
				res, err = l.c.StopInstance(wctx, l.zone, l.name(), wait)
			}
			if err = conv(err); err != nil {
				return err
			}
			l.reread(ctx, rt)
			if !wait {
				rt.Infof("%s of instance %s requested%s; it completes within a few minutes (operation %s)", verb, l.name(), rt.Via(l.target()), res.Operation)
			} else {
				change.Detail += "; " + l.inst.Status
				at := rt.Via(l.target())
				if verb == "start" {
					internal, external := ips(l.inst)
					change.Attrs = map[string]string{"internal_ip": internal, "external_ip": external}
					rt.Infof("instance %s is %s%s: external ip %s, internal ip %s", l.name(), l.inst.Status, at, orNone(external), orNone(internal))
				} else {
					rt.Infof("instance %s is stopped (%s)%s", l.name(), l.inst.Status, at)
				}
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	app.AddWaitFlags(cmd, &wf, false, app.DefaultWaitTimeout)
	return cmd
}

// zoneProfile is the profile of a command on a managed zone: the one whose
// inventory holds the zone args name, else ProfileFor.
func zoneProfile(ctx context.Context, rt *app.Runtime, args []string) (string, error) {
	ref := ""
	if len(args) > 0 {
		ref = args[0]
	}
	return rt.ProfileHolding(ctx, platform.GCP, ref, platform.ResZone)
}
