package gcp

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func newScheduleCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot-schedule",
		Short: "Take snapshots of disks on a schedule and keep them for a set time",
		Long: help(docSchedules,
			`A snapshot schedule takes a snapshot of each disk it is on, every hour,
day or week, and deletes the snapshot after a number of days, once the
disk has a newer one. It belongs to a region and goes on the disks of
that region; a disk can have several.`,
			`Start here:
  polyctl gcp compute snapshot-schedule list           list the schedules
  polyctl gcp compute snapshot-schedule create <name>  create one
  polyctl gcp compute disk list                        the schedule of each disk`),
	}
	cmd.AddCommand(scheduleListCmd(rt), scheduleGetCmd(rt), scheduleCreateCmd(rt), scheduleUpdateCmd(rt), scheduleDeleteCmd(rt),
		scheduleDisksCmd(rt, false), scheduleDisksCmd(rt, true))
	return cmd
}

// scheduleArgHelp says what the <schedule> of a schedule command takes.
const scheduleArgHelp = `<schedule> is the name of the snapshot schedule; polyctl finds its
account, project and region itself, and --region pins the region. On a
terminal, leave it out to choose the schedule from a list.`

// scheduleRegionFlag is the description of the --region of the commands
// that take a schedule.
const scheduleRegionFlag = "region of the schedule; without it every region is searched"

// projectSchedules are the schedules of one project of a list, with the
// regions that could not be read.
type projectSchedules struct {
	project     string
	rows        []scheduleView
	unreachable []string
}

func scheduleListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the snapshot schedules of the enabled projects",
		Long: help(docSchedules,
			`List the snapshot schedules of every enabled project, in every region:
how often each one takes a snapshot and from what hour (UTC), how long
a snapshot is kept, what becomes of the snapshots once their disk is
deleted, where they are stored and the disks the schedule is on.`,
			`--region lists one region instead of all of them. "disk list" shows the
schedules of each disk, and "none" for a disk without one.`,
			readLiveHelp),
		Example: `  polyctl gcp compute snapshot-schedule list

  # the schedules of one region, as JSON
  polyctl gcp compute snapshot-schedule list --region asia-east2 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			perProject, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]projectSchedules, error) {
				policies, unreachable, err := pc.listSchedules(ctx, region)
				if err != nil {
					return nil, err
				}
				own := projectSchedules{project: pc.project, unreachable: unreachable}
				if len(policies) == 0 {
					return []projectSchedules{own}, nil
				}
				disks, unread, err := pc.disksOfScopes(ctx, "")
				if err != nil {
					return nil, err
				}
				for _, s := range unread {
					own.unreachable = append(own.unreachable, "the disks of "+s)
				}
				def, asked := "", false
				for _, p := range policies {
					v := scheduleFromAPI(p)
					v.Profile, v.Project = profile, pc.project
					v.Disks = disksOn(disks, p.SelfLink)
					if len(v.StorageLocations) == 0 {
						if !asked {
							def, asked = pc.storageDefault(ctx), true
						}
						v.StorageDefault = def
					}
					own.rows = append(own.rows, v)
				}
				return []projectSchedules{own}, nil
			})
			if err != nil {
				return err
			}
			rows := []scheduleView{}
			for _, p := range perProject {
				warnUnread(rt, c.inProject(p.project).at(""), p.unreachable)
				rows = append(rows, p.rows...)
			}
			sort.Slice(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				if a.Region != b.Region {
					return a.Region < b.Region
				}
				return a.Name < b.Name
			})
			title, said := c.listTitle(ctx, output.CountOrNo(len(rows), "snapshot schedule", "snapshot schedules", "snapshot schedules"), profile)
			if region != "" {
				title += ", region " + region
				said = append(said, headerRegion)
			}
			return rt.RenderTitled(title, rows, func() output.Grid { return scheduleGrid(rows, said) })
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", "list the schedules of this region only")
	return cmd
}

// scheduleGrid is the table of snapshot-schedule list.
func scheduleGrid(rows []scheduleView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, headerRegion, "EVERY", "START-UTC", "KEEP", "ON-DISK-DELETE", "LOCATION", "DISKS"},
		Empty: "no snapshot schedules", Context: []string{headerProject, headerRegion}, Said: said}
	for _, v := range rows {
		g.Rows = append(g.Rows, []string{v.Name, v.Project, v.Region, v.spec.every(), dash(v.spec.starts()), v.spec.keeps(), v.OnDiskDelete,
			v.location(), orNone(strings.Join(v.diskNames(), ","))})
	}
	return g
}

func scheduleGetCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "get <schedule>",
		Short: "Show a snapshot schedule and the disks it is on",
		Long: help(docSchedules,
			`Show a snapshot schedule: when it takes snapshots, how long they are
kept, what becomes of them once their disk is deleted, where they are
stored and the disks it is on.`,
			scheduleArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp compute snapshot-schedule get daily-14d

  # as JSON
  polyctl gcp compute snapshot-schedule get daily-14d -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := scheduleArg(ctx, rt, args, region)
			if err != nil {
				return err
			}
			disks, err := l.disksWarned(ctx, rt)
			if err != nil {
				return err
			}
			v := l.view(ctx, disks)
			rt.Infof("snapshot schedule %s %s", v.Name, l.target().Via())
			return rt.Render(v, func() output.Grid { return scheduleDetailGrid(v) })
		},
	}
	cmd.Flags().StringVar(&region, "region", "", scheduleRegionFlag)
	return cmd
}

// scheduleDetailGrid is the view of snapshot-schedule get.
func scheduleDetailGrid(v scheduleView) output.Grid {
	g := output.KV("name", v.Name, "project", v.Project, "region", v.Region, "status", dash(v.Status),
		"snapshots", v.spec.when(), "kept", v.spec.keeps(), "once the disk is deleted", "its snapshots are "+v.spec.afterDisk(),
		"stored in", v.location())
	if v.GuestFlush {
		g.Rows = append(g.Rows, []string{"guest flush", "yes"})
	}
	if v.Description != "" {
		g.Rows = append(g.Rows, []string{"description", v.Description})
	}
	if v.CreationTimestamp != "" {
		g.Rows = append(g.Rows, []string{"created", v.CreationTimestamp})
	}
	if len(v.Disks) == 0 {
		g.Rows = append(g.Rows, []string{"on disk", "none"})
	}
	for _, d := range v.Disks {
		g.Rows = append(g.Rows, []string{"on disk", d.Name + " (" + d.Zone + ")"})
	}
	return g
}

// scheduleFree checks that region of the project of c holds no resource
// policy called name: a snapshot schedule shares its names with the other
// resource policies of the region.
func scheduleFree(ctx context.Context, c *client, region, name string) error {
	p, err := c.compute.ResourcePolicies.Get(c.project, region, name).Context(ctx).Do()
	if err == nil {
		if !isSchedule(p) {
			return fmt.Errorf("a resource policy called %s already exists in %s: choose another name", name, c.at(region))
		}
		return fmt.Errorf("snapshot schedule %s already exists in %s (%s, kept %s): use `polyctl gcp compute snapshot-schedule get %s`, or choose another name",
			name, c.at(region), specOf(p).when(), specOf(p).keeps(), name)
	}
	if err = computeErr(err); absent(err) {
		return nil
	}
	return err
}

// pickRegion chooses a region that is UP on a terminal, the region of
// defaults.gcp.zone first.
func pickRegion(ctx context.Context, rt *app.Runtime, c *client, profile, title string) (string, error) {
	regions, err := c.listRegionsUp(ctx)
	if err != nil {
		return "", err
	}
	opts := make([]prompt.Option, 0, len(regions))
	for _, r := range regions {
		opts = append(opts, prompt.Option{Label: r.Name, Value: r.Name})
	}
	def := ""
	if z, _ := rt.Setting(profile, platform.GCP, "zone", ""); z != "" {
		def = regionOf(z)
	}
	return rt.Choose(app.Choice{Title: title, Options: opts, Default: def, Arg: "--region", Required: true, What: "region that is UP"})
}

// plainUsage is the message of a usage error without its "usage error: "
// start and its flag: what an input prompt says about a value it refuses.
func plainUsage(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimPrefix(err.Error(), app.ErrUsage.Error()+": ")
	if _, rest, ok := strings.Cut(msg, ": "); ok && strings.HasPrefix(msg, "--") {
		msg = rest
	}
	return fmt.Errorf("%s", msg)
}

// askStartTime and askRetention ask for the two values a schedule cannot
// do without.
func askStartTime(rt *app.Runtime) (string, error) {
	v, err := rt.AskInput("--start-time", "Start time: the hour of the day in UTC, such as 18:00", "", func(s string) error {
		_, err := parseStartTime(s)
		return plainUsage(err)
	})
	if err != nil {
		return "", err
	}
	return parseStartTime(v)
}

func askRetention(rt *app.Runtime) (int64, error) {
	v, err := rt.AskInput("--retention-days", "Days a snapshot is kept", "", func(s string) error {
		_, err := parseRetention(s)
		return plainUsage(err)
	})
	if err != nil {
		return 0, err
	}
	return parseRetention(v)
}

// otherSchedules are the schedules of a disk but the one called name.
func otherSchedules(d *compute.Disk, name string) []string {
	var out []string
	for _, s := range schedulesOf(d) {
		if s != name {
			out = append(out, s)
		}
	}
	return out
}

// diskWords names disks in a sentence: "disk data-1", "disks data-1 and
// data-2".
func diskWords(names []string) string { return nameWords("disk", names) }

// nameWords names things of one kind (its singular) in a sentence: "no
// disk", "disk a", "disks a, b and c".
func nameWords(kind string, names []string) string {
	switch len(names) {
	case 0:
		return "no " + kind
	case 1:
		return kind + " " + names[0]
	}
	return kind + "s " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func scheduleCreateCmd(rt *app.Runtime) *cobra.Command {
	var region, zone, every, start, onDelete, location, description string
	var diskNames []string
	var retention int
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a snapshot schedule, and put it on disks with --disk",
		Long: help(docSchedules,
			`Create a snapshot schedule in a region. --disk <disk> puts it on that
disk at once and takes the project and the region of the disk; repeat
it for several disks of one region. Without --disk, pass --region.`,
			`When it takes snapshots:
  --every day         once a day (the default)
  --every 6h          every so many hours, 1h to 23h
  --every mon,thu     on those days of the week
  --start-time 18:00  the hour of the day in UTC, on the hour; the
                      snapshots start within that hour`,
			`--retention-days is how long a snapshot is kept. Once the disk is
deleted its snapshots stay until you delete them; with
--on-disk-delete apply-retention they are still deleted after
--retention-days.`,
			`--storage-location names where the snapshots are stored (asia-east2,
us); without it the snapshot settings of the project say.`,
			`On a terminal:
  A missing name, region, start time or retention is asked for. The
  schedule and its disks are shown and you confirm.`,
			`In scripts:
  <name>, --start-time, --retention-days, --disk or --region, and --yes
  are required (exit code 2 without them).`),
		Example: `  # every day at 18:00 UTC, kept 30 days, on two disks
  polyctl gcp compute snapshot-schedule create daily-30d --disk data-1 \
    --disk data-2 --start-time 18:00 --retention-days 30 --yes

  # every 6 hours, on no disk yet; show the plan, create nothing
  polyctl gcp compute snapshot-schedule create six-hourly \
    --region asia-east2 --every 6h --start-time 00:00 --retention-days 7 \
    --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(app.Arg(args, 0))
			if name != "" || !rt.Interactive() {
				if err := checkComputeName(name, "<name>"); err != nil {
					return err
				}
			}
			var spec scheduleSpec
			var err error
			if spec.hours, spec.days, err = parseEvery(every); err != nil {
				return err
			}
			if spec.onDelete, err = parseOnDelete(onDelete); err != nil {
				return err
			}
			if start != "" {
				if spec.start, err = parseStartTime(start); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("retention-days") {
				if spec.retention, err = parseRetention(strconv.Itoa(retention)); err != nil {
					return err
				}
			}
			if !rt.Interactive() {
				switch {
				case len(diskNames) == 0 && region == "":
					return app.UsageErrf("--region is required, or --disk <disk> to put the schedule on a disk and take its region")
				case spec.start == "":
					return app.UsageErrf("--start-time is required: the hour of the day in UTC, such as 18:00")
				case spec.retention == 0:
					return app.UsageErrf("--retention-days is required: the number of days a snapshot is kept")
				}
			}
			if len(diskNames) > 0 && !rt.DryRun() {
				if err := rt.CanConfirm("put the new snapshot schedule on " + diskWords(diskNames)); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}

			// Where it goes: with the disks it is put on, else to the
			// project and the region asked for.
			var c *client
			var onto []*locatedDisk
			if len(diskNames) > 0 {
				seen := map[string]bool{}
				for _, d := range diskNames {
					l, err := locateDisk(ctx, rt, strings.TrimSpace(d), zone)
					if err != nil {
						return err
					}
					if key := l.c.project + "/" + l.zone + "/" + l.name(); !seen[key] {
						seen[key] = true
						onto = append(onto, l)
					}
				}
				first := onto[0]
				c = first.c
				for _, l := range onto[1:] {
					if l.c.project != c.project || l.profile != first.profile || regionOf(l.zone) != regionOf(first.zone) {
						return app.UsageErrf("disk %s and disk %s are not in one project and region: a snapshot schedule goes on the disks of its own region; create one for each",
							first.label(), l.label())
					}
				}
				if region != "" && region != regionOf(first.zone) {
					return app.UsageErrf("--region %s is not the region of disk %s: leave --region out, the schedule takes the region of its disks", region, first.label())
				}
				region = regionOf(first.zone)
			} else {
				profile, err := rt.ProfileFor(platform.GCP)
				if err != nil {
					return err
				}
				if c, err = openProfile(ctx, rt, profile); err != nil {
					return err
				}
				if c, err = newProject(ctx, rt, c, "the new snapshot schedule"); err != nil {
					return err
				}
				if region == "" {
					if region, err = pickRegion(ctx, rt, c, profile, "Region of the schedule"); err != nil {
						return err
					}
				}
			}
			if name == "" {
				if name, err = rt.AskInput("<name>", "Name of the new snapshot schedule (in "+region+")", "", func(s string) error {
					s = strings.TrimSpace(s)
					if err := checkComputeName(s, "<name>"); err != nil {
						return err
					}
					return scheduleFree(ctx, c, region, s)
				}); err != nil {
					return err
				}
			}
			if err := scheduleFree(ctx, c, region, name); err != nil {
				return err
			}
			if spec.start == "" {
				if spec.start, err = askStartTime(rt); err != nil {
					return err
				}
			}
			if spec.retention == 0 {
				if spec.retention, err = askRetention(rt); err != nil {
					return err
				}
			}
			for i := range spec.days {
				spec.days[i].StartTime = spec.start
			}

			body := &compute.ResourcePolicy{Name: name, Description: description, SnapshotSchedulePolicy: &compute.ResourcePolicySnapshotSchedulePolicy{
				Schedule: spec.schedule(), RetentionPolicy: spec.retentionPolicy()}}
			desc := spec.when() + ", kept " + spec.keeps()
			if location != "" {
				body.SnapshotSchedulePolicy.SnapshotProperties = &compute.ResourcePolicySnapshotSchedulePolicySnapshotProperties{StorageLocations: []string{location}}
				desc += ", stored in " + location
			}
			target := c.at(region)
			policy := c.scheduleURL(region, name)
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "snapshot-schedule/" + name, Action: platform.Created, ID: name, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
				wctx, cancel, conv := deadline(ctx, app.DefaultWaitTimeout, "snapshot-schedule/"+name, "created")
				defer cancel()
				return platform.Change{}, conv(c.insertSchedule(wctx, region, body))
			}})
			var names []string
			for _, l := range onto {
				names = append(names, l.name())
				plan.Add(platform.Step{Resource: l.resource(), Action: platform.Updated, ID: l.name(), Desc: "snapshot schedule " + name + " added", Apply: func(ctx context.Context) (platform.Change, error) {
					wctx, cancel, conv := deadline(ctx, app.DefaultWaitTimeout, l.resource(), "updated")
					defer cancel()
					return platform.Change{}, conv(c.addSchedule(wctx, l.disk, policy))
				}})
			}
			if !rt.DryRun() {
				rt.Infof("snapshot schedule %s %s", name, target.Via())
				rt.Infof("  snapshots  %s", spec.when())
				rt.Infof("  kept       %s; once the disk is deleted its snapshots are %s", spec.keeps(), spec.afterDisk())
				for _, l := range onto {
					rt.Infof("  on disk    %s (%s, %s)", l.name(), l.zone, l.sizeType())
				}
				for _, l := range onto {
					l.c.keepSchedules(ctx, l.disk)
					noteOtherSchedules(rt, l.disk, name)
				}
				question := "Create snapshot schedule " + name + "?"
				if len(onto) > 0 {
					question = fmt.Sprintf("Create snapshot schedule %s and put it on %s?", name, diskWords(names))
				}
				ok, err := rt.Confirm(ctx, question, false)
				if err != nil {
					return err
				}
				if !ok {
					return platform.Declinedf("snapshot schedule %s was not created", name)
				}
			}
			if err := rt.Ensure(ctx, "gcp.compute.snapshot-schedule.create", target, &plan); err != nil {
				return err
			}
			if len(onto) == 0 && !rt.DryRun() {
				rt.Infof("it takes snapshots once it is on a disk: polyctl gcp compute snapshot-schedule attach %s <disk>", name)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&region, "region", "", "region of the schedule (default: that of --disk)")
	f.StringArrayVar(&diskNames, "disk", nil, "put the schedule on this disk, <disk>; may be repeated")
	app.FlagValue(f, "disk", "disk")
	f.StringVar(&zone, "zone", "", "zone of --disk; without it every zone is searched")
	f.StringVar(&every, "every", "day", "how often: day, hours such as 6h, or week days such as mon,thu")
	app.FlagValue(f, "every", "interval")
	f.StringVar(&start, "start-time", "", "hour of the day in UTC the snapshots start in, such as 18:00")
	app.FlagValue(f, "start-time", "HH:00")
	f.IntVar(&retention, "retention-days", 0, "days a snapshot is kept")
	app.FlagValue(f, "retention-days", "days")
	f.StringVar(&onDelete, "on-disk-delete", onDeleteKeep, "snapshots of a deleted disk: "+onDeleteKeep+"|"+onDeleteApply)
	app.FlagValue(f, "on-disk-delete", "rule")
	f.StringVar(&location, "storage-location", "", "where the snapshots are stored, a region or multi-region (default: the project's)")
	app.FlagValue(f, "storage-location", "location")
	f.StringVar(&description, "description", "", "description of the schedule")
	return cmd
}

// noteOtherSchedules says that a disk that gets the schedule called name
// keeps the ones it has.
func noteOtherSchedules(rt *app.Runtime, d *compute.Disk, name string) {
	if others := otherSchedules(d, name); len(others) > 0 {
		rt.Infof("note: disk %s keeps snapshot schedule %s too, which goes on taking its own snapshots; take it off with `polyctl gcp compute snapshot-schedule detach %s %s`",
			d.Name, strings.Join(others, ", "), others[0], d.Name)
	}
}

// scheduleChange is what snapshot-schedule update changes: the flags that
// were given, as they were written.
type scheduleChange struct {
	every, start, onDelete string
	retention              int
	set                    map[string]bool
}

// apply returns the spec of the schedule with the change made.
func (ch scheduleChange) apply(l *locatedSchedule) (scheduleSpec, error) {
	from := l.spec()
	to := from
	to.days = append([]scheduleDay(nil), from.days...)
	var err error
	if ch.set["retention-days"] {
		if to.retention, err = parseRetention(strconv.Itoa(ch.retention)); err != nil {
			return to, err
		}
	}
	if ch.set["on-disk-delete"] {
		if to.onDelete, err = parseOnDelete(ch.onDelete); err != nil {
			return to, err
		}
	}
	startAt := from.sharedStart()
	if ch.set["start-time"] {
		if startAt, err = parseStartTime(ch.start); err != nil {
			return to, err
		}
	}
	if ch.set["every"] {
		if to.hours, to.days, err = parseEvery(ch.every); err != nil {
			return to, err
		}
		if startAt == "" {
			return to, app.UsageErrf("--every needs --start-time too: the days of snapshot schedule %s start at different hours", l.name())
		}
	}
	if ch.set["every"] || ch.set["start-time"] {
		to.start = ""
		if len(to.days) == 0 {
			to.start = startAt
		}
		for i := range to.days {
			to.days[i].StartTime = startAt
		}
	}
	if to.onDelete == onDeleteApply && to.retention == 0 {
		return to, app.UsageErrf("--on-disk-delete %s needs --retention-days: snapshot schedule %s keeps its snapshots without limit", onDeleteApply, l.name())
	}
	return to, nil
}

// ask chooses what to change, and its value, on a terminal.
func (ch *scheduleChange) ask(rt *app.Runtime, l *locatedSchedule) error {
	s := l.spec()
	opt, err := rt.Choose(app.Choice{Title: "What to change on " + l.name(), Arg: "a flag such as --retention-days", Options: []prompt.Option{
		{Label: "Days a snapshot is kept: " + s.keeps(), Value: "retention-days"},
		{Label: "Snapshots of a deleted disk: " + s.afterDisk(), Value: "on-disk-delete"},
		{Label: "Start time: " + orNone(s.starts()) + " UTC", Value: "start-time"},
		{Label: "How often: " + s.every(), Value: "every"},
	}})
	if err != nil {
		return err
	}
	ch.set[opt] = true
	switch opt {
	case "retention-days":
		n, err := askRetention(rt)
		ch.retention = int(n)
		return err
	case "on-disk-delete":
		ch.onDelete, err = rt.Choose(app.Choice{Title: "Snapshots of a deleted disk", Arg: "--on-disk-delete", Default: s.onDelete, Options: []prompt.Option{
			{Label: "Kept until you delete them", Value: onDeleteKeep},
			{Label: "Still deleted after the retention", Value: onDeleteApply},
		}})
		return err
	case "start-time":
		ch.start, err = askStartTime(rt)
		return err
	}
	ch.every, err = rt.AskInput("--every", "How often: day, hours such as 6h, or week days such as mon,thu", "", func(v string) error {
		_, _, err := parseEvery(v)
		return plainUsage(err)
	})
	if err == nil && s.sharedStart() == "" {
		ch.set["start-time"] = true
		ch.start, err = askStartTime(rt)
	}
	return err
}

func scheduleUpdateCmd(rt *app.Runtime) *cobra.Command {
	var region string
	ch := scheduleChange{set: map[string]bool{}}
	flags := []string{"retention-days", "on-disk-delete", "start-time", "every"}
	cmd := &cobra.Command{
		Use:   "update <schedule>",
		Short: "Change when a snapshot schedule runs and how long snapshots stay",
		Long: help(docSchedules,
			`Change a snapshot schedule: --retention-days, --on-disk-delete, --every
and --start-time, as "snapshot-schedule create" takes them. What you
leave out stays as it is.`,
			`The change holds for every disk the schedule is on, and for the
snapshots taken from now on: the ones taken before keep the retention
they were taken with. To change it for some disks only, create another
schedule and put it on them.`,
			scheduleArgHelp,
			confirmHelp(`  The change is shown with the disks the schedule is on, and you
  confirm. Without a flag, you choose what to change.`)),
		Example: `  # keep the snapshots 30 days from now on
  polyctl gcp compute snapshot-schedule update daily-14d \
    --retention-days 30

  # show the change, and change nothing
  polyctl gcp compute snapshot-schedule update daily-14d \
    --start-time 20:00 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			for _, f := range flags {
				ch.set[f] = cmd.Flags().Changed(f)
			}
			given := ch.set["retention-days"] || ch.set["on-disk-delete"] || ch.set["start-time"] || ch.set["every"]
			if !given && !rt.Interactive() {
				return app.UsageErrf("nothing to change: pass --retention-days, --on-disk-delete, --every or --start-time")
			}
			l, err := scheduleArg(ctx, rt, args, region)
			if err != nil {
				return err
			}
			if !given {
				if err := ch.ask(rt, l); err != nil {
					return err
				}
			}
			from := l.spec()
			to, err := ch.apply(l)
			if err != nil {
				return err
			}
			target := l.target()
			patch := &compute.ResourcePolicy{SnapshotSchedulePolicy: &compute.ResourcePolicySnapshotSchedulePolicy{}}
			var diffs []string
			if from.when() != to.when() {
				diffs = append(diffs, "snapshots "+from.when()+" -> "+to.when())
				patch.SnapshotSchedulePolicy.Schedule = to.schedule()
			}
			if from.retention != to.retention {
				diffs = append(diffs, "kept "+from.keeps()+" -> "+to.keeps())
			}
			if from.onDelete != to.onDelete {
				diffs = append(diffs, "snapshots of a deleted disk "+from.afterDisk()+" -> "+to.afterDisk())
			}
			if from.retention != to.retention || from.onDelete != to.onDelete {
				patch.SnapshotSchedulePolicy.RetentionPolicy = to.retentionPolicy()
			}
			if len(diffs) == 0 {
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource(), Action: platform.Unchanged, ID: l.name(), Detail: "is that way already: " + from.when() + ", kept " + from.keeps()}}})
			}
			disks, err := l.disksWarned(ctx, rt)
			if err != nil {
				return err
			}
			var on []string
			for _, d := range disksOn(disks, l.url()) {
				on = append(on, d.Name)
			}
			rt.Infof("snapshot schedule %s %s", l.name(), target.Via())
			for _, d := range diffs {
				rt.Infof("  %s", d)
			}
			rt.Infof("  on %s", diskWords(on))
			if from.retention != to.retention {
				rt.Infof("The snapshots taken so far keep the retention they were taken with.")
			}
			change := platform.Change{Resource: l.resource(), Action: platform.Updated, ID: l.name(), Detail: strings.Join(diffs, "; ")}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Change snapshot schedule %s, which is on %s?", l.label(), diskWords(on)), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("snapshot schedule %s was not changed", l.name())
			}
			// The retention and the rule for deleted disks are sent together:
			// what someone else changed since the schedule was read must not
			// be set back.
			now, err := l.c.schedule(ctx, l.region, l.name())
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(specOf(now), from) {
				return fmt.Errorf("snapshot schedule %s has changed since you were asked, and nothing was sent: run the command again", l.label())
			}
			wctx, cancel, conv := deadline(ctx, app.DefaultWaitTimeout, l.resource(), "updated")
			defer cancel()
			if err := l.c.patchSchedule(wctx, l.region, l.name(), patch); err != nil {
				return conv(err)
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	f := cmd.Flags()
	f.StringVar(&region, "region", "", scheduleRegionFlag)
	f.IntVar(&ch.retention, "retention-days", 0, "days a snapshot is kept")
	app.FlagValue(f, "retention-days", "days")
	f.StringVar(&ch.onDelete, "on-disk-delete", "", "snapshots of a deleted disk: "+onDeleteKeep+"|"+onDeleteApply)
	app.FlagValue(f, "on-disk-delete", "rule")
	f.StringVar(&ch.every, "every", "", "how often: day, hours such as 6h, or week days such as mon,thu")
	app.FlagValue(f, "every", "interval")
	f.StringVar(&ch.start, "start-time", "", "hour of the day in UTC the snapshots start in, such as 18:00")
	app.FlagValue(f, "start-time", "HH:00")
	return cmd
}

func scheduleDeleteCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "delete <schedule>",
		Short: "Delete a snapshot schedule that is on no disk",
		Long: help(docSchedules,
			`Delete a snapshot schedule. The snapshots it took are kept, and are no
longer deleted after its retention: delete them yourself with
"snapshot delete".`,
			`A schedule that is on a disk is not deleted: take it off with
"snapshot-schedule detach" first.`,
			scheduleArgHelp,
			confirmHelp(`  The schedule is shown and you confirm the deletion.`)),
		Example: `  polyctl gcp compute snapshot-schedule delete daily-14d

  # in a script: without the question
  polyctl gcp compute snapshot-schedule delete daily-14d --yes

  # show what would be deleted, and delete nothing
  polyctl gcp compute snapshot-schedule delete daily-14d --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := scheduleArg(ctx, rt, args, region)
			if err != nil {
				return err
			}
			disks, err := l.disksWarned(ctx, rt)
			if err != nil {
				return err
			}
			if on := disksOn(disks, l.url()); len(on) > 0 {
				var names []string
				for _, d := range on {
					names = append(names, d.Name)
				}
				return fmt.Errorf("snapshot schedule %s is on %s: take it off first (`polyctl gcp compute snapshot-schedule detach %s %s`)",
					l.label(), diskWords(names), l.name(), strings.Join(names, " "))
			}
			target := l.target()
			s := l.spec()
			rt.Infof("snapshot schedule %s %s", l.name(), target.Via())
			rt.Infof("  snapshots  %s", s.when())
			rt.Infof("  kept       %s", s.keeps())
			rt.Infof("The snapshots it took are kept, and are no longer deleted after its retention: delete them with `polyctl gcp compute snapshot delete`.")
			change := platform.Change{Resource: l.resource(), Action: platform.Deleted, ID: l.name(), Detail: s.when() + ", kept " + s.keeps()}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete snapshot schedule %s?", l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("snapshot schedule %s was not deleted", l.name())
			}
			wctx, cancel, conv := deadline(ctx, app.DefaultWaitTimeout, l.resource(), "deleted")
			defer cancel()
			if err := l.c.deleteSchedule(wctx, l.region, l.name()); err != nil {
				return conv(err)
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&region, "region", "", scheduleRegionFlag)
	return cmd
}

// scheduleDiskLabel is the label of a disk in the list of an attach or a
// detach: "data-1  200GB pd-ssd  asia-east2-b  schedules daily-14d".
func scheduleDiskLabel(d *compute.Disk) string {
	return prompt.Cells(d.Name, fmt.Sprintf("%dGB %s", d.SizeGb, lastSegment(d.Type)), diskPlace(d),
		"schedules "+orNone(strings.Join(schedulesOf(d), ",")))
}

// scheduleDisksCmd is snapshot-schedule attach, or detach.
func scheduleDisksCmd(rt *app.Runtime, detach bool) *cobra.Command {
	var region, zone string
	cmd := &cobra.Command{
		Use:   "attach <schedule> <disk>...",
		Short: "Put a snapshot schedule on disks of its region",
		Long: help(docSchedules,
			`Put a snapshot schedule on one or more disks: from its next run on it
takes snapshots of them too. A disk keeps the schedules it has; it can
have ten.`,
			`<disk> is a disk of the project and the region of the schedule; --zone
tells two disks of one name in that region apart.`,
			scheduleArgHelp,
			confirmHelp(`  The schedule and the disks are shown and you confirm. A missing
  <disk> is chosen from the disks of the region without the schedule.`)),
		Example: `  polyctl gcp compute snapshot-schedule attach daily-30d data-1 data-2

  # in a script: without the question
  polyctl gcp compute snapshot-schedule attach daily-30d data-1 --yes

  # show what would change, and change nothing
  polyctl gcp compute snapshot-schedule attach daily-30d data-1 --dry-run`,
		Args: app.MinArgsOrInteractive(rt, 2),
	}
	if detach {
		cmd.Use = "detach <schedule> <disk>..."
		cmd.Short = "Take a snapshot schedule off disks"
		cmd.Long = help(docSchedules,
			`Take a snapshot schedule off one or more disks: it takes no more
snapshots of them. The snapshots it took are kept and deleted after
its retention as before, but for the newest one, which stays until the
disk has a newer snapshot.`,
			`A disk that is left without a schedule is warned about. <disk> is a
disk of the project and the region of the schedule; --zone tells two
disks of one name in that region apart.`,
			scheduleArgHelp,
			confirmHelp(`  The schedule and the disks are shown and you confirm. A missing
  <disk> is chosen from the disks the schedule is on.`))
		cmd.Example = `  polyctl gcp compute snapshot-schedule detach daily-14d data-1 data-2

  # in a script: without the question
  polyctl gcp compute snapshot-schedule detach daily-14d data-1 --yes

  # show what would change, and change nothing
  polyctl gcp compute snapshot-schedule detach daily-14d data-1 --dry-run`
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		first := args
		if len(first) > 1 {
			first = first[:1]
		}
		l, err := scheduleArg(ctx, rt, first, region)
		if err != nil {
			return err
		}
		policy := l.url()
		var disks []*compute.Disk
		if len(args) > 1 {
			if disks, err = l.scheduleDisks(ctx, args[1:], zone); err != nil {
				return err
			}
		} else {
			if !rt.Interactive() {
				return app.UsageErrf("<disk> is required")
			}
			all, err := l.regionDisks(ctx)
			if err != nil {
				return err
			}
			var cands []*compute.Disk
			for _, d := range all {
				if hasSchedule(d, policy) == detach && (zone == "" || diskPlace(d) == zone) {
					cands = append(cands, d)
				}
			}
			what := "disk of " + l.region + " without snapshot schedule " + l.name()
			if detach {
				what = "disk with snapshot schedule " + l.name()
			}
			d, err := app.PickOf(rt, app.Choice{Title: "Disk", Arg: "<disk>", What: what}, cands, scheduleDiskLabel)
			if err != nil {
				return err
			}
			disks = []*compute.Disk{d}
		}

		target := l.target()
		s := l.spec()
		var changes []platform.Change
		var todo []*compute.Disk
		var names []string
		for _, d := range disks {
			res := "disk/" + d.Name
			switch has := hasSchedule(d, policy); {
			case detach && !has:
				changes = append(changes, platform.Change{Resource: res, Action: platform.Unchanged, ID: d.Name, Detail: "does not have snapshot schedule " + l.name()})
			case !detach && has:
				changes = append(changes, platform.Change{Resource: res, Action: platform.Unchanged, ID: d.Name, Detail: "has snapshot schedule " + l.name() + " already"})
			default:
				detail := "snapshot schedule " + l.name() + " added"
				if detach {
					detail = "snapshot schedule " + l.name() + " removed"
				}
				changes = append(changes, platform.Change{Resource: res, Action: platform.Updated, ID: d.Name, Detail: detail})
				todo = append(todo, d)
				names = append(names, d.Name)
			}
		}
		if len(todo) == 0 {
			return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: changes})
		}
		rt.Infof("snapshot schedule %s %s", l.name(), target.Via())
		rt.Infof("  snapshots  %s", s.when())
		rt.Infof("  kept       %s", s.keeps())
		for _, d := range todo {
			rt.Infof("  disk       %s (%s, %dGB %s)", d.Name, diskPlace(d), d.SizeGb, lastSegment(d.Type))
		}
		l.c.keepSchedules(ctx, todo...)
		for _, d := range todo {
			switch others := otherSchedules(d, l.name()); {
			case !detach:
				noteOtherSchedules(rt, d, l.name())
			case len(others) == 0:
				rt.Infof("warning: disk %s is left without a snapshot schedule: no snapshots of it are taken any more", d.Name)
			default:
				rt.Infof("note: disk %s keeps snapshot schedule %s", d.Name, strings.Join(others, ", "))
			}
		}
		if done, err := rt.WouldWrite(target, changes...); done || err != nil {
			return err
		}
		question := fmt.Sprintf("Put snapshot schedule %s on %s?", l.label(), diskWords(names))
		if detach {
			question = fmt.Sprintf("Take snapshot schedule %s off %s?", l.label(), diskWords(names))
		}
		ok, err := rt.Confirm(ctx, question, false)
		if err != nil {
			return err
		}
		if !ok {
			if detach {
				return platform.Declinedf("snapshot schedule %s was not taken off %s", l.name(), diskWords(names))
			}
			return platform.Declinedf("snapshot schedule %s was not put on %s", l.name(), diskWords(names))
		}
		var done []platform.Change
		for i, ch := range changes {
			if ch.Action != platform.Updated {
				done = append(done, ch)
				continue
			}
			d := todo[0]
			todo = todo[1:]
			wctx, cancel, conv := deadline(ctx, app.DefaultWaitTimeout, ch.Resource, "updated")
			if detach {
				err = l.c.removeSchedule(wctx, d, policy)
			} else {
				err = l.c.addSchedule(wctx, d, policy)
			}
			cancel()
			if err != nil {
				// What was done before the failure is still reported.
				done = append(done, platform.Change{Resource: ch.Resource, Action: platform.Failed, ID: ch.ID, Detail: conv(err).Error()})
				for _, rest := range changes[i+1:] {
					if rest.Action != platform.Updated {
						done = append(done, rest)
					}
				}
				_ = rt.RenderReport(platform.Report{Target: target, Changes: done})
				return conv(err)
			}
			done = append(done, ch)
		}
		return rt.RenderReport(platform.Report{Target: target, Changes: done})
	}
	f := cmd.Flags()
	f.StringVar(&region, "region", "", scheduleRegionFlag)
	f.StringVar(&zone, "zone", "", "zone of the disks; without it every zone of the region is searched")
	return cmd
}
