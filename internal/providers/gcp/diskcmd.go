package gcp

import (
	"context"
	"fmt"
	"slices"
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

func newDiskCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "disk",
		Short: "Create, list, show, change and delete persistent disks",
		Long: help(docDisks,
			`Manage the persistent disks of your instances: boot disks and data
disks. Attach and detach them with "instance attach-disk" and
"instance detach-disk"; back them up with "snapshot create".`,
			`Start here:
  polyctl gcp compute disk list           list the disks
  polyctl gcp compute disk get <disk>     show one disk
  polyctl gcp compute disk create <name>  create a disk`),
	}
	cmd.AddCommand(diskListCmd(rt), diskGetCmd(rt), diskCreateCmd(rt), diskUpdateCmd(rt), diskDeleteCmd(rt))
	return cmd
}

// projectDisks are the disks of one project of a list, with the zones
// that could not be read.
type projectDisks struct {
	project     string
	rows        []diskView
	unreachable []string
}

func diskListCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the persistent disks of the enabled projects",
		Long: help(docDisks,
			`List the zonal persistent disks of every enabled project, with their
size, type, status, snapshot schedules ("none" without one), system and
the instances they are attached to.`,
			`--zone lists one zone instead of all of them. "gcp backup check" shows
when each disk was last backed up, regional disks included.`,
			readLiveHelp),
		Example: `  polyctl gcp compute disk list

  # the disks of one zone, as JSON
  polyctl gcp compute disk list --zone asia-east2-b -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			perProject, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]projectDisks, error) {
				disks, unreachable, err := pc.listDisks(ctx, zone)
				if err != nil {
					return nil, err
				}
				own := projectDisks{project: pc.project, unreachable: unreachable}
				instances := map[string]*compute.Instance{}
				if slices.ContainsFunc(disks, func(d *compute.Disk) bool { return len(d.Users) > 0 }) {
					var unread []string
					instances, unread, err = pc.instancesByPath(ctx)
					for _, s := range unread {
						own.unreachable = append(own.unreachable, "the instances of "+s)
					}
					if err != nil {
						// The users are still named; how they hold the disk
						// is left out.
						own.unreachable = append(own.unreachable, "instances ("+err.Error()+")")
						instances = map[string]*compute.Instance{}
					}
				}
				pc.keepSchedules(ctx, disks...)
				for _, d := range disks {
					v := diskFromAPI(d)
					v.Profile, v.Project = profile, pc.project
					v.Attachments = attachmentsOf(d, instances)
					own.rows = append(own.rows, v)
				}
				return []projectDisks{own}, nil
			})
			if err != nil {
				return err
			}
			rows := []diskView{}
			for _, p := range perProject {
				warnUnread(rt, c.inProject(p.project).at(""), p.unreachable)
				rows = append(rows, p.rows...)
			}
			sort.Slice(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				if a.Zone != b.Zone {
					return a.Zone < b.Zone
				}
				return a.Name < b.Name
			})
			title, said := c.listTitle(ctx, output.CountOrNo(len(rows), "disk", "disks", "disks"), profile)
			if zone != "" {
				title += ", zone " + zone
				said = append(said, headerZone)
			}
			return rt.RenderTitled(title, rows, func() output.Grid { return diskGrid(rows, said) })
		}),
	}
	cmd.Flags().StringVar(&zone, "zone", "", "list the disks of this zone only")
	return cmd
}

// diskGrid is the table of disk list.
func diskGrid(rows []diskView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, headerZone, "SIZE", "TYPE", "STATUS", "SCHEDULE", "SYSTEM", "IMAGE", "USED-BY", "BOOT", "AUTO-DELETE"},
		Empty: "no disks", Context: []string{headerProject, headerZone}, Said: said,
		Optional: []string{"SYSTEM", "IMAGE", "USED-BY", "BOOT", "AUTO-DELETE"}}
	for _, v := range rows {
		var users, boot, auto []string
		for _, a := range v.Attachments {
			users = append(users, a.Instance)
			boot = append(boot, yesNo(a.Boot))
			auto = append(auto, yesNo(a.AutoDelete))
		}
		g.Rows = append(g.Rows, []string{v.Name, v.Project, v.Zone, strconv.FormatInt(v.SizeGB, 10) + "GB", v.Type, v.Status,
			orNone(strings.Join(v.SnapshotSchedules, ",")), dash(v.System), dash(lastSegment(v.SourceImage)), dash(strings.Join(users, ",")), dash(strings.Join(boot, ",")), dash(strings.Join(auto, ","))})
	}
	return g
}

// yesNo writes a flag of a table cell.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func diskGetCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "get <disk>",
		Short: "Show a persistent disk and the instances it is attached to",
		Long: help(docDisks,
			`Show a persistent disk: its size, type, status, the image it was made
from, its licenses (a Windows disk carries a Windows license) and how
the instances it is attached to hold it.`,
			diskArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp compute disk get app-prod-boot

  # as JSON
  polyctl gcp compute disk get app-prod-boot -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := diskArg(ctx, rt, args, zone, "disk", nil)
			if err != nil {
				return err
			}
			l.c.keepSchedules(ctx, l.disk)
			v := l.viewWith(l.c.attachedInstances(ctx, l.disk))
			rt.Infof("disk %s %s", v.Name, l.target().Via())
			return rt.Render(v, func() output.Grid { return diskDetailGrid(v) })
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", diskZoneFlag)
	return cmd
}

// diskDetailGrid is the view of disk get.
func diskDetailGrid(v diskView) output.Grid {
	g := output.KV("name", v.Name, "id", v.ID, "project", v.Project, "zone", v.Zone, "size", strconv.FormatInt(v.SizeGB, 10)+"GB",
		"type", v.Type, "status", v.Status, "system", v.System, "source image", v.SourceImage, "source snapshot", v.SourceSnapshot,
		"licenses", strings.Join(v.Licenses, ", "), "architecture", v.Architecture, "guest os features", strings.Join(v.GuestOSFeatures, ", "),
		"created", v.CreationTimestamp, "last attached", v.LastAttachTimestamp, "last detached", v.LastDetachTimestamp,
		"snapshot schedules", orNone(strings.Join(v.SnapshotSchedules, ", ")))
	if len(v.Labels) > 0 {
		keys := make([]string, 0, len(v.Labels))
		for k := range v.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var labels []string
		for _, k := range keys {
			labels = append(labels, k+"="+v.Labels[k])
		}
		g.Rows = append(g.Rows, []string{"labels", strings.Join(labels, ", ")})
	}
	if len(v.Attachments) == 0 {
		g.Rows = append(g.Rows, []string{"attached to", "none"})
	}
	for _, a := range v.Attachments {
		how := []string{"boot " + yesNo(a.Boot), "auto-delete " + yesNo(a.AutoDelete)}
		if a.DeviceName != "" {
			how = append(how, "device "+a.DeviceName)
		}
		if a.Mode != "" {
			how = append(how, strings.ToLower(strings.ReplaceAll(a.Mode, "_", "-")))
		}
		g.Rows = append(g.Rows, []string{"attached to " + a.Instance, strings.Join(how, ", ")})
	}
	return g
}

// diskSource is what a new disk holds.
type diskSource struct {
	// image, from --os or --image; snapshot, the snapshot to restore; with
	// neither the disk is empty.
	image    *imageChoice
	snapshot *compute.Snapshot
}

func diskCreateCmd(rt *app.Runtime) *cobra.Command {
	var zone, osName, osVersion, image, typ, arch, snapshot string
	var size int64
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a persistent disk from an image, a snapshot or empty",
		Long: help(docDisks,
			`Create a persistent disk in a zone. Attach it to an instance of that
zone with "instance attach-disk".`,
			`What it holds:
  --os <os> [--os-version <v>]  the latest public image of that system,
                                as instance create picks it
  --image <path>                that image
  --from-snapshot <snapshot>    the content of a snapshot
  none of them                  nothing: an empty disk of --size GB`,
			`--size defaults to the size the image or snapshot needs; a smaller
one is refused (exit code 2). The type is pd-balanced unless you pass
--type.`,
			`On a terminal:
  A missing name, zone or content is asked for.`,
			`In scripts:
  <name> and --zone are required, and --size for an empty disk (exit
  code 2 without them).`),
		Example: `  # a Debian 13 boot disk of the smallest size
  polyctl gcp compute disk create web-2-boot --zone asia-east2-b \
    --os debian --os-version 13

  # an empty data disk of 200 GB; show the plan, create nothing
  polyctl gcp compute disk create data-2 --zone asia-east2-b --size 200 \
    --type pd-ssd --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(app.Arg(args, 0))
			if name != "" || !rt.Interactive() {
				if err := checkComputeName(name, "<name>"); err != nil {
					return err
				}
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if osVersion != "" && osName == "" {
				return app.UsageErrf("--os-version needs --os")
			}
			osSet := osName != ""
			sources := 0
			for _, set := range []bool{osSet, image != "", snapshot != ""} {
				if set {
					sources++
				}
			}
			if sources > 1 {
				return app.UsageErrf("--os, --image and --from-snapshot are mutually exclusive: a disk holds one of them")
			}
			if osSet {
				if _, ok := osImageProjects[osName]; !ok {
					return app.UsageErrf("--os %q is not supported (supported: %s)", osName, strings.Join(supportedOS, ", "))
				}
			}
			if image != "" {
				if _, _, _, err := parseImagePath(image); err != nil {
					return err
				}
			}
			if snapshot != "" {
				if err := checkComputeName(snapshot, "--from-snapshot"); err != nil {
					return err
				}
			}
			if !slices.Contains(diskTypes, typ) {
				return app.UsageErrf("--type %q: expected one of %s", typ, strings.Join(diskTypes, ", "))
			}
			archOf, ok := map[string]string{"x86_64": archX86, "arm64": archARM}[arch]
			if !ok {
				return app.UsageErrf("--arch %q: expected x86_64 or arm64", arch)
			}
			if size < 0 || cmd.Flags().Changed("size") && size == 0 {
				return app.UsageErrf("--size must be a positive number of GB")
			}
			if sources == 0 && size == 0 && !rt.Interactive() {
				return app.UsageErrf("an empty disk needs --size <GB>; pass --os, --image or --from-snapshot for a disk with content")
			}
			if zone == "" && !rt.Interactive() {
				return app.UsageErrf("--zone is required")
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			c, err := openProfile(ctx, rt, profile)
			if err != nil {
				return err
			}
			if c, err = newProject(ctx, rt, c, "the new disk"); err != nil {
				return err
			}
			if zone == "" {
				if zone, err = pickZone(ctx, rt, c, profile); err != nil {
					return err
				}
			}
			if name == "" {
				if name, err = rt.AskInput("<name>", "Name of the new disk (in "+zone+")", "", func(s string) error {
					s = strings.TrimSpace(s)
					if err := checkComputeName(s, "<name>"); err != nil {
						return err
					}
					return diskFree(ctx, c, zone, s)
				}); err != nil {
					return err
				}
				name = strings.TrimSpace(name)
			}
			if err := diskFree(ctx, c, zone, name); err != nil {
				return err
			}
			warn := func(s string) { rt.Infof("%s", s) }
			var src diskSource
			switch {
			case osSet:
				img, err := c.resolveImage(ctx, osName, osVersion, archOf, "", zone)
				if err != nil {
					return err
				}
				src.image = &img
			case image != "":
				img, err := c.explicitImage(ctx, image, warn)
				if err != nil {
					return err
				}
				src.image = &img
			case snapshot != "":
				s, err := c.snapshot(ctx, snapshot)
				if err != nil {
					return c.placed(err)
				}
				src.snapshot = s
			case size == 0:
				if src, size, err = pickDiskSource(ctx, rt, c, zone, archOf); err != nil {
					return err
				}
			}
			body := &compute.Disk{Name: name, Type: "zones/" + zone + "/diskTypes/" + typ, SizeGb: size}
			what := "empty"
			switch {
			case src.image != nil:
				min := src.image.MinDiskGB
				if size > 0 && size < min {
					return app.UsageErrf("--size %d is smaller than the %d GB image %s needs", size, min, src.image.Name)
				}
				if size == 0 {
					body.SizeGb = min
				}
				body.SourceImage = src.image.Path
				what = "image " + src.image.Name
			case src.snapshot != nil:
				min := src.snapshot.DiskSizeGb
				if size > 0 && size < min {
					return app.UsageErrf("--size %d is smaller than snapshot %s (%d GB): a disk from it is at least %d GB", size, src.snapshot.Name, min, min)
				}
				if size == 0 {
					body.SizeGb = min
				}
				if st := src.snapshot.Status; st != snapshotReady {
					return fmt.Errorf("snapshot %s is %s: a disk is restored from a READY snapshot", src.snapshot.Name, st)
				}
				body.SourceSnapshot = resourceKey(src.snapshot.SelfLink)
				if body.SourceSnapshot == "" {
					body.SourceSnapshot = "projects/" + c.project + "/global/snapshots/" + src.snapshot.Name
				}
				what = "snapshot " + src.snapshot.Name
			}
			desc := fmt.Sprintf("%dGB %s, %s", body.SizeGb, typ, what)
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "disk/" + name, Action: platform.Created, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
				wctx, cancel, conv := deadline(ctx, timeout, "disk/"+name, "created")
				defer cancel()
				if err := c.insertDisk(wctx, zone, body, wait); err != nil {
					return platform.Change{}, conv(err)
				}
				if !wait {
					rt.Infof("disk %s is being created in %s", name, zone)
					return platform.Change{Detail: desc + " (being created)"}, nil
				}
				return platform.Change{Detail: desc}, nil
			}})
			return rt.Ensure(ctx, "gcp.compute.disk.create", c.at(zone), &plan)
		},
	}
	f := cmd.Flags()
	f.StringVar(&zone, "zone", "", "zone of the disk")
	f.StringVar(&osName, "os", "", "system of the image: "+strings.Join(listedOS(), "|"))
	f.StringVar(&osVersion, "os-version", "", "release of --os, such as 12 or 22.04 (default: the latest)")
	f.StringVar(&image, "image", "", "image to use instead of --os: projects/<p>/global/images/<name> or .../family/<family>")
	f.StringVar(&snapshot, "from-snapshot", "", "restore this snapshot of the project, <name>")
	f.StringVar(&arch, "arch", "x86_64", "architecture of the --os image: x86_64|arm64 (that of the instance it is for)")
	f.Int64Var(&size, "size", 0, "size in GB (default: what the image or snapshot needs)")
	app.FlagValue(f, "size", "GB")
	f.StringVar(&typ, "type", "pd-balanced", "disk type: "+strings.Join(diskTypes, "|"))
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// diskFree checks that zone of the project of c holds no disk called
// name.
func diskFree(ctx context.Context, c *client, zone, name string) error {
	d, err := c.disk(ctx, zone, name)
	if err == nil {
		return fmt.Errorf("disk %s already exists in %s (%dGB %s): use `polyctl gcp compute disk get %s`, or choose another name",
			name, c.at(zone), d.SizeGb, lastSegment(d.Type), name)
	}
	if absent(err) {
		return nil
	}
	return err
}

// pickDiskSource asks what a new disk holds on a terminal: the latest
// image of a system, a READY snapshot of the project (newest first), or
// nothing, with the size asked for.
func pickDiskSource(ctx context.Context, rt *app.Runtime, c *client, zone, arch string) (diskSource, int64, error) {
	snaps, err := c.listSnapshots(ctx, "")
	if err != nil {
		return diskSource{}, 0, err
	}
	sort.Slice(snaps, func(i, j int) bool {
		return parseAPITime(snaps[i].CreationTimestamp).After(parseAPITime(snaps[j].CreationTimestamp))
	})
	var opts []prompt.Option
	for _, name := range listedOS() {
		opts = append(opts, prompt.Option{Label: prompt.Cells("image", name+" (the latest)"), Value: "os:" + name})
	}
	for _, s := range snaps {
		if s.Status == snapshotReady {
			opts = append(opts, prompt.Option{Label: prompt.Cells("snapshot", s.Name, fmt.Sprintf("%dGB", s.DiskSizeGb), "of "+lastSegment(s.SourceDisk), s.CreationTimestamp),
				Value: "snapshot:" + s.Name})
		}
	}
	const sizeValue = "size:"
	v, err := rt.Choose(app.Choice{Title: "Content of the disk", Options: opts, Arg: "--os, --image, --from-snapshot or --size",
		CreateLabel: "Empty disk (enter its size)...", CreateAsks: true, Create: func() (string, error) {
			v, err := rt.AskInput("--size", "Size of the empty disk in GB", "", func(s string) error {
				n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
				if err != nil || n <= 0 || n > 65536 {
					return fmt.Errorf("a whole number of GB from 1 to 65536 is required")
				}
				return nil
			})
			return sizeValue + strings.TrimSpace(v), err
		}})
	if err != nil {
		return diskSource{}, 0, err
	}
	switch kind, value, _ := strings.Cut(v, ":"); kind {
	case "os":
		img, err := c.resolveImage(ctx, value, "", arch, "", zone)
		if err != nil {
			return diskSource{}, 0, err
		}
		return diskSource{image: &img}, 0, nil
	case "snapshot":
		for _, s := range snaps {
			if s.Name == value {
				return diskSource{snapshot: s}, 0, nil
			}
		}
	case "size":
		n, _ := strconv.ParseInt(value, 10, 64)
		return diskSource{}, n, nil
	}
	return diskSource{}, 0, fmt.Errorf("unexpected choice %q", v)
}

func diskUpdateCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var autoDelete bool
	cmd := &cobra.Command{
		Use:   "update <disk>",
		Short: "Say whether an attached disk is deleted with its instance",
		Long: help(docDisks,
			`Say whether an attached disk is deleted together with its instance. The
disk stays attached and in use: nothing is detached or restarted.`,
			`--auto-delete deletes the disk with the instance;
--auto-delete=false keeps it when the instance is deleted.`,
			diskArgHelp,
			`The setting belongs to the attachment. A disk that no instance uses has
none: --auto-delete=false is then unchanged, and "instance attach-disk"
sets it when it attaches the disk.`,
			`On a terminal:
  Without --auto-delete, you choose on or off; the current value is
  marked. You confirm the change.`,
			`In scripts:
  --auto-delete or --auto-delete=false is required, and --yes for a
  change (exit code 2 without them).`),
		Example: `  # keep the data disk when its instance is deleted
  polyctl gcp compute disk update app-prod-data --auto-delete=false

  # in a script: without the question
  polyctl gcp compute disk update app-prod-data --auto-delete=false --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			given := cmd.Flags().Changed("auto-delete")
			if !given && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --auto-delete or --auto-delete=false")
			}
			l, err := diskArg(ctx, rt, args, zone, "attached disk", func(d *compute.Disk) bool { return !detachedDisk(d) })
			if err != nil {
				return err
			}
			held, err := l.holders(ctx)
			if err != nil {
				return err
			}
			if len(held) == 0 {
				if given && !autoDelete {
					return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: []platform.Change{
						{Resource: l.resource(), Action: platform.Unchanged, ID: l.name(), Detail: "attached to no instance"}}})
				}
				return fmt.Errorf("disk %s is attached to no instance, so there is none to delete it with: attach it with `polyctl gcp compute instance attach-disk <instance> %s --auto-delete`", l.label(), l.name())
			}
			rt.Infof("disk %s, %s %s", l.name(), l.sizeType(), l.target().Via())
			for _, h := range held {
				rt.Infof("  attached to %s as %s", h.instance, attachmentWithAutoDelete(h.ad))
			}
			if !given {
				var cur *bool
				if !slices.ContainsFunc(held, func(h diskHolder) bool { return h.ad.AutoDelete != held[0].ad.AutoDelete }) {
					cur = &held[0].ad.AutoDelete
				}
				v, err := rt.PickOnOff("Delete disk "+l.name()+" together with "+holderNames(held), cur)
				if err != nil {
					return err
				}
				autoDelete = v == "on"
			}
			var changes []platform.Change
			var todo []diskHolder
			for _, h := range held {
				ch := platform.Change{Resource: l.resource(), Action: platform.Unchanged, ID: l.name(), Detail: fmt.Sprintf("auto-delete %s on instance %s", yesNo(autoDelete), h.instance)}
				if h.ad.AutoDelete != autoDelete {
					ch.Action, ch.Detail = platform.Updated, fmt.Sprintf("auto-delete %s -> %s on instance %s", yesNo(h.ad.AutoDelete), yesNo(autoDelete), h.instance)
					todo = append(todo, h)
				}
				changes = append(changes, ch)
			}
			if len(todo) == 0 {
				return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: changes})
			}
			if done, err := rt.WouldWrite(l.target(), changes...); done || err != nil {
				return err
			}
			question := fmt.Sprintf("Keep disk %s when %s is deleted?", l.label(), holderNames(todo))
			if autoDelete {
				question = fmt.Sprintf("Delete disk %s, with its data, once %s is deleted?", l.label(), holderNames(todo))
			}
			ok, err := rt.Confirm(ctx, question, false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("disk %s was not changed", l.name())
			}
			for _, h := range todo {
				err := h.still(ctx, l.disk)
				if err == nil {
					err = h.c.setDiskAutoDelete(ctx, h.zone, h.instance, h.ad.DeviceName, autoDelete)
				}
				if err != nil {
					return fmt.Errorf("auto-delete of disk %s on instance %s: %w", l.name(), h.instance, err)
				}
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: changes})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", diskZoneFlag)
	cmd.Flags().BoolVar(&autoDelete, "auto-delete", false, "delete the disk with its instance; --auto-delete=false keeps it")
	return cmd
}

func diskDeleteCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <disk>",
		Short: "Delete a persistent disk",
		Long: help(docDisks,
			`Delete a persistent disk. This cannot be undone; the snapshots of the
disk are kept.`,
			diskArgHelp,
			confirmHelp(`  The disk is shown with its newest snapshot, or with a warning that it
  has none, and you confirm the deletion.`),
			`A disk that is attached to an instance is not deleted: detach it first
with "instance detach-disk".`),
		Example: `  polyctl gcp compute disk delete app-prod-disk

  # in a script: without the question
  polyctl gcp compute disk delete app-prod-disk --yes

  # show what would be deleted, and delete nothing
  polyctl gcp compute disk delete app-prod-disk --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			// An attached disk cannot be deleted: a terminal offers the
			// detached ones.
			l, err := diskArg(ctx, rt, args, zone, "detached disk", detachedDisk)
			if err != nil {
				return err
			}
			target := l.target()
			if l.attached() {
				users := diskFromAPI(l.disk).Users
				return fmt.Errorf("disk %s is attached to instance %s: detach it first (`polyctl gcp compute instance detach-disk %s %s`)",
					l.label(), strings.Join(users, ", "), users[0], l.name())
			}
			if l.disk.Status == "DELETING" {
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource(), Action: platform.Unchanged, ID: l.name(), Detail: "being deleted already"}}})
			}
			snaps, serr := l.c.listSnapshots(ctx, l.disk.SelfLink)
			v := diskFromAPI(l.disk)
			rt.Infof("disk %s %s", l.name(), target.Via())
			rt.Infof("  size          %s", l.sizeType())
			rt.Infof("  status        %s", l.disk.Status)
			rt.Infof("  system        %s", orNone(v.System))
			rt.Infof("  source image  %s", orNone(v.SourceImage))
			switch newest := newestReady(snaps); {
			case serr != nil:
				rt.Infof("  warning: cannot list the snapshots of the disk: %v", serr)
			case newest != nil:
				rt.Infof("  newest snapshot %s (%s)", newest.Name, newest.CreationTimestamp)
			default:
				rt.Infof("  WARNING: the disk has no snapshot: its data is gone for good once it is deleted")
			}
			rt.Infof("This cannot be undone! To keep the data, take a snapshot first: polyctl gcp compute snapshot create --disk %s", l.name())
			ch := platform.Change{Resource: l.resource(), Action: platform.Deleted, ID: l.name(), Detail: l.sizeType()}
			if done, err := rt.WouldWrite(target, ch); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete disk %s?", l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("disk %s was not deleted", l.name())
			}
			wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "deleted")
			defer cancel()
			if err := l.c.deleteDisk(wctx, l.zone, l.name(), wait); err != nil {
				return conv(err)
			}
			if !wait {
				rt.Infof("disk %s is being deleted", l.name())
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch}})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", diskZoneFlag)
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}
