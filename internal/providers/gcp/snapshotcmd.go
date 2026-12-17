package gcp

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newSnapshotCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Take, list and delete snapshots of persistent disks",
		Long: help(docSnapshots,
			`Manage the snapshots of your persistent disks: copies of a disk as it
was at one moment, kept in the project of the disk. Make a disk of one
with "disk create --from-snapshot".`,
			`Start here:
  polyctl gcp compute snapshot list                  list the snapshots
  polyctl gcp compute snapshot create --disk <disk>  snapshot a disk`),
	}
	cmd.AddCommand(snapshotListCmd(rt), snapshotCreateCmd(rt), snapshotDeleteCmd(rt))
	return cmd
}

func snapshotListCmd(rt *app.Runtime) *cobra.Command {
	var disk, zone string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the snapshots of the enabled projects, newest first",
		Long: help(docSnapshots,
			`List the snapshots of every enabled project, newest first, with the
disk each one is of, its size and its status.`,
			`--disk keeps the snapshots of the disks of that name, a deleted disk
included; --zone keeps those of the disks of that zone.`,
			readLiveHelp),
		Example: `  polyctl gcp compute snapshot list

  # the snapshots of one disk, as JSON
  polyctl gcp compute snapshot list --disk lua-work-boot -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if disk != "" {
				if err := checkComputeName(disk, "--disk"); err != nil {
					return err
				}
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			rows, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]snapshotView, error) {
				snaps, err := pc.listSnapshots(ctx, "")
				if err != nil {
					return nil, err
				}
				var out []snapshotView
				for _, s := range snaps {
					v := snapshotFromAPI(s)
					if disk != "" && v.Disk != disk || zone != "" && v.DiskZone != zone {
						continue
					}
					v.Profile, v.Project = profile, pc.project
					out = append(out, v)
				}
				return out, nil
			})
			if err != nil {
				return err
			}
			if rows == nil {
				rows = []snapshotView{}
			}
			sort.SliceStable(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if ta, tb := parseAPITime(a.CreationTimestamp), parseAPITime(b.CreationTimestamp); !ta.Equal(tb) {
					return ta.After(tb)
				}
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				return a.Name < b.Name
			})
			title, said := c.listTitle(ctx, output.CountOrNo(len(rows), "snapshot", "snapshots", "snapshots"), profile)
			if disk != "" {
				title += ", disk " + disk
			}
			if zone != "" {
				title += ", zone " + zone
			}
			return rt.RenderTitled(title, rows, func() output.Grid { return snapshotGrid(rows, said) })
		}),
	}
	cmd.Flags().StringVar(&disk, "disk", "", "only the snapshots of the disks of this name, <disk>")
	cmd.Flags().StringVar(&zone, "zone", "", "only the snapshots of the disks of this zone")
	return cmd
}

// snapshotGrid is the table of snapshot list.
func snapshotGrid(rows []snapshotView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, "DISK", "SIZE", "STORED", "STATUS", "SYSTEM", "CREATED", "LOCATION"},
		Empty: "no snapshots", Context: []string{headerProject}, Said: said, Optional: []string{"STORED", "SYSTEM", "LOCATION"}}
	for _, v := range rows {
		g.Rows = append(g.Rows, []string{v.Name, v.Project, dash(v.Disk), strconv.FormatInt(v.DiskSizeGB, 10) + "GB", dash(storedSize(v.StorageBytes)),
			v.Status, dash(v.System), dash(v.CreationTimestamp), dash(strings.Join(v.StorageLocations, ","))})
	}
	return g
}

func snapshotCreateCmd(rt *app.Runtime) *cobra.Command {
	var disk, zone, description string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create [<snapshot>] --disk <disk>",
		Short: "Take a snapshot of a persistent disk",
		Long: help(docSnapshots,
			`Take a snapshot of a persistent disk: a copy of the disk as it is now,
kept in the project of the disk. Without <snapshot> it is named after
the disk and the UTC time, such as data-1-20261218-030405.`,
			`--disk is the name of the disk; polyctl finds its account, project and
zone itself, and --zone pins the zone. On a terminal, leave it out to
choose the disk from a list.`,
			`A snapshot of a disk in use holds what is on the disk at that moment.
For a clean copy, stop the instance first.`,
			`--wait waits until the snapshot is READY, which takes long for a large
disk.`),
		Example: `  polyctl gcp compute snapshot create --disk lua-work-boot

  # name it, and wait until it is READY
  polyctl gcp compute snapshot create lua-work-win --disk lua-work-boot --wait`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(app.Arg(args, 0))
			if name != "" {
				if err := checkComputeName(name, "<snapshot>"); err != nil {
					return err
				}
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			var diskArgs []string
			switch {
			case disk != "":
				diskArgs = []string{disk}
			case !rt.Interactive():
				return app.UsageErrf("--disk is required")
			}
			l, err := diskArg(ctx, rt, diskArgs, zone, "disk", nil)
			if err != nil {
				return err
			}
			if name == "" {
				name = snapshotName(l.name())
			}
			if err := snapshotFree(ctx, l.c, name); err != nil {
				return err
			}
			for _, in := range l.c.attachedInstances(ctx, l.disk) {
				if in.Status == statusRunning {
					rt.Infof("note: disk %s is in use by running instance %s: the snapshot holds what is on the disk at this moment; stop the instance first for a clean copy",
						l.name(), in.Name)
				}
			}
			target := l.c.at("")
			detail := fmt.Sprintf("of disk %s (%s, %s)", l.name(), l.zone, l.sizeType())
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "snapshot/" + name, Action: platform.Created, ID: name, Desc: detail, Apply: func(ctx context.Context) (platform.Change, error) {
				s, err := l.c.takeSnapshot(ctx, l.zone, l.name(), name, description, wait, timeout)
				if err != nil {
					return platform.Change{}, err
				}
				if !wait {
					rt.Infof("snapshot %s of disk %s is being taken; `polyctl gcp compute snapshot list --disk %s` shows its status", name, l.name(), l.name())
				}
				return platform.Change{Detail: detail + "; " + s.Status}, nil
			}})
			return rt.Ensure(ctx, "gcp.compute.snapshot.create", target, &plan)
		},
	}
	f := cmd.Flags()
	f.StringVar(&disk, "disk", "", "disk to snapshot, <disk>")
	f.StringVar(&zone, "zone", "", diskZoneFlag)
	f.StringVar(&description, "description", "", "description of the snapshot")
	app.AddWaitFlags(cmd, &wf, false, snapshotWaitTimeout)
	return cmd
}

// snapshotFree checks that the project of c holds no snapshot called name.
func snapshotFree(ctx context.Context, c *client, name string) error {
	s, err := c.snapshot(ctx, name)
	if err == nil {
		return fmt.Errorf("snapshot %s already exists in %s (of disk %s, %s): choose another name", name, c.at(""), dash(lastSegment(s.SourceDisk)), s.CreationTimestamp)
	}
	if errors.Is(err, platform.ErrNotFound) {
		return nil
	}
	return err
}

func snapshotDeleteCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <snapshot>",
		Short: "Delete a snapshot",
		Long: help(docSnapshots,
			`Delete a snapshot. This cannot be undone; disks made from it are kept.`,
			`<snapshot> is the name of the snapshot; polyctl finds its account and
project itself. On a terminal, leave it out to choose the snapshot from
a list.`,
			confirmHelp(`  The snapshot is shown with the disk it is of, and you confirm the
  deletion.`)),
		Example: `  polyctl gcp compute snapshot delete lua-work-boot-20261218-030405

  # in a script: without the question
  polyctl gcp compute snapshot delete lua-work-boot-20261218-030405 --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			l, err := snapshotArg(ctx, rt, args, "snapshot")
			if err != nil {
				return err
			}
			target := l.target()
			if l.snap.Status == snapshotDeleting {
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource(), Action: platform.Unchanged, ID: l.name(), Detail: "being deleted already"}}})
			}
			v := l.view()
			rt.Infof("snapshot %s %s", l.name(), target.Via())
			rt.Infof("  of disk   %s", orNone(v.Disk))
			rt.Infof("  size      %dGB disk, stores %s", v.DiskSizeGB, orNone(storedSize(v.StorageBytes)))
			rt.Infof("  status    %s", v.Status)
			rt.Infof("  created   %s", orNone(v.CreationTimestamp))
			if project, zone, disk := diskPathParts(l.snap.SourceDisk); disk != "" {
				if _, err := l.c.inProject(project).disk(ctx, zone, disk); errors.Is(err, platform.ErrNotFound) {
					rt.Infof("  WARNING: disk %s no longer exists: this snapshot may be the last copy of its data", disk)
				}
			}
			rt.Infof("This cannot be undone!")
			ch := platform.Change{Resource: l.resource(), Action: platform.Deleted, ID: l.name(), Detail: "of disk " + orNone(v.Disk)}
			if done, err := rt.WouldWrite(target, ch); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete snapshot %s?", l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; snapshot %s was not deleted", platform.ErrNothingToDo, l.name())
			}
			wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "deleted")
			defer cancel()
			if err := l.c.deleteSnapshot(wctx, l.name(), wait); err != nil {
				return conv(err)
			}
			if !wait {
				rt.Infof("snapshot %s is being deleted", l.name())
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch}})
		},
	}
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// snapshotArg finds the snapshot of a command: <snapshot> through
// locateSnapshot, or, without it on a terminal, a pick of every snapshot
// (what names them when there is none).
func snapshotArg(ctx context.Context, rt *app.Runtime, args []string, what string) (*locatedSnapshot, error) {
	if len(args) > 0 {
		return locateSnapshot(ctx, rt, strings.TrimSpace(args[0]))
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<snapshot> is required")
	}
	hits, _, err := snapshotsNamed(ctx, rt, "", nil)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: "Snapshot", Arg: "<snapshot>", What: what}, hits, snapshotLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}
