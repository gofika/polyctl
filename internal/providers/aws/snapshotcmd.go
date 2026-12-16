package aws

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func snapshotCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "List and create snapshots of EBS volumes",
		Long: help(docVolumes,
			`List and create EBS snapshots: copies of your volumes as they were at
one moment. Only the snapshots your account owns are listed, and they
are read from AWS each time.`,
			`Start here:
  polyctl aws ec2 snapshot list                  list your snapshots
  polyctl aws ec2 snapshot create <vol-id|name>  snapshot a volume`),
	}
	cmd.AddCommand(snapshotListCmd(rt), snapshotCreateCmd(rt))
	return cmd
}

func snapshotListGrid(rows []snapshotInfo) output.Grid {
	g := output.Grid{Headers: []string{"ID", "VOLUME", "SIZE", "STATE", "PROGRESS", "STARTED", "DESCRIPTION", "NAME"}, Empty: "no snapshots",
		Optional: []string{"VOLUME", "PROGRESS", "STARTED", "DESCRIPTION", "NAME"}}
	for _, r := range rows {
		g.Rows = append(g.Rows, []string{r.ID, dashIfEmpty(r.VolumeID), strconv.Itoa(int(r.Size)), r.State, dashIfEmpty(r.Progress),
			dashIfEmpty(r.StartTime), dashIfEmpty(r.Description), dashIfEmpty(r.Name)})
	}
	return g
}

func snapshotListCmd(rt *app.Runtime) *cobra.Command {
	var volume, state, name, region string
	var latest bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your EBS snapshots, newest first",
		Long: help(docVolumes,
			`List the EBS snapshots your account owns in your default region, or in
--region, newest first.`,
			`Filters:
  --volume  the snapshots of that volume, by id or Name tag; the id of
            a deleted volume works too
  --state   completed, pending or error
  --name    Name tags that match the value; * and ? are wildcards
  --latest  only the newest completed snapshot`),
		Example: `  polyctl aws ec2 snapshot list

  # the newest completed snapshot of a volume, as JSON
  polyctl aws ec2 snapshot list --volume vol-0222 --latest -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunEUnless(rt, platform.AWS, func() bool { return volume != "" }, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if state != "" && !slices.Contains(snapshotStates, state) {
				return app.UsageErrf("--state %q: expected one of %s", state, strings.Join(snapshotStates, ", "))
			}
			if name != "" {
				if _, err := path.Match(name, ""); err != nil {
					return app.UsageErrf("--name %q: malformed pattern", name)
				}
			}
			if region != "" && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1", region)
			}
			if rt.Flags.Offline {
				return fmt.Errorf("%w: snapshots are not cached in the inventory", app.ErrOffline)
			}
			f := snapshotFilters{State: state, Name: name}
			var c *client
			var profile string
			if volume != "" {
				l, err := resolveVolume(ctx, rt, volume, region)
				var gone *volumeGoneError
				switch {
				case err == nil:
					l.store(ctx, rt)
					c, profile, region, f.VolumeID = l.c, l.profile, l.region, l.id()
				case isVolumeID(strings.TrimSpace(volume)) && errors.As(err, &gone):
					// The snapshots of a deleted volume outlive it: list them
					// where the inventory last saw the volume.
					sc, err := scopeOf(ctx, rt, gone.at.Profile, gone.at.Account)
					if err != nil {
						return err
					}
					c = sc.c
					profile, region, f.VolumeID = gone.at.Profile, gone.at.Region, gone.id
				case isVolumeID(strings.TrimSpace(volume)) && errors.Is(err, platform.ErrNotFound):
					// An id the inventory never knew (a volume deleted long
					// ago): filter by it in the selected profile's region.
					f.VolumeID = strings.TrimSpace(volume)
				default:
					return err
				}
				if profile != "" {
					// The rows are those of the volume's profile.
					rt.SettleProfile(platform.AWS, profile)
				}
			}
			// Without a volume, every enabled account of the login is
			// asked, each in its region (or --region).
			regionFlag := region
			if c == nil {
				var err error
				if profile, err = rt.ProfileFor(platform.AWS); err != nil {
					return err
				}
				if c, err = openProfile(ctx, rt, profile); err != nil {
					return err
				}
				region = c.regionOr(region)
			}
			var mu sync.Mutex
			regionOf := map[string]string{}
			snaps, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]ec2types.Snapshot, error) {
				r := region
				if c.multi() {
					r = ac.regionOr(regionFlag)
				}
				got, err := ac.listSnapshots(ctx, r, f)
				mu.Lock()
				defer mu.Unlock()
				for i := range got {
					if got[i].OwnerId == nil {
						got[i].OwnerId = awssdk.String(ac.ownerAccount(ctx))
					}
					regionOf[awssdk.ToString(got[i].SnapshotId)] = r
				}
				return got, err
			})
			if err != nil {
				return err
			}
			sortSnapshots(snaps)
			if latest {
				if s := latestCompleted(snaps); s != nil {
					snaps = []ec2types.Snapshot{*s}
				} else {
					snaps = nil
				}
			}
			view := viewOf(ctx, rt, profile, region)
			rows := []snapshotInfo{}
			accounts := []string{}
			for _, s := range snaps {
				r := snapshotFrom(regionOf[awssdk.ToString(s.SnapshotId)], s)
				r.Profile = profile
				rows = append(rows, r)
				accounts = append(accounts, awssdk.ToString(s.OwnerId))
			}
			where := listPlace(ctx, rt, c, profile, regionFlag, "", len(rows))
			title := app.ListTitle(output.CountOrNo(len(rows), "snapshot", "snapshots", noneOf("snapshots", volume != "" || state != "" || name != "")), where, false)
			return rt.RenderTitled(title, rows, func() output.Grid { return view.withAccounts(snapshotListGrid(rows), accounts) })
		}),
	}
	cmd.Flags().StringVar(&volume, "volume", "", "only the snapshots of this volume, <vol-id|name>")
	cmd.Flags().StringVar(&state, "state", "", "only snapshots in this state: "+strings.Join(snapshotStates, "|"))
	cmd.Flags().BoolVar(&latest, "latest", false, "only the newest completed snapshot")
	cmd.Flags().StringVar(&name, "name", "", "only snapshots whose Name tag matches this value (* and ? are wildcards)")
	cmd.Flags().StringVar(&region, "region", "", listRegionFlag)
	return cmd
}

// snapshotName is the default Name tag of a snapshot: the volume's name
// (or id) and the UTC time, 20260102T0304Z.
func snapshotName(v ec2types.Volume) string {
	base := volumeName(v)
	if base == "" {
		base = awssdk.ToString(v.VolumeId)
	}
	return base + "-" + instanceClock.Now().UTC().Format("20060102T1504Z")
}

func snapshotCreateCmd(rt *app.Runtime) *cobra.Command {
	var description, region string
	var tagArgs []string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <vol-id|name>",
		Short: "Take a snapshot of an EBS volume",
		Long: help(docVolumes,
			`Take a snapshot of an EBS volume. The snapshot is named after the volume
and the UTC time, such as data-1-20260102T0304Z; --tag Name=... names it
yourself.`,
			`A snapshot holds what is on the disk at that moment. For a clean copy,
stop the writes or unmount the file system first.`,
			volumeArgHelp,
			`AWS takes one snapshot of a volume at a time. --wait waits until the
snapshot is completed, which takes long for a large volume.`),
		Example: `  polyctl aws ec2 snapshot create data-1

  # before a risky change, and wait until the snapshot is completed
  polyctl aws ec2 snapshot create data-1 --description "before resize" --wait`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			region := region
			if len(args) == 0 {
				h, err := pickVolume(ctx, rt, region, "available or in-use EBS volume", volumeStatesIn(volAvailable, volInUse))
				if err != nil {
					return err
				}
				args, region = []string{h.v.ID}, ""
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			extra, err := parseVolumeTags(tagArgs)
			if err != nil {
				return err
			}
			l, err := resolveVolume(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			l.store(ctx, rt)
			tags, err := keyPairTags(rt, l.profile)
			if err != nil {
				return err
			}
			if tags == nil {
				tags = map[string]string{}
			}
			tags["Name"] = snapshotName(l.vol)
			for k, v := range extra {
				tags[k] = v
			}
			name := tags["Name"]
			target := l.target()
			rt.Infof("note: a snapshot is crash-consistent; stop the writes or unmount the file system first for an application-consistent copy")
			detail := "snapshot of " + l.id()
			ch := platform.Change{Resource: "snapshot/" + name, Action: platform.Created, ID: platform.Pending, Detail: detail}
			if done, err := rt.WouldWrite(target, ch); done || err != nil {
				return err
			}
			snap, err := l.c.createSnapshot(ctx, l.region, l.id(), description, tags)
			if err != nil {
				return err
			}
			id := awssdk.ToString(snap.SnapshotId)
			ch.ID = id
			if wait {
				rt.Infof("snapshot %s of volume %s started; waiting until it is completed...", id, l.id())
				if _, err := l.c.waitSnapshot(ctx, l.region, id, timeout); err != nil {
					return fmt.Errorf("snapshot %s of volume %s was started: %w", id, l.id(), err)
				}
				ch.Detail = detail + "; completed"
				rt.Infof("snapshot %s is completed", id)
			} else {
				ch.Detail = detail + "; " + string(snap.State)
				rt.Infof("snapshot %s of volume %s started; `polyctl aws ec2 snapshot list --volume %s` shows its progress", id, l.id(), l.id())
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch}})
		},
	}
	cmd.Flags().StringVar(&description, "description", "", "description of the snapshot")
	cmd.Flags().StringArrayVar(&tagArgs, "tag", nil, "extra tag key=value (repeatable); Name=... names the snapshot")
	app.FlagValue(cmd.Flags(), "tag", "key=value")
	cmd.Flags().StringVar(&region, "region", "", volumeRegionFlag)
	app.AddWaitFlags(cmd, &wf, false, snapshotWaitTimeout)
	return cmd
}
