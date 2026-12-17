package gcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// snapshotWaitTimeout bounds the wait of snapshot create --wait: a large
// disk takes long.
const snapshotWaitTimeout = 30 * time.Minute

// Snapshot statuses, as the Compute Engine API writes them.
const (
	snapshotReady    = "READY"
	snapshotCreating = "CREATING"
	snapshotUpload   = "UPLOADING"
	snapshotFailed   = "FAILED"
	snapshotDeleting = "DELETING"
)

// snapshotView is the output shape of a snapshot.
type snapshotView struct {
	Name    string `json:"name" yaml:"name"`
	ID      string `json:"id" yaml:"id"`
	Profile string `json:"profile" yaml:"profile"`
	Project string `json:"project" yaml:"project"`
	// Disk is the name of the disk it was taken of, DiskZone its zone.
	Disk     string `json:"disk" yaml:"disk"`
	DiskZone string `json:"disk_zone,omitempty" yaml:"disk_zone,omitempty"`
	// DiskSizeGB is the size of that disk; StorageBytes what the snapshot
	// stores (and is billed for).
	DiskSizeGB        int64             `json:"disk_size_gb" yaml:"disk_size_gb"`
	StorageBytes      int64             `json:"storage_bytes" yaml:"storage_bytes"`
	Status            string            `json:"status" yaml:"status"`
	StorageLocations  []string          `json:"storage_locations" yaml:"storage_locations"`
	System            string            `json:"system" yaml:"system"`
	Licenses          []string          `json:"licenses" yaml:"licenses"`
	Labels            map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	CreationTimestamp string            `json:"creation_timestamp,omitempty" yaml:"creation_timestamp,omitempty"`
}

// snapshotFromAPI flattens a snapshot; Profile and Project are the
// caller's.
func snapshotFromAPI(s *compute.Snapshot) snapshotView {
	v := snapshotView{Name: s.Name, ID: strconv.FormatUint(s.Id, 10), Disk: lastSegment(s.SourceDisk), DiskSizeGB: s.DiskSizeGb,
		StorageBytes: s.StorageBytes, Status: s.Status, StorageLocations: []string{}, System: diskSystem(s.Licenses, s.GuestOsFeatures, ""),
		Licenses: []string{}, Labels: s.Labels, CreationTimestamp: s.CreationTimestamp}
	if project, zone, _ := diskPathParts(s.SourceDisk); project != "" {
		v.DiskZone = zone
	}
	v.StorageLocations = append(v.StorageLocations, s.StorageLocations...)
	for _, l := range s.Licenses {
		v.Licenses = append(v.Licenses, lastSegment(l))
	}
	return v
}

// diskPathParts splits the URL of a zonal disk into its project, zone and
// name ("" when it is not one).
func diskPathParts(u string) (project, zone, name string) { return splitZonal(u, "disks") }

// splitZonal splits the URL of a zonal resource,
// projects/<p>/zones/<z>/<kind>/<name>, into its parts ("" when it is not
// one of kind).
func splitZonal(u, kind string) (project, zone, name string) {
	parts := strings.Split(resourceKey(u), "/")
	if len(parts) == 6 && parts[0] == "projects" && parts[2] == "zones" && parts[4] == kind {
		return parts[1], parts[3], parts[5]
	}
	return "", "", ""
}

// parseAPITime reads a timestamp of the API (RFC 3339); a malformed one is
// the zero time.
func parseAPITime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// listSnapshots lists the snapshots of the project; disk keeps those of
// the disk with that URL path ("": all).
func (c *client) listSnapshots(ctx context.Context, disk string) ([]*compute.Snapshot, error) {
	var out []*compute.Snapshot
	err := c.compute.Snapshots.List(c.project).Pages(ctx, func(l *compute.SnapshotList) error {
		for _, s := range l.Items {
			if disk == "" || resourceKey(s.SourceDisk) == resourceKey(disk) {
				out = append(out, s)
			}
		}
		return nil
	})
	if err != nil {
		return nil, computeErr(err)
	}
	return out, nil
}

// newestReady is the newest READY snapshot of snaps, nil when there is
// none.
func newestReady(snaps []*compute.Snapshot) *compute.Snapshot {
	var ready []*compute.Snapshot
	for _, s := range snaps {
		if s.Status == snapshotReady {
			ready = append(ready, s)
		}
	}
	if len(ready) == 0 {
		return nil
	}
	sort.Slice(ready, func(i, j int) bool {
		return parseAPITime(ready[i].CreationTimestamp).After(parseAPITime(ready[j].CreationTimestamp))
	})
	return ready[0]
}

// snapshot reads a snapshot of the project.
func (c *client) snapshot(ctx context.Context, name string) (*compute.Snapshot, error) {
	s, err := c.compute.Snapshots.Get(c.project, name).Context(ctx).Do()
	if err != nil {
		return nil, computeErr(err)
	}
	return s, nil
}

// takeSnapshot takes a snapshot called name of a disk of the project.
// Without wait it returns once the snapshot is requested; with wait it
// waits until the snapshot is READY, which timeout bounds as a whole (the
// operation, then the status). It returns the snapshot as last read.
func (c *client) takeSnapshot(ctx context.Context, zone, disk, name, description string, wait bool, timeout time.Duration) (*compute.Snapshot, error) {
	body := &compute.Snapshot{Name: name, SourceDisk: c.diskURL(zone, disk), Description: description}
	op, err := c.compute.Snapshots.Insert(c.project, body).Context(ctx).Do()
	if err != nil {
		return nil, computeErr(err)
	}
	if !wait {
		if err := opError(op); err != nil {
			return nil, err
		}
		return &compute.Snapshot{Name: name, Status: snapshotCreating}, nil
	}
	wctx, cancel, conv := deadline(ctx, timeout, "snapshot/"+name, snapshotReady)
	defer cancel()
	if err := c.waitGlobalOp(wctx, op); err != nil {
		return nil, conv(err)
	}
	s, err := c.waitSnapshot(wctx, name, timeout)
	return s, conv(err)
}

// waitSnapshot waits until a snapshot is READY; FAILED ends the wait.
func (c *client) waitSnapshot(ctx context.Context, name string, timeout time.Duration) (*compute.Snapshot, error) {
	var last *compute.Snapshot
	err := platform.WaitUntil(ctx, platform.WaitOptions{
		Resource: "snapshot/" + name, Want: snapshotReady, Timeout: timeout, Interval: instancePollInterval, Clock: instanceClock,
	}, func(ctx context.Context) (platform.WaitState, string, error) {
		s, err := c.snapshot(ctx, name)
		if err != nil {
			return platform.KeepWaiting, "", err
		}
		last = s
		switch s.Status {
		case snapshotReady:
			return platform.WaitDone, s.Status, nil
		case snapshotFailed, snapshotDeleting:
			return platform.WaitFailed, s.Status, nil
		}
		return platform.KeepWaiting, s.Status, nil
	})
	return last, err
}

// deleteSnapshot deletes a snapshot; with wait it waits for the operation.
func (c *client) deleteSnapshot(ctx context.Context, name string, wait bool) error {
	op, err := c.compute.Snapshots.Delete(c.project, name).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	if !wait {
		return opError(op)
	}
	return c.waitGlobalOp(ctx, op)
}

// snapshotName is the default name of a snapshot of disk: the name of the
// disk and the UTC time, data-1-20261218-030405, the name of the disk cut
// so that the whole fits in 63 characters. A name in taken gets -2, -3, ...
// after the time: two long disk names may be cut alike.
func snapshotName(disk string, taken ...string) string {
	stamp := "-" + instanceClock.Now().UTC().Format("20060102-150405")
	name := withSuffix(disk, stamp)
	for n := 2; slices.Contains(taken, name); n++ {
		name = withSuffix(disk, stamp+"-"+strconv.Itoa(n))
	}
	return name
}

// withSuffix is name followed by suffix, name cut (and the "-" it then
// ends with dropped) so that the whole fits in the 63 characters of a
// resource name.
func withSuffix(name, suffix string) string {
	if limit := 63 - len(suffix); len(name) > limit {
		name = strings.TrimRight(name[:limit], "-")
	}
	return name + suffix
}

// storedSize writes the bytes a snapshot stores: 512MB, 3.2GB; "" for 0.
func storedSize(n int64) string {
	switch {
	case n <= 0:
		return ""
	case n < 1<<30:
		return fmt.Sprintf("%dMB", (n+1<<20-1)>>20)
	}
	return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + "GB"
}

// ------------------------------------------------------------ lookup

// locatedSnapshot is a snapshot found for a command, with the client of
// the project that holds it.
type locatedSnapshot struct {
	c       *client
	profile string
	snap    *compute.Snapshot
}

func (l *locatedSnapshot) name() string            { return l.snap.Name }
func (l *locatedSnapshot) resource() string        { return "snapshot/" + l.snap.Name }
func (l *locatedSnapshot) target() platform.Target { return l.c.at("") }
func (l *locatedSnapshot) label() string           { return fmt.Sprintf("%s (%s)", l.snap.Name, l.target()) }

// view is the output shape of the snapshot.
func (l *locatedSnapshot) view() snapshotView {
	v := snapshotFromAPI(l.snap)
	v.Profile, v.Project = l.profile, l.c.project
	return v
}

// snapshotLabel is the label of a snapshot in a list to choose from:
// "lua-work-boot-1  120GB  READY  of lua-work-boot  2026-12-01T...  project
// p1  gcp/lab".
func snapshotLabel(l locatedSnapshot) string {
	v := snapshotFromAPI(l.snap)
	return prompt.Cells(v.Name, fmt.Sprintf("%dGB", v.DiskSizeGB), v.Status, "of "+dash(v.Disk), v.CreationTimestamp,
		"project "+l.c.project, "gcp/"+l.profile)
}

// snapshotsNamed finds the snapshots called name (every one for "") in
// every enabled project of every selected GCP account that keep accepts
// (nil: all), newest first. searched names the scopes read.
func snapshotsNamed(ctx context.Context, rt *app.Runtime, name string, keep func(*compute.Snapshot) bool) ([]locatedSnapshot, []string, error) {
	hits, searched, missed, err := walkScopes(ctx, rt, "snapshots", func(ctx context.Context, c *client, sc scope) ([]locatedSnapshot, error) {
		var snaps []*compute.Snapshot
		if name != "" {
			s, err := c.snapshot(ctx, name)
			if errors.Is(err, platform.ErrNotFound) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			snaps = []*compute.Snapshot{s}
		} else {
			var err error
			if snaps, err = c.listSnapshots(ctx, ""); err != nil {
				return nil, err
			}
		}
		var out []locatedSnapshot
		for _, s := range snaps {
			if keep == nil || keep(s) {
				out = append(out, locatedSnapshot{c: c, profile: sc.profile, snap: s})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if ta, tb := parseAPITime(a.snap.CreationTimestamp), parseAPITime(b.snap.CreationTimestamp); !ta.Equal(tb) {
			return ta.After(tb)
		}
		if a.c.project != b.c.project {
			return a.c.project < b.c.project
		}
		return a.snap.Name < b.snap.Name
	})
	if len(hits) == 0 && missed != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every snapshot: %w", missed)
		}
		return nil, nil, fmt.Errorf("cannot tell where snapshot %q is: %w", name, missed)
	}
	return hits, searched, nil
}

// locateSnapshot finds the snapshot called name: one is the answer,
// several (in several projects) are a pick on a terminal and exit code 5
// in scripts, none is exit code 4.
func locateSnapshot(ctx context.Context, rt *app.Runtime, name string) (*locatedSnapshot, error) {
	if err := checkComputeName(name, "<snapshot>"); err != nil {
		return nil, err
	}
	hits, searched, err := snapshotsNamed(ctx, rt, name, nil)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("%w: snapshot %q in %s", platform.ErrNotFound, name, strings.Join(searched, "; "))
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, id: strconv.FormatUint(h.snap.Id, 10),
			detail: fmt.Sprintf("of %s, %s", dash(lastSegment(h.snap.SourceDisk)), h.snap.CreationTimestamp)})
	}
	h, err := app.OneOf(rt, ambiguous("snapshot", name, cands, "", ""), hits, snapshotLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}
