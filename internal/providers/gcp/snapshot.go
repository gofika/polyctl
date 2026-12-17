package gcp

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"
)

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

// insertSnapshot takes a snapshot; it waits for the operation, which ends
// once the snapshot is taken (it may still be UPLOADING then).
func (c *client) insertSnapshot(ctx context.Context, s *compute.Snapshot) error {
	op, err := c.compute.Snapshots.Insert(c.project, s).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitGlobalOp(ctx, op)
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
