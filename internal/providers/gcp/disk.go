package gcp

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Persistent disks and snapshots are read live: they are not kept in the
// inventory. Only zonal disks are covered; a regional disk (replicated in
// two zones) is left out of the lists and lookups.

// diskAttachment is an instance a disk is attached to, as the instance
// holds it.
type diskAttachment struct {
	Instance   string `json:"instance" yaml:"instance"`
	Boot       bool   `json:"boot" yaml:"boot"`
	AutoDelete bool   `json:"auto_delete" yaml:"auto_delete"`
	DeviceName string `json:"device_name" yaml:"device_name"`
	Mode       string `json:"mode" yaml:"mode"`
}

// diskView is the output shape of a persistent disk.
type diskView struct {
	Name    string `json:"name" yaml:"name"`
	ID      string `json:"id" yaml:"id"`
	Profile string `json:"profile" yaml:"profile"`
	Project string `json:"project" yaml:"project"`
	Zone    string `json:"zone" yaml:"zone"`
	SizeGB  int64  `json:"size_gb" yaml:"size_gb"`
	Type    string `json:"type" yaml:"type"`
	Status  string `json:"status" yaml:"status"`
	// System is the --os name of the system on the disk ("debian",
	// "windows"), "" when its licenses and image do not say.
	System string `json:"system" yaml:"system"`
	// SourceImage is projects/<p>/global/images/<name>; SourceSnapshot
	// the name of the snapshot the disk was made from.
	SourceImage     string            `json:"source_image,omitempty" yaml:"source_image,omitempty"`
	SourceSnapshot  string            `json:"source_snapshot,omitempty" yaml:"source_snapshot,omitempty"`
	Licenses        []string          `json:"licenses" yaml:"licenses"`
	Architecture    string            `json:"architecture,omitempty" yaml:"architecture,omitempty"`
	GuestOSFeatures []string          `json:"guest_os_features" yaml:"guest_os_features"`
	Labels          map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	// Users are the instances the disk is attached to; Attachments say how,
	// once their instances are read.
	Users       []string         `json:"users" yaml:"users"`
	Attachments []diskAttachment `json:"attachments" yaml:"attachments"`
	// SnapshotSchedules are the names of the snapshot schedules the disk
	// has: none means no snapshots of it are taken on a schedule.
	SnapshotSchedules   []string `json:"snapshot_schedules" yaml:"snapshot_schedules"`
	CreationTimestamp   string   `json:"creation_timestamp,omitempty" yaml:"creation_timestamp,omitempty"`
	LastAttachTimestamp string   `json:"last_attach_timestamp,omitempty" yaml:"last_attach_timestamp,omitempty"`
	LastDetachTimestamp string   `json:"last_detach_timestamp,omitempty" yaml:"last_detach_timestamp,omitempty"`
}

// diskFromAPI flattens a disk; Profile, Project and Attachments are the
// caller's.
func diskFromAPI(d *compute.Disk) diskView {
	v := diskView{Name: d.Name, ID: strconv.FormatUint(d.Id, 10), Zone: lastSegment(d.Zone), SizeGB: d.SizeGb, Type: lastSegment(d.Type),
		Status: d.Status, System: diskSystem(d.Licenses, d.GuestOsFeatures, d.SourceImage), SourceImage: imagePath(d.SourceImage),
		SourceSnapshot: lastSegment(d.SourceSnapshot), Licenses: []string{}, Architecture: d.Architecture, GuestOSFeatures: []string{},
		Labels: d.Labels, Users: []string{}, Attachments: []diskAttachment{}, SnapshotSchedules: schedulesOf(d), CreationTimestamp: d.CreationTimestamp,
		LastAttachTimestamp: d.LastAttachTimestamp, LastDetachTimestamp: d.LastDetachTimestamp}
	for _, l := range d.Licenses {
		v.Licenses = append(v.Licenses, lastSegment(l))
	}
	for _, f := range d.GuestOsFeatures {
		if f != nil {
			v.GuestOSFeatures = append(v.GuestOSFeatures, f.Type)
		}
	}
	sort.Strings(v.GuestOSFeatures)
	for _, u := range d.Users {
		v.Users = append(v.Users, lastSegment(u))
	}
	return v
}

// imagePath is the projects/<p>/global/images/<name> part of an image URL.
func imagePath(u string) string { return resourceKey(u) }

// windowsLicensed reports a Windows system: a license of the windows-cloud
// project, or the WINDOWS guest OS feature.
func windowsLicensed(licenses []string, features []*compute.GuestOsFeature) bool {
	for _, l := range licenses {
		if strings.Contains(l, "projects/"+osImageProjects["windows"]+"/") {
			return true
		}
	}
	return hasGuestFeature(features, "WINDOWS")
}

// hasGuestFeature reports a guest OS feature ("UEFI_COMPATIBLE").
func hasGuestFeature(features []*compute.GuestOsFeature, name string) bool {
	for _, f := range features {
		if f != nil && strings.EqualFold(f.Type, name) {
			return true
		}
	}
	return false
}

// diskSystem names the system on a disk: windows for a Windows disk, else
// the --os name of the image project of a license or of the source image,
// else "".
func diskSystem(licenses []string, features []*compute.GuestOsFeature, sourceImage string) string {
	if windowsLicensed(licenses, features) {
		return "windows"
	}
	for _, u := range append(append([]string(nil), licenses...), sourceImage) {
		project, _, _ := strings.Cut(strings.TrimPrefix(resourceKey(u), "projects/"), "/")
		for _, name := range listedOS() {
			if osImageProjects[name] == project {
				return name
			}
		}
	}
	return ""
}

// attachmentsOf says how the instances of d.Users hold d: instances maps
// the resource path of an instance (resourceKey of its self link) to it.
// A user that instances does not hold is named alone.
func attachmentsOf(d *compute.Disk, instances map[string]*compute.Instance) []diskAttachment {
	out := []diskAttachment{}
	for _, u := range d.Users {
		a := diskAttachment{Instance: lastSegment(u)}
		if in := instances[resourceKey(u)]; in != nil {
			if ad := attachedAs(in, d.SelfLink); ad != nil {
				a.Boot, a.AutoDelete, a.DeviceName, a.Mode = ad.Boot, ad.AutoDelete, ad.DeviceName, ad.Mode
			}
		}
		out = append(out, a)
	}
	return out
}

// diskPlace is the zone of a disk, or the region of a regional one.
func diskPlace(d *compute.Disk) string {
	if d.Zone == "" {
		return lastSegment(d.Region)
	}
	return lastSegment(d.Zone)
}

// diskRegion is the region a disk is in.
func diskRegion(d *compute.Disk) string {
	if d.Zone == "" {
		return lastSegment(d.Region)
	}
	return regionOf(lastSegment(d.Zone))
}

// listDisks lists the zonal disks of the project, of zone or of every
// zone; unreachable names the zones that could not be read.
func (c *client) listDisks(ctx context.Context, zone string) ([]*compute.Disk, []string, error) {
	var out []*compute.Disk
	if zone != "" {
		err := c.compute.Disks.List(c.project, zone).Pages(ctx, func(l *compute.DiskList) error {
			out = append(out, l.Items...)
			return nil
		})
		if err != nil {
			return nil, nil, computeErr(err)
		}
		return out, nil, nil
	}
	return c.disksOfScopes(ctx, "zones/")
}

// disksOfScopes lists the disks of the project in the scopes that start
// with prefix: "zones/" for the zonal ones, "" for the regional ones too.
func (c *client) disksOfScopes(ctx context.Context, prefix string) ([]*compute.Disk, []string, error) {
	var out []*compute.Disk
	unreachable, err := aggregatedPages(ctx, c.compute.Disks.AggregatedList(c.project), func(l *compute.DiskAggregatedList) (string, []string) {
		u := l.Unreachables
		for scope, dl := range l.Items {
			if dl.Warning != nil {
				u = append(u, warnedUnreachable(scope, dl.Warning.Code)...)
			}
			if !strings.HasPrefix(scope, prefix) {
				continue
			}
			out = append(out, dl.Disks...)
		}
		return l.NextPageToken, u
	})
	if err != nil {
		return nil, nil, computeErr(err)
	}
	return out, unreachable, nil
}

// instancesByPath reads the instances of the project in every zone, keyed
// by the resource path of their self link (see attachmentsOf); unreachable
// names the zones that could not be read.
func (c *client) instancesByPath(ctx context.Context) (map[string]*compute.Instance, []string, error) {
	out := map[string]*compute.Instance{}
	unreachable, err := aggregatedPages(ctx, c.compute.Instances.AggregatedList(c.project), func(l *compute.InstanceAggregatedList) (string, []string) {
		u := l.Unreachables
		for scope, scoped := range l.Items {
			if scoped.Warning != nil {
				u = append(u, warnedUnreachable(scope, scoped.Warning.Code)...)
			}
			for _, in := range scoped.Instances {
				out[resourceKey(in.SelfLink)] = in
			}
		}
		return l.NextPageToken, u
	})
	if err != nil {
		return nil, nil, computeErr(err)
	}
	return out, unreachable, nil
}

// attachedInstances reads the instances a disk is attached to, keyed as
// instancesByPath keys them. One that cannot be read is left out.
func (c *client) attachedInstances(ctx context.Context, d *compute.Disk) map[string]*compute.Instance {
	out := map[string]*compute.Instance{}
	for _, u := range d.Users {
		project, zone, name := instancePathParts(u)
		if name == "" {
			continue
		}
		pc := c
		if project != "" && project != c.project {
			pc = c.inProject(project)
		}
		if in, err := pc.getInstance(ctx, zone, name); err == nil {
			out[resourceKey(u)] = in
		}
	}
	return out
}

// instancePathParts splits the URL of an instance into its project, zone
// and name ("" when it is not one).
func instancePathParts(u string) (project, zone, name string) { return splitZonal(u, "instances") }

// diskURL is the path of a disk of the project as the API takes it.
func (c *client) diskURL(zone, name string) string {
	return "projects/" + c.project + "/zones/" + zone + "/disks/" + name
}

// insertDisk creates a disk; with wait it waits for the operation.
func (c *client) insertDisk(ctx context.Context, zone string, d *compute.Disk, wait bool) error {
	op, err := c.compute.Disks.Insert(c.project, zone, d).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	if !wait {
		return opError(op)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// deleteDisk deletes a disk; with wait it waits for the operation.
func (c *client) deleteDisk(ctx context.Context, zone, name string, wait bool) error {
	op, err := c.compute.Disks.Delete(c.project, zone, name).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	if !wait {
		return opError(op)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// setDiskLabel sets one label of a disk, keeping the others (sent with the
// label fingerprint as read), and waits for the operation.
func (c *client) setDiskLabel(ctx context.Context, zone, name, key, value string) error {
	d, err := c.disk(ctx, zone, name)
	if err != nil {
		return err
	}
	labels := map[string]string{}
	for k, v := range d.Labels {
		labels[k] = v
	}
	if labels[key] == value {
		return nil
	}
	labels[key] = value
	op, err := c.compute.Disks.SetLabels(c.project, zone, name, &compute.ZoneSetLabelsRequest{Labels: labels, LabelFingerprint: d.LabelFingerprint}).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// attachDisk attaches a disk of the zone of an instance to it; with wait
// it waits for the operation.
func (c *client) attachDisk(ctx context.Context, zone, instance string, ad *compute.AttachedDisk, wait bool) error {
	op, err := c.compute.Instances.AttachDisk(c.project, zone, instance, ad).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	if !wait {
		return opError(op)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// detachDisk detaches the disk of an instance with that device name; with
// wait it waits for the operation.
func (c *client) detachDisk(ctx context.Context, zone, instance, device string, wait bool) error {
	op, err := c.compute.Instances.DetachDisk(c.project, zone, instance, device).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	if !wait {
		return opError(op)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// setDiskAutoDelete says whether the disk of an instance with that device
// name is deleted with the instance, and waits for the operation.
func (c *client) setDiskAutoDelete(ctx context.Context, zone, instance, device string, autoDelete bool) error {
	op, err := c.compute.Instances.SetDiskAutoDelete(c.project, zone, instance, autoDelete, device).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// attachedAs is how the instance holds the disk with that resource path,
// nil when it does not hold it.
func attachedAs(in *compute.Instance, disk string) *compute.AttachedDisk {
	for _, ad := range in.Disks {
		if ad != nil && resourceKey(ad.Source) == resourceKey(disk) {
			return ad
		}
	}
	return nil
}

// bootDisk is the boot disk of an instance, nil when it has none.
func bootDisk(in *compute.Instance) *compute.AttachedDisk {
	for _, ad := range in.Disks {
		if ad != nil && ad.Boot {
			return ad
		}
	}
	return nil
}

// attachmentText says how an instance holds a disk: "boot disk, device
// persistent-disk-0, auto-delete".
func attachmentText(ad *compute.AttachedDisk) string {
	parts := []string{"data disk"}
	if ad.Boot {
		parts[0] = "boot disk"
	}
	if ad.DeviceName != "" {
		parts = append(parts, "device "+ad.DeviceName)
	}
	if ad.AutoDelete {
		parts = append(parts, "auto-delete")
	}
	return strings.Join(parts, ", ")
}

// attachmentWithAutoDelete is attachmentText with the auto-delete setting
// said both ways: "data disk, device data, kept when the instance is
// deleted".
func attachmentWithAutoDelete(ad *compute.AttachedDisk) string {
	how := *ad
	how.AutoDelete = false
	if ad.AutoDelete {
		return attachmentText(&how) + ", deleted with the instance"
	}
	return attachmentText(&how) + ", kept when the instance is deleted"
}

// diskHolder is an instance a disk is attached to: how it holds the disk,
// with the client of its project.
type diskHolder struct {
	c              *client
	zone, instance string
	ad             *compute.AttachedDisk
}

// holderNames names the instances of held: "instance web-1", "instances
// web-1 and web-2".
func holderNames(held []diskHolder) string {
	names := make([]string, len(held))
	for i, h := range held {
		names[i] = h.instance
	}
	return nameWords("instance", names)
}

// still reads the instance again, right before a change is sent to it: the
// API names an attachment by its device name, which may stand for another
// disk by now.
func (h diskHolder) still(ctx context.Context, d *compute.Disk) error {
	in, err := h.c.getInstance(ctx, h.zone, h.instance)
	if err != nil {
		return err
	}
	if ad := attachedAs(in, d.SelfLink); ad == nil || ad.DeviceName != h.ad.DeviceName {
		return fmt.Errorf("the disks of the instance have changed since you were asked, and nothing was sent to it: run the command again")
	}
	return nil
}

// ------------------------------------------------------------ lookup

// locatedDisk is a disk found for a command, with the client of the
// project that holds it. disk is read live.
type locatedDisk struct {
	c       *client
	profile string
	zone    string
	disk    *compute.Disk
}

func (l *locatedDisk) name() string            { return l.disk.Name }
func (l *locatedDisk) resource() string        { return "disk/" + l.disk.Name }
func (l *locatedDisk) target() platform.Target { return l.c.at(l.zone) }
func (l *locatedDisk) label() string           { return fmt.Sprintf("%s (%s)", l.disk.Name, l.target()) }
func (l *locatedDisk) attached() bool          { return len(l.disk.Users) > 0 }
func (l *locatedDisk) sizeType() string {
	return fmt.Sprintf("%dGB %s", l.disk.SizeGb, lastSegment(l.disk.Type))
}
func (l *locatedDisk) reread(ctx context.Context) {
	if d, err := l.c.disk(ctx, l.zone, l.disk.Name); err == nil {
		l.disk = d
	}
}

// holders reads how each instance the disk is attached to holds it.
func (l *locatedDisk) holders(ctx context.Context) ([]diskHolder, error) {
	var out []diskHolder
	for _, u := range l.disk.Users {
		project, zone, name := instancePathParts(u)
		if name == "" {
			continue
		}
		h := diskHolder{c: l.c, zone: zone, instance: name}
		if project != "" && project != l.c.project {
			h.c = l.c.inProject(project)
		}
		in, err := h.c.getInstance(ctx, zone, name)
		if err != nil {
			return nil, fmt.Errorf("instance %s, which disk %s is attached to: %w", name, l.name(), err)
		}
		// Detached since the disk was read: it holds the disk no more.
		if h.ad = attachedAs(in, l.disk.SelfLink); h.ad != nil {
			out = append(out, h)
		}
	}
	return out, nil
}

// viewWith is the view of the disk, its attachments read from instances.
func (l *locatedDisk) viewWith(instances map[string]*compute.Instance) diskView {
	v := diskFromAPI(l.disk)
	v.Profile, v.Project, v.Zone = l.profile, l.c.project, l.zone
	v.Attachments = attachmentsOf(l.disk, instances)
	return v
}

// diskLabel is the label of a disk in a list to choose from: "data-1
// 200GB pd-ssd  READY  asia-east2-b  windows  app-prod  project p1
// gcp/lab".
func diskLabel(l locatedDisk) string {
	v := diskFromAPI(l.disk)
	return prompt.Cells(v.Name, l.sizeType(), v.Status, l.zone, dash(v.System), dash(strings.Join(v.Users, ",")), "project "+l.c.project, "gcp/"+l.profile)
}

// disksNamed finds the disks called name (every disk for "") in every
// enabled project of every selected GCP account, in zone or in every zone,
// that keep accepts (nil: all). searched names the scopes read. With
// several scopes, one that cannot be read is a warning; when none of the
// others holds the disk, the lookup cannot tell where it is (misses).
func disksNamed(ctx context.Context, rt *app.Runtime, name, zone string, keep func(*compute.Disk) bool) ([]locatedDisk, []string, error) {
	var gaps unreached
	hits, searched, missed, err := walkScopes(ctx, rt, "disks", func(ctx context.Context, c *client, sc scope) ([]locatedDisk, error) {
		var disks []*compute.Disk
		if name != "" && zone != "" {
			d, err := c.disk(ctx, zone, name)
			if absent(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			disks = []*compute.Disk{d}
		} else {
			var unreachable []string
			var err error
			if disks, unreachable, err = c.listDisks(ctx, zone); err != nil {
				return nil, err
			}
			gaps.add(rt, sc, unreachable)
		}
		var out []locatedDisk
		for _, d := range disks {
			if (name == "" || d.Name == name) && (keep == nil || keep(d)) {
				out = append(out, locatedDisk{c: c, profile: sc.profile, zone: lastSegment(d.Zone), disk: d})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.profile != b.profile {
			return a.profile < b.profile
		}
		if a.c.project != b.c.project {
			return a.c.project < b.c.project
		}
		if a.zone != b.zone {
			return a.zone < b.zone
		}
		return a.disk.Name < b.disk.Name
	})
	if missed == nil {
		missed = gaps.err()
	}
	if len(hits) == 0 && missed != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every disk: %w", missed)
		}
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where disk %q is: %w", name, missed))
	}
	return hits, searched, nil
}

// locateDisk finds the disk called name: one is the answer, several are a
// pick on a terminal and exit code 5 in scripts, none is exit code 4.
func locateDisk(ctx context.Context, rt *app.Runtime, name, zone string) (*locatedDisk, error) {
	if err := checkComputeName(name, "<disk>"); err != nil {
		return nil, err
	}
	hits, searched, err := disksNamed(ctx, rt, name, zone, nil)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		where := strings.Join(searched, "; ")
		if zone != "" {
			where += ", zone " + zone
		}
		return nil, fmt.Errorf("%w: disk %q in %s", platform.ErrNotFound, name, where)
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, where: h.zone, detail: h.sizeType()})
	}
	h, err := app.OneOf(rt, ambiguous("disk", name, cands, "--zone <zone>", ""), hits, diskLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// diskArg finds the disk of a command: <disk> through locateDisk, or,
// without it on a terminal, a pick of the disks keep accepts (what names
// them when there is none).
func diskArg(ctx context.Context, rt *app.Runtime, args []string, zone, what string, keep func(*compute.Disk) bool) (*locatedDisk, error) {
	if len(args) > 0 {
		return locateDisk(ctx, rt, strings.TrimSpace(args[0]), zone)
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<disk> is required")
	}
	hits, _, err := disksNamed(ctx, rt, "", zone, keep)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: "Disk", Arg: "<disk>", What: what}, hits, diskLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// detachedDisk keeps the disks no instance uses.
func detachedDisk(d *compute.Disk) bool { return len(d.Users) == 0 }

// checkComputeName validates the name of a disk or a snapshot (arg names
// it in the message).
func checkComputeName(name, arg string) error {
	if instanceNameRe.MatchString(name) {
		return nil
	}
	return app.UsageErrf("%s %q is not a Compute Engine name: a lower-case letter first, then lower-case letters, digits and hyphens, at most 63 characters, not ending with a hyphen", arg, name)
}
