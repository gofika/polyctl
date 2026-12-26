package gcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"
)

// The disks and snapshots of the fake Compute Engine: disks are kept in
// fakeCompute.disks (project/zone/name), snapshots in snapshots
// (project/name). The fields the API computes (zone, self link, users,
// status) are filled in when a disk is served.

// diskOut is the disk of project and zone as the API answers it.
func (f *fakeCompute) diskOut(project, zone string, d *compute.Disk) *compute.Disk {
	cp := *d
	cp.Zone = apiBase + "projects/" + project + "/zones/" + zone
	cp.SelfLink = cp.Zone + "/disks/" + d.Name
	if !zoneNameRE.MatchString(zone) {
		cp.Zone, cp.Region = "", apiBase+"projects/"+project+"/regions/"+zone
		cp.SelfLink = cp.Region + "/disks/" + d.Name
	}
	if cp.Status == "" {
		cp.Status = "READY"
	}
	if cp.Id == 0 {
		cp.Id = uint64(7000 + len(d.Name))
	}
	if cp.Type != "" && !strings.HasPrefix(cp.Type, "https://") {
		cp.Type = apiBase + "projects/" + project + "/" + strings.TrimPrefix(cp.Type, "/")
	}
	cp.Users = nil
	for _, key := range f.sortedInstanceKeys(project) {
		in := f.instances[key]
		for _, ad := range in.Disks {
			if resourceKey(ad.Source) == resourceKey(cp.SelfLink) {
				cp.Users = append(cp.Users, in.SelfLink)
			}
		}
	}
	return &cp
}

// sortedInstanceKeys are the keys of the instances of project, sorted.
func (f *fakeCompute) sortedInstanceKeys(project string) []string {
	var keys []string
	for k := range f.instances {
		if strings.HasPrefix(k, project+"/") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// disksOf are the disks of project in zone ("" for every zone), sorted.
func (f *fakeCompute) disksOf(project, zone string) map[string][]*compute.Disk {
	var keys []string
	for k := range f.disks {
		if strings.HasPrefix(k, project+"/") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := map[string][]*compute.Disk{}
	for _, k := range keys {
		parts := strings.SplitN(k, "/", 3)
		if zone != "" && parts[1] != zone {
			continue
		}
		out[parts[1]] = append(out[parts[1]], f.diskOut(project, parts[1], f.disks[k]))
	}
	return out
}

// disk returns the disk of the fake project proj as served.
func (f *fakeCompute) disk(zone, name string) *compute.Disk {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d := f.disks["proj/"+zone+"/"+name]; d != nil {
		return f.diskOut("proj", zone, d)
	}
	return nil
}

// addDisk puts a detached disk into the fake project proj, a regional one
// when zone is a region.
func (f *fakeCompute) addDisk(zone string, d *compute.Disk) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d.Type == "" {
		d.Type = "zones/" + zone + "/diskTypes/pd-balanced"
	}
	f.disks["proj/"+zone+"/"+d.Name] = d
}

// handleDisks answers zones/<zone>/disks[/<name>[/<action>]].
func (f *fakeCompute) handleDisks(w http.ResponseWriter, r *http.Request, project, zone string, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			writeJSONStatus(w, 200, &compute.DiskList{Items: f.disksOf(project, zone)[zone]})
		case http.MethodPost:
			var d compute.Disk
			if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
				apiError(w, fakeErr{400, "invalid", err.Error()})
				return
			}
			key := project + "/" + zone + "/" + d.Name
			if f.disks[key] != nil {
				apiError(w, fakeErr{409, "alreadyExists", "The resource 'projects/" + project + "/zones/" + zone + "/disks/" + d.Name + "' already exists"})
				return
			}
			if d.SizeGb == 0 && d.SourceImage == "" && d.SourceSnapshot == "" {
				apiError(w, fakeErr{400, "invalid", "Disk size cannot be zero."})
				return
			}
			op := f.op("insertDisk", apiBase+"projects/"+project+"/zones/"+zone+"/disks/"+d.Name)
			if op.Error == nil {
				if d.SourceImage != "" {
					imgProject := strings.Split(strings.TrimPrefix(resourceKey(d.SourceImage), "projects/"), "/")[0]
					if imgProject == "windows-cloud" {
						d.Licenses = []string{apiBase + "projects/windows-cloud/global/licenses/windows-server-2025-dc"}
					}
					for _, im := range f.images[imgProject] {
						if strings.HasSuffix(d.SourceImage, "/"+im.Name) {
							d.GuestOsFeatures = im.GuestOsFeatures
							d.Architecture = im.Architecture
							if imgProject != "windows-cloud" {
								d.Licenses = []string{apiBase + "projects/" + imgProject + "/global/licenses/" + strings.Join(strings.SplitN(im.Name, "-", 3)[:2], "-")}
							}
						}
					}
					d.SourceImage = apiBase + resourceKey(d.SourceImage)
				}
				if d.SourceSnapshot != "" {
					if s := f.snapshots[project+"/"+lastSegment(d.SourceSnapshot)]; s != nil {
						d.Licenses, d.GuestOsFeatures = s.Licenses, s.GuestOsFeatures
						if d.SizeGb == 0 {
							d.SizeGb = s.DiskSizeGb
						}
					}
					d.SourceSnapshot = apiBase + resourceKey(d.SourceSnapshot)
				}
				d.Id = uint64(8000 + f.next())
				d.CreationTimestamp = time.Date(2026, 12, 1, 0, 0, f.next(), 0, time.UTC).Format(time.RFC3339)
				d.Status = "READY"
				f.disks[key] = &d
			}
			writeJSONStatus(w, 200, op)
		default:
			http.NotFound(w, r)
		}
		return
	}
	key := project + "/" + zone + "/" + rest[0]
	d := f.disks[key]
	if d == nil {
		notFound(w, "projects/"+project+"/zones/"+zone+"/disks/"+rest[0])
		return
	}
	out := f.diskOut(project, zone, d)
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			writeJSONStatus(w, 200, out)
		case http.MethodDelete:
			if len(out.Users) > 0 {
				apiError(w, fakeErr{400, "resourceInUseByAnotherResource", "The disk resource '" + out.SelfLink + "' is already being used by '" + out.Users[0] + "'"})
				return
			}
			op := f.op("deleteDisk", out.SelfLink)
			if op.Error == nil {
				delete(f.disks, key)
			}
			writeJSONStatus(w, 200, op)
		default:
			http.NotFound(w, r)
		}
		return
	}
	switch rest[1] {
	case "addResourcePolicies", "removeResourcePolicies":
		f.handleDiskPolicies(w, r, project, zone, d, rest[1])
	case "setLabels":
		var body compute.ZoneSetLabelsRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.LabelFingerprint != d.LabelFingerprint {
			apiError(w, fakeErr{412, "conditionNotMet", "Labels fingerprint either invalid or resource labels have changed"})
			return
		}
		d.Labels = body.Labels
		d.LabelFingerprint = "labels-" + strconv.Itoa(f.next())
		writeJSONStatus(w, 200, f.op("setLabels", out.SelfLink))
	default:
		http.NotFound(w, r)
	}
}

// handleAggregatedDisks answers aggregated/disks.
func (f *fakeCompute) handleAggregatedDisks(w http.ResponseWriter, project string) {
	items := map[string]compute.DisksScopedList{}
	for zone, list := range f.disksOf(project, "") {
		scope := "zones/" + zone
		if !zoneNameRE.MatchString(zone) {
			scope = "regions/" + zone
		}
		items[scope] = compute.DisksScopedList{Disks: list}
	}
	writeJSONStatus(w, 200, &compute.DiskAggregatedList{Items: items})
}

// handleSnapshots answers global/snapshots[/<name>].
func (f *fakeCompute) handleSnapshots(w http.ResponseWriter, r *http.Request, project string, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			var keys []string
			for k := range f.snapshots {
				if strings.HasPrefix(k, project+"/") {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var items []*compute.Snapshot
			for _, k := range keys {
				items = append(items, f.snapshots[k])
			}
			writeJSONStatus(w, 200, &compute.SnapshotList{Items: items})
		case http.MethodPost:
			var s compute.Snapshot
			if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
				apiError(w, fakeErr{400, "invalid", err.Error()})
				return
			}
			key := project + "/" + s.Name
			if f.snapshots[key] != nil {
				apiError(w, fakeErr{409, "alreadyExists", "The resource 'projects/" + project + "/global/snapshots/" + s.Name + "' already exists"})
				return
			}
			dp, dz, dn := diskPathParts(s.SourceDisk)
			d := f.disks[dp+"/"+dz+"/"+dn]
			if d == nil {
				apiError(w, fakeErr{404, "notFound", "The resource '" + s.SourceDisk + "' was not found"})
				return
			}
			op := f.op("insertSnapshot", apiBase+"projects/"+project+"/global/snapshots/"+s.Name)
			if op.Error == nil {
				s.Id = uint64(9000 + f.next())
				s.SelfLink = apiBase + "projects/" + project + "/global/snapshots/" + s.Name
				s.SourceDisk = apiBase + resourceKey(s.SourceDisk)
				s.DiskSizeGb = d.SizeGb
				s.StorageBytes = d.SizeGb << 28
				s.Licenses, s.GuestOsFeatures = d.Licenses, d.GuestOsFeatures
				s.StorageLocations = []string{"asia"}
				s.CreationTimestamp = time.Date(2026, 12, 2, 0, 0, f.next(), 0, time.UTC).Format(time.RFC3339)
				// The operation ends once the snapshot is taken; it is
				// READY when read again, unless it is stuck.
				s.Status = snapshotUpload
				if st := f.stuck["snapshot"]; st != "" {
					s.Status = st
				}
				f.snapshots[key] = &s
			}
			writeJSONStatus(w, 200, op)
		default:
			http.NotFound(w, r)
		}
		return
	}
	key := project + "/" + rest[0]
	s := f.snapshots[key]
	if s == nil {
		notFound(w, "projects/"+project+"/global/snapshots/"+rest[0])
		return
	}
	switch r.Method {
	case http.MethodGet:
		cp := *s
		if s.Status == snapshotUpload && f.stuck["snapshot"] == "" {
			s.Status = snapshotReady
		}
		writeJSONStatus(w, 200, &cp)
	case http.MethodDelete:
		op := f.op("deleteSnapshot", s.SelfLink)
		if op.Error == nil {
			delete(f.snapshots, key)
		}
		writeJSONStatus(w, 200, op)
	default:
		http.NotFound(w, r)
	}
}

// addSnapshot puts a READY snapshot of a disk of project proj into the
// fake.
func (f *fakeCompute) addSnapshot(name, zone, disk string, sizeGB int64, created string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapshots["proj/"+name] = &compute.Snapshot{Name: name, Id: uint64(9500 + f.next()), Status: snapshotReady, DiskSizeGb: sizeGB,
		SourceDisk: apiBase + "projects/proj/zones/" + zone + "/disks/" + disk, SelfLink: apiBase + "projects/proj/global/snapshots/" + name,
		CreationTimestamp: created, StorageLocations: []string{"asia"}}
}

// fakeDiskTime is a creation timestamp of the fake.
func fakeDiskTime(day int) string {
	return fmt.Sprintf("2026-11-%02dT00:00:00.000-08:00", day)
}

// handleAttachment serves attachDisk, detachDisk and setDiskAutoDelete of
// an instance, with the rules of Compute Engine this repository relies
// on: a boot disk is attached to or detached from a stopped instance
// only, an instance has one boot disk, and a disk is attached read-write
// to one instance.
func (f *fakeCompute) handleAttachment(w http.ResponseWriter, r *http.Request, project, zone string, in *compute.Instance, action string) {
	q := r.URL.Query()
	attachedAs := func(device string) int {
		for i, ad := range in.Disks {
			if ad.DeviceName == device {
				return i
			}
		}
		return -1
	}
	switch action {
	case "attachDisk":
		var ad compute.AttachedDisk
		if err := json.NewDecoder(r.Body).Decode(&ad); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		dp, dz, dn := diskPathParts(ad.Source)
		d := f.disks[dp+"/"+dz+"/"+dn]
		if d == nil || dp != project || dz != zone {
			notFound(w, ad.Source)
			return
		}
		if users := f.diskOut(project, zone, d).Users; len(users) > 0 {
			apiError(w, fakeErr{400, "resourceInUseByAnotherResource", "The disk resource '" + resourceKey(ad.Source) + "' is already being used by '" + resourceKey(users[0]) + "'"})
			return
		}
		if ad.Boot {
			if !stopped(in.Status) {
				apiError(w, fakeErr{400, "invalid", "Invalid resource usage: 'A boot disk can only be attached to a stopped instance.'"})
				return
			}
			for _, x := range in.Disks {
				if x.Boot {
					apiError(w, fakeErr{400, "invalid", "Invalid resource usage: 'The instance already has a boot disk.'"})
					return
				}
			}
		}
		if ad.DeviceName == "" {
			ad.DeviceName = fmt.Sprintf("persistent-disk-%d", len(in.Disks))
		}
		if attachedAs(ad.DeviceName) >= 0 {
			apiError(w, fakeErr{400, "invalid", "Invalid value for field 'resource.deviceName': '" + ad.DeviceName + "'. Device name is already in use."})
			return
		}
		op := f.op("attachDisk", in.SelfLink)
		if op.Error == nil {
			if ad.Mode == "" {
				ad.Mode = "READ_WRITE"
			}
			ad.Type, ad.Source, ad.DiskSizeGb = "PERSISTENT", apiBase+resourceKey(ad.Source), d.SizeGb
			ad.Licenses, ad.GuestOsFeatures = d.Licenses, d.GuestOsFeatures
			if ad.Boot {
				in.Disks = append([]*compute.AttachedDisk{&ad}, in.Disks...)
			} else {
				in.Disks = append(in.Disks, &ad)
			}
		}
		writeJSONStatus(w, 200, op)
	case "detachDisk":
		i := attachedAs(q.Get("deviceName"))
		if i < 0 {
			apiError(w, fakeErr{400, "invalid", "Invalid value for field 'deviceName': '" + q.Get("deviceName") + "'. No attached disk found with that device name."})
			return
		}
		if in.Disks[i].Boot && !stopped(in.Status) {
			apiError(w, fakeErr{400, "invalid", "Invalid resource usage: 'A boot disk can only be detached from a stopped instance.'"})
			return
		}
		op := f.op("detachDisk", in.SelfLink)
		if op.Error == nil {
			in.Disks = append(in.Disks[:i:i], in.Disks[i+1:]...)
		}
		writeJSONStatus(w, 200, op)
	case "setDiskAutoDelete":
		i := attachedAs(q.Get("deviceName"))
		if i < 0 {
			apiError(w, fakeErr{400, "invalid", "No attached disk found with device name '" + q.Get("deviceName") + "'."})
			return
		}
		op := f.op("setDiskAutoDelete", in.SelfLink)
		if op.Error == nil {
			in.Disks[i].AutoDelete = q.Get("autoDelete") == "true"
		}
		writeJSONStatus(w, 200, op)
	}
}
