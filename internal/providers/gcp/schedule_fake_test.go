package gcp

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"google.golang.org/api/compute/v1"
)

// The resource policies of the fake Compute Engine: kept in
// fakeCompute.policies2 (project/region/name), with the region and the
// self link filled in when one is served. A disk names the policies it
// has in its ResourcePolicies.

// policyOut is the resource policy of project and region as the API
// answers it.
func (f *fakeCompute) policyOut(project, region string, p *compute.ResourcePolicy) *compute.ResourcePolicy {
	cp := *p
	cp.Region = apiBase + "projects/" + project + "/regions/" + region
	cp.SelfLink = cp.Region + "/resourcePolicies/" + p.Name
	if cp.Status == "" {
		cp.Status = "READY"
	}
	return &cp
}

// policiesOf are the resource policies of project by region, sorted.
func (f *fakeCompute) policiesOf(project string) map[string][]*compute.ResourcePolicy {
	var keys []string
	for k := range f.schedules {
		if strings.HasPrefix(k, project+"/") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := map[string][]*compute.ResourcePolicy{}
	for _, k := range keys {
		parts := strings.SplitN(k, "/", 3)
		out[parts[1]] = append(out[parts[1]], f.policyOut(project, parts[1], f.schedules[k]))
	}
	return out
}

// addSchedule puts a daily snapshot schedule into the fake project proj:
// at start (UTC), kept days.
func (f *fakeCompute) addSchedule(region, name, start string, days int64) *compute.ResourcePolicy {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &compute.ResourcePolicy{Name: name, SnapshotSchedulePolicy: &compute.ResourcePolicySnapshotSchedulePolicy{
		Schedule:        &compute.ResourcePolicySnapshotSchedulePolicySchedule{DailySchedule: &compute.ResourcePolicyDailyCycle{DaysInCycle: 1, StartTime: start}},
		RetentionPolicy: &compute.ResourcePolicySnapshotSchedulePolicyRetentionPolicy{MaxRetentionDays: days, OnSourceDiskDelete: schedKeepSnapshots}}}
	f.schedules["proj/"+region+"/"+name] = p
	return p
}

// schedule is the snapshot schedule of the fake project proj as served,
// nil when there is none.
func (f *fakeCompute) schedule(region, name string) *compute.ResourcePolicy {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.schedules["proj/"+region+"/"+name]; p != nil {
		return f.policyOut("proj", region, p)
	}
	return nil
}

// putOn puts the schedule of a region of the fake project proj on a disk.
func (f *fakeCompute) putOn(zone, disk, schedule string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.disks["proj/"+zone+"/"+disk]
	d.ResourcePolicies = append(d.ResourcePolicies, apiBase+"projects/proj/regions/"+regionOf(zone)+"/resourcePolicies/"+schedule)
}

// policyUsers are the disks of project that have the policy with that
// self link.
func (f *fakeCompute) policyUsers(project, link string) []string {
	var out []string
	for k, d := range f.disks {
		if !strings.HasPrefix(k, project+"/") {
			continue
		}
		for _, u := range d.ResourcePolicies {
			if resourceKey(u) == resourceKey(link) {
				out = append(out, d.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// handlePolicies answers regions/<region>/resourcePolicies[/<name>].
func (f *fakeCompute) handlePolicies(w http.ResponseWriter, r *http.Request, project, region string, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			writeJSONStatus(w, 200, &compute.ResourcePolicyList{Items: f.policiesOf(project)[region]})
		case http.MethodPost:
			var p compute.ResourcePolicy
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				apiError(w, fakeErr{400, "invalid", err.Error()})
				return
			}
			key := project + "/" + region + "/" + p.Name
			if f.schedules[key] != nil {
				apiError(w, fakeErr{409, "alreadyExists", "The resource 'projects/" + project + "/regions/" + region + "/resourcePolicies/" + p.Name + "' already exists"})
				return
			}
			op := f.op("insertResourcePolicy", apiBase+"projects/"+project+"/regions/"+region+"/resourcePolicies/"+p.Name)
			if op.Error == nil {
				p.CreationTimestamp = "2026-12-01T00:00:00.000-08:00"
				f.schedules[key] = &p
			}
			writeJSONStatus(w, 200, op)
		default:
			http.NotFound(w, r)
		}
		return
	}
	key := project + "/" + region + "/" + rest[0]
	p := f.schedules[key]
	if p == nil {
		notFound(w, "projects/"+project+"/regions/"+region+"/resourcePolicies/"+rest[0])
		return
	}
	out := f.policyOut(project, region, p)
	switch r.Method {
	case http.MethodGet:
		writeJSONStatus(w, 200, out)
	case http.MethodPatch:
		raw := map[string]any{}
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		f.patches = append(f.patches, raw)
		var body compute.ResourcePolicy
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &body)
		op := f.op("patchResourcePolicy", out.SelfLink)
		if op.Error == nil && body.SnapshotSchedulePolicy != nil {
			if s := body.SnapshotSchedulePolicy.Schedule; s != nil {
				p.SnapshotSchedulePolicy.Schedule = s
			}
			if rp := body.SnapshotSchedulePolicy.RetentionPolicy; rp != nil {
				p.SnapshotSchedulePolicy.RetentionPolicy = rp
			}
		}
		writeJSONStatus(w, 200, op)
	case http.MethodDelete:
		if users := f.policyUsers(project, out.SelfLink); len(users) > 0 {
			apiError(w, fakeErr{400, "resourceInUseByAnotherResource", "The resource_policy resource '" + out.SelfLink + "' is already being used by disk " + users[0]})
			return
		}
		op := f.op("deleteResourcePolicy", out.SelfLink)
		if op.Error == nil {
			delete(f.schedules, key)
		}
		writeJSONStatus(w, 200, op)
	default:
		http.NotFound(w, r)
	}
}

// handleAggregatedPolicies answers aggregated/resourcePolicies.
func (f *fakeCompute) handleAggregatedPolicies(w http.ResponseWriter, project string) {
	items := map[string]compute.ResourcePoliciesScopedList{}
	for region, list := range f.policiesOf(project) {
		items["regions/"+region] = compute.ResourcePoliciesScopedList{ResourcePolicies: list}
	}
	writeJSONStatus(w, 200, &compute.ResourcePolicyAggregatedList{Items: items})
}

// handleDiskPolicies answers the addResourcePolicies and
// removeResourcePolicies of a disk.
func (f *fakeCompute) handleDiskPolicies(w http.ResponseWriter, r *http.Request, project, zone string, d *compute.Disk, action string) {
	var body compute.DisksAddResourcePoliciesRequest
	_ = json.NewDecoder(r.Body).Decode(&body)
	link := apiBase + "projects/" + project + "/zones/" + zone + "/disks/" + d.Name
	for _, u := range body.ResourcePolicies {
		parts := strings.Split(resourceKey(u), "/")
		// projects/<p>/regions/<r>/resourcePolicies/<name>
		if len(parts) != 6 || f.schedules[parts[1]+"/"+parts[3]+"/"+parts[5]] == nil {
			notFound(w, resourceKey(u))
			return
		}
		if parts[3] != regionOf(zone) {
			apiError(w, fakeErr{400, "invalid", "The resource policy must be in the same region as the disk."})
			return
		}
		has := -1
		for i, cur := range d.ResourcePolicies {
			if resourceKey(cur) == resourceKey(u) {
				has = i
			}
		}
		switch {
		case action == "addResourcePolicies" && has < 0:
			d.ResourcePolicies = append(d.ResourcePolicies, apiBase+resourceKey(u))
		case action == "removeResourcePolicies" && has >= 0:
			d.ResourcePolicies = append(d.ResourcePolicies[:has:has], d.ResourcePolicies[has+1:]...)
		case action == "removeResourcePolicies":
			apiError(w, fakeErr{400, "invalid", "The disk does not have the resource policy."})
			return
		}
	}
	writeJSONStatus(w, 200, f.op(action, link))
}
