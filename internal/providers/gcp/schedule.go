package gcp

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Snapshot schedules are the resource policies of a region that hold a
// snapshot schedule; the other kinds of resource policy (instance
// schedules, placement policies) are left out. They are read live, like
// the disks they are put on.

// What becomes of the snapshots of a schedule once their disk is deleted,
// as the API names it and as --on-disk-delete does.
const (
	schedKeepSnapshots  = "KEEP_AUTO_SNAPSHOTS"
	schedApplyRetention = "APPLY_RETENTION_POLICY"

	onDeleteKeep  = "keep"
	onDeleteApply = "apply-retention"
)

// How often a schedule takes snapshots.
const (
	freqHourly = "hourly"
	freqDaily  = "daily"
	freqWeekly = "weekly"
)

// Where the snapshot settings of a project put a snapshot that names no
// location.
const (
	storageNearest = "nearest-multi-region"
	storageLocal   = "local-region"
)

// weekdays are the days of a weekly schedule, as the API names them, in
// the order of the week.
var weekdays = []string{"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"}

// shortDay is "mon" for MONDAY.
func shortDay(day string) string {
	day = strings.ToLower(day)
	if len(day) > 3 {
		return day[:3]
	}
	return day
}

// scheduleDay is one day of a weekly schedule.
type scheduleDay struct {
	Day       string `json:"day" yaml:"day"`
	StartTime string `json:"start_time" yaml:"start_time"`
}

// scheduleDisk is a disk a schedule is on: Zone is empty for a regional
// one, which has a Region.
type scheduleDisk struct {
	Name   string `json:"name" yaml:"name"`
	Zone   string `json:"zone" yaml:"zone"`
	Region string `json:"region,omitempty" yaml:"region,omitempty"`
}

// scheduleSpec is when a schedule takes snapshots and how long they are
// kept.
type scheduleSpec struct {
	// hours is the interval of an hourly schedule; days are the days of a
	// weekly one. With neither it is daily.
	hours int64
	days  []scheduleDay
	// start is the hour (UTC, "18:00") the snapshots of an hourly or daily
	// schedule start in.
	start string
	// retention is the number of days a snapshot is kept; 0: without limit.
	retention int64
	// onDelete is onDeleteKeep or onDeleteApply.
	onDelete string
}

// specOf reads the spec of a snapshot schedule.
func specOf(p *compute.ResourcePolicy) scheduleSpec {
	s := scheduleSpec{onDelete: onDeleteKeep}
	pol := p.SnapshotSchedulePolicy
	if pol == nil {
		return s
	}
	if r := pol.RetentionPolicy; r != nil {
		s.retention = r.MaxRetentionDays
		if r.OnSourceDiskDelete == schedApplyRetention {
			s.onDelete = onDeleteApply
		}
	}
	if sch := pol.Schedule; sch != nil {
		switch {
		case sch.HourlySchedule != nil:
			s.hours, s.start = sch.HourlySchedule.HoursInCycle, sch.HourlySchedule.StartTime
		case sch.WeeklySchedule != nil:
			for _, d := range sch.WeeklySchedule.DayOfWeeks {
				if d != nil {
					s.days = append(s.days, scheduleDay{Day: strings.ToLower(d.Day), StartTime: d.StartTime})
				}
			}
			sortDays(s.days)
		case sch.DailySchedule != nil:
			s.start = sch.DailySchedule.StartTime
		}
	}
	return s
}

// sortDays puts the days of a weekly schedule in the order of the week.
func sortDays(days []scheduleDay) {
	rank := func(d string) int {
		for i, w := range weekdays {
			if strings.EqualFold(w, d) {
				return i
			}
		}
		return len(weekdays)
	}
	sort.SliceStable(days, func(i, j int) bool { return rank(days[i].Day) < rank(days[j].Day) })
}

// frequency is hourly, daily or weekly.
func (s scheduleSpec) frequency() string {
	switch {
	case s.hours > 0:
		return freqHourly
	case len(s.days) > 0:
		return freqWeekly
	}
	return freqDaily
}

// sharedStart is the hour the snapshots start in: that of an hourly or
// daily schedule, or the one all the days of a weekly schedule share ("" when
// they differ).
func (s scheduleSpec) sharedStart() string {
	if len(s.days) == 0 {
		return s.start
	}
	for _, d := range s.days {
		if d.StartTime != s.days[0].StartTime {
			return ""
		}
	}
	return s.days[0].StartTime
}

// every is how often, as --every takes it: "day", "6h" or "mon,thu".
func (s scheduleSpec) every() string {
	switch s.frequency() {
	case freqHourly:
		return strconv.FormatInt(s.hours, 10) + "h"
	case freqWeekly:
		names := make([]string, 0, len(s.days))
		for _, d := range s.days {
			names = append(names, shortDay(d.Day))
		}
		return strings.Join(names, ",")
	}
	return "day"
}

// starts is the START cell: the hour, or the hours of the days of a
// weekly schedule that differ.
func (s scheduleSpec) starts() string {
	if t := s.sharedStart(); t != "" || len(s.days) == 0 {
		return t
	}
	times := make([]string, 0, len(s.days))
	for _, d := range s.days {
		times = append(times, d.StartTime)
	}
	return strings.Join(times, ",")
}

// when says the schedule in words: "every day at 18:00 UTC", "every 6
// hours from 18:00 UTC", "every week on mon and thu at 18:00 UTC".
func (s scheduleSpec) when() string {
	switch s.frequency() {
	case freqHourly:
		if s.hours == 1 {
			return "every hour from " + s.start + " UTC"
		}
		return fmt.Sprintf("every %d hours from %s UTC", s.hours, s.start)
	case freqWeekly:
		if t := s.sharedStart(); t != "" {
			names := make([]string, 0, len(s.days))
			for _, d := range s.days {
				names = append(names, shortDay(d.Day))
			}
			return "every week on " + strings.Join(names, ", ") + " at " + t + " UTC"
		}
		parts := make([]string, 0, len(s.days))
		for _, d := range s.days {
			parts = append(parts, shortDay(d.Day)+" at "+d.StartTime)
		}
		return "every week on " + strings.Join(parts, ", ") + " UTC"
	}
	return "every day at " + s.start + " UTC"
}

// keeps says how long a snapshot is kept: "14 days", "no limit".
func (s scheduleSpec) keeps() string {
	switch s.retention {
	case 0:
		return "no limit"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", s.retention)
}

// afterDisk says what becomes of the snapshots once their disk is deleted.
func (s scheduleSpec) afterDisk() string {
	if s.onDelete == onDeleteApply && s.retention > 0 {
		return "still deleted after " + s.keeps()
	}
	return "kept until you delete them"
}

// schedule is the schedule part of the API shape.
func (s scheduleSpec) schedule() *compute.ResourcePolicySnapshotSchedulePolicySchedule {
	switch s.frequency() {
	case freqHourly:
		return &compute.ResourcePolicySnapshotSchedulePolicySchedule{HourlySchedule: &compute.ResourcePolicyHourlyCycle{HoursInCycle: s.hours, StartTime: s.start}}
	case freqWeekly:
		w := &compute.ResourcePolicyWeeklyCycle{}
		for _, d := range s.days {
			w.DayOfWeeks = append(w.DayOfWeeks, &compute.ResourcePolicyWeeklyCycleDayOfWeek{Day: strings.ToUpper(d.Day), StartTime: d.StartTime})
		}
		return &compute.ResourcePolicySnapshotSchedulePolicySchedule{WeeklySchedule: w}
	}
	return &compute.ResourcePolicySnapshotSchedulePolicySchedule{DailySchedule: &compute.ResourcePolicyDailyCycle{DaysInCycle: 1, StartTime: s.start}}
}

// retentionPolicy is the retention part of the API shape: both of its
// fields, as the API takes them together.
func (s scheduleSpec) retentionPolicy() *compute.ResourcePolicySnapshotSchedulePolicyRetentionPolicy {
	r := &compute.ResourcePolicySnapshotSchedulePolicyRetentionPolicy{MaxRetentionDays: s.retention, OnSourceDiskDelete: schedKeepSnapshots}
	if s.onDelete == onDeleteApply {
		r.OnSourceDiskDelete = schedApplyRetention
	}
	return r
}

// parseStartTime reads --start-time: an hour of the day in UTC, on the
// hour ("18:00", "6:00").
func parseStartTime(v string) (string, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(v), ":")
	hour, err := strconv.Atoi(h)
	if !ok || err != nil || hour < 0 || hour > 23 || len(h) > 2 || m != "00" {
		return "", app.UsageErrf("--start-time %q: expected an hour of the day in UTC, on the hour, such as 18:00", v)
	}
	return fmt.Sprintf("%02d:00", hour), nil
}

// parseEvery reads --every: "day", a number of hours ("6h") or days of the
// week ("mon,thu"). The days carry no start time yet.
func parseEvery(v string) (hours int64, days []scheduleDay, err error) {
	bad := func() (int64, []scheduleDay, error) {
		return 0, nil, app.UsageErrf("--every %q: expected day, a number of hours from 1h to 23h, or days of the week such as mon,thu", v)
	}
	s := strings.ToLower(strings.TrimSpace(v))
	switch s {
	case "":
		return bad()
	case "day", "daily":
		return 0, nil, nil
	}
	if n, ok := strings.CutSuffix(s, "h"); ok {
		if h, err := strconv.Atoi(n); err == nil {
			if h < 1 || h > 23 {
				return bad()
			}
			return int64(h), nil, nil
		}
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		day := ""
		for _, w := range weekdays {
			if lw := strings.ToLower(w); part == lw || part == lw[:3] {
				day = lw
			}
		}
		if day == "" {
			return bad()
		}
		if !seen[day] {
			seen[day] = true
			days = append(days, scheduleDay{Day: day})
		}
	}
	sortDays(days)
	return 0, days, nil
}

// parseOnDelete reads --on-disk-delete.
func parseOnDelete(v string) (string, error) {
	switch s := strings.ToLower(strings.TrimSpace(v)); s {
	case onDeleteKeep, onDeleteApply:
		return s, nil
	}
	return "", app.UsageErrf("--on-disk-delete %q: expected %s or %s", v, onDeleteKeep, onDeleteApply)
}

// parseRetention reads --retention-days.
func parseRetention(v string) (int64, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return 0, app.UsageErrf("--retention-days %q: expected a number of days, 1 or more", v)
	}
	return int64(n), nil
}

// scheduleView is the output shape of a snapshot schedule.
type scheduleView struct {
	Name    string `json:"name" yaml:"name"`
	Profile string `json:"profile" yaml:"profile"`
	Project string `json:"project" yaml:"project"`
	Region  string `json:"region" yaml:"region"`
	Status  string `json:"status" yaml:"status"`
	// Frequency is hourly, daily or weekly. EveryHours is the interval of
	// an hourly schedule, Days are the days of a weekly one. StartTime is
	// the hour (UTC) the snapshots start in; "" for a weekly schedule
	// whose days start at different hours.
	Frequency  string        `json:"frequency" yaml:"frequency"`
	EveryHours int64         `json:"every_hours,omitempty" yaml:"every_hours,omitempty"`
	StartTime  string        `json:"start_time" yaml:"start_time"`
	Days       []scheduleDay `json:"days" yaml:"days"`
	// RetentionDays is how long a snapshot is kept; 0: without limit.
	RetentionDays int64 `json:"retention_days" yaml:"retention_days"`
	// OnDiskDelete says what becomes of the snapshots once their disk is
	// deleted: keep (kept until they are deleted by hand) or
	// apply-retention.
	OnDiskDelete string `json:"on_disk_delete" yaml:"on_disk_delete"`
	// StorageLocations are the locations the schedule names. Without one
	// the snapshots go where the snapshot settings of the project say:
	// StorageDefault is nearest-multi-region, local-region or a location,
	// "" when the settings could not be read.
	StorageLocations []string          `json:"storage_locations" yaml:"storage_locations"`
	StorageDefault   string            `json:"storage_default,omitempty" yaml:"storage_default,omitempty"`
	GuestFlush       bool              `json:"guest_flush" yaml:"guest_flush"`
	SnapshotLabels   map[string]string `json:"snapshot_labels,omitempty" yaml:"snapshot_labels,omitempty"`
	// Disks are the disks the schedule is on.
	Disks             []scheduleDisk `json:"disks" yaml:"disks"`
	Description       string         `json:"description,omitempty" yaml:"description,omitempty"`
	CreationTimestamp string         `json:"creation_timestamp,omitempty" yaml:"creation_timestamp,omitempty"`

	spec scheduleSpec
}

// scheduleFromAPI flattens a snapshot schedule; Profile, Project,
// StorageDefault and Disks are the caller's.
func scheduleFromAPI(p *compute.ResourcePolicy) scheduleView {
	s := specOf(p)
	v := scheduleView{Name: p.Name, Region: lastSegment(p.Region), Status: p.Status, Frequency: s.frequency(), EveryHours: s.hours,
		StartTime: s.sharedStart(), Days: s.days, RetentionDays: s.retention, OnDiskDelete: s.onDelete, StorageLocations: []string{},
		Disks: []scheduleDisk{}, Description: p.Description, CreationTimestamp: p.CreationTimestamp, spec: s}
	if v.Days == nil {
		v.Days = []scheduleDay{}
	}
	if pol := p.SnapshotSchedulePolicy; pol != nil && pol.SnapshotProperties != nil {
		v.StorageLocations = append(v.StorageLocations, pol.SnapshotProperties.StorageLocations...)
		v.GuestFlush = pol.SnapshotProperties.GuestFlush
		v.SnapshotLabels = pol.SnapshotProperties.Labels
	}
	return v
}

// location says where the snapshots are stored: the locations the
// schedule names, else the default of the project.
func (v scheduleView) location() string {
	if len(v.StorageLocations) > 0 {
		return strings.Join(v.StorageLocations, ",")
	}
	switch v.StorageDefault {
	case "":
		return "default"
	case storageNearest:
		return "default (nearest multi-region)"
	case storageLocal:
		return "default (region of the disk)"
	}
	return "default (" + v.StorageDefault + ")"
}

// diskNames are the names of the disks the schedule is on.
func (v scheduleView) diskNames() []string {
	names := make([]string, 0, len(v.Disks))
	for _, d := range v.Disks {
		names = append(names, d.Name)
	}
	return names
}

// isSchedule keeps the resource policies that are snapshot schedules.
func isSchedule(p *compute.ResourcePolicy) bool { return p != nil && p.SnapshotSchedulePolicy != nil }

// schedulesOf are the names of the snapshot schedules a disk has.
func schedulesOf(d *compute.Disk) []string {
	out := []string{}
	for _, u := range d.ResourcePolicies {
		out = append(out, lastSegment(u))
	}
	sort.Strings(out)
	return out
}

// hasSchedule reports whether the disk has the schedule with that URL.
func hasSchedule(d *compute.Disk, policy string) bool {
	for _, u := range d.ResourcePolicies {
		if resourceKey(u) == resourceKey(policy) {
			return true
		}
	}
	return false
}

// disksOn are the disks of a project the schedule is on, by zone and name.
func disksOn(disks []*compute.Disk, policy string) []scheduleDisk {
	out := []scheduleDisk{}
	for _, d := range disks {
		if hasSchedule(d, policy) {
			on := scheduleDisk{Name: d.Name, Zone: lastSegment(d.Zone)}
			if d.Zone == "" {
				on.Region = lastSegment(d.Region)
			}
			out = append(out, on)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Zone != out[j].Zone {
			return out[i].Zone < out[j].Zone
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ------------------------------------------------------------ API

// listSchedules lists the snapshot schedules of the project, of region or
// of every region; unreachable names the regions that could not be read.
func (c *client) listSchedules(ctx context.Context, region string) ([]*compute.ResourcePolicy, []string, error) {
	var out []*compute.ResourcePolicy
	keep := func(items []*compute.ResourcePolicy) {
		for _, p := range items {
			if isSchedule(p) {
				out = append(out, p)
			}
		}
	}
	if region != "" {
		err := c.compute.ResourcePolicies.List(c.project, region).Pages(ctx, func(l *compute.ResourcePolicyList) error {
			keep(l.Items)
			return nil
		})
		if err != nil {
			return nil, nil, computeErr(err)
		}
		return out, nil, nil
	}
	unreachable, err := aggregatedPages(ctx, c.compute.ResourcePolicies.AggregatedList(c.project), func(l *compute.ResourcePolicyAggregatedList) (string, []string) {
		u := l.Unreachables
		for scope, pl := range l.Items {
			if pl.Warning != nil {
				u = append(u, warnedUnreachable(scope, pl.Warning.Code)...)
			}
			keep(pl.ResourcePolicies)
		}
		return l.NextPageToken, u
	})
	if err != nil {
		return nil, nil, computeErr(err)
	}
	return out, unreachable, nil
}

// schedule reads the snapshot schedule of a region; a resource policy of
// another kind with that name is not one.
func (c *client) schedule(ctx context.Context, region, name string) (*compute.ResourcePolicy, error) {
	p, err := c.compute.ResourcePolicies.Get(c.project, region, name).Context(ctx).Do()
	if err != nil {
		return nil, computeErr(err)
	}
	if !isSchedule(p) {
		return nil, fmt.Errorf("%w: resource policy %s of %s is not a snapshot schedule", platform.ErrNotFound, name, region)
	}
	return p, nil
}

// scheduleURL is the path of a schedule of the project as the API takes it.
func (c *client) scheduleURL(region, name string) string {
	return "projects/" + c.project + "/regions/" + region + "/resourcePolicies/" + name
}

// insertSchedule creates a snapshot schedule and waits for the operation.
func (c *client) insertSchedule(ctx context.Context, region string, p *compute.ResourcePolicy) error {
	op, err := c.compute.ResourcePolicies.Insert(c.project, region, p).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitRegionOp(ctx, region, op)
}

// patchSchedule changes the fields of a snapshot schedule that p sets,
// and waits for the operation.
func (c *client) patchSchedule(ctx context.Context, region, name string, p *compute.ResourcePolicy) error {
	p.Name = name
	op, err := c.compute.ResourcePolicies.Patch(c.project, region, name, p).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitRegionOp(ctx, region, op)
}

// deleteSchedule deletes a snapshot schedule and waits for the operation.
func (c *client) deleteSchedule(ctx context.Context, region, name string) error {
	op, err := c.compute.ResourcePolicies.Delete(c.project, region, name).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitRegionOp(ctx, region, op)
}

// addSchedule puts a snapshot schedule of the region of a disk on it, and
// waits for the operation.
func (c *client) addSchedule(ctx context.Context, d *compute.Disk, policy string) error {
	policies := []string{policy}
	if region := lastSegment(d.Region); d.Zone == "" {
		op, err := c.compute.RegionDisks.AddResourcePolicies(c.project, region, d.Name, &compute.RegionDisksAddResourcePoliciesRequest{ResourcePolicies: policies}).Context(ctx).Do()
		if err != nil {
			return computeErr(err)
		}
		return c.waitRegionOp(ctx, region, op)
	}
	zone := lastSegment(d.Zone)
	op, err := c.compute.Disks.AddResourcePolicies(c.project, zone, d.Name, &compute.DisksAddResourcePoliciesRequest{ResourcePolicies: policies}).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// removeSchedule takes a snapshot schedule off a disk, and waits for the
// operation.
func (c *client) removeSchedule(ctx context.Context, d *compute.Disk, policy string) error {
	policies := []string{policy}
	if region := lastSegment(d.Region); d.Zone == "" {
		op, err := c.compute.RegionDisks.RemoveResourcePolicies(c.project, region, d.Name, &compute.RegionDisksRemoveResourcePoliciesRequest{ResourcePolicies: policies}).Context(ctx).Do()
		if err != nil {
			return computeErr(err)
		}
		return c.waitRegionOp(ctx, region, op)
	}
	zone := lastSegment(d.Zone)
	op, err := c.compute.Disks.RemoveResourcePolicies(c.project, zone, d.Name, &compute.DisksRemoveResourcePoliciesRequest{ResourcePolicies: policies}).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// keepSchedules drops from the resource policies of the disks what is not
// a snapshot schedule (a consistency group of disks that are replicated),
// so that no such disk passes for one with a schedule. When the policies
// of the project cannot be read, all of them, the disks stay as they are.
func (c *client) keepSchedules(ctx context.Context, disks ...*compute.Disk) {
	if !slices.ContainsFunc(disks, func(d *compute.Disk) bool { return len(d.ResourcePolicies) > 0 }) {
		return
	}
	policies, unreachable, err := c.listSchedules(ctx, "")
	if err != nil || len(unreachable) > 0 {
		return
	}
	for _, d := range disks {
		d.ResourcePolicies = slices.DeleteFunc(d.ResourcePolicies, func(u string) bool {
			return !slices.ContainsFunc(policies, func(p *compute.ResourcePolicy) bool { return resourceKey(p.SelfLink) == resourceKey(u) })
		})
	}
}

// storageDefault says where the snapshot settings of the project put a
// snapshot that names no location: storageNearest, storageLocal or the
// location they name; "" when they cannot be read.
func (c *client) storageDefault(ctx context.Context) string {
	s, err := c.compute.SnapshotSettings.Get(c.project).Context(ctx).Do()
	if err != nil || s.StorageLocation == nil {
		return ""
	}
	switch s.StorageLocation.Policy {
	case "NEAREST_MULTI_REGION":
		return storageNearest
	case "LOCAL_REGION":
		return storageLocal
	case "SPECIFIC_LOCATIONS":
		names := make([]string, 0, len(s.StorageLocation.Locations))
		for key, l := range s.StorageLocation.Locations {
			if l.Name != "" {
				key = l.Name
			}
			names = append(names, key)
		}
		sort.Strings(names)
		return strings.Join(names, ",")
	}
	return ""
}

// ------------------------------------------------------------ lookup

// locatedSchedule is a snapshot schedule found for a command, with the
// client of the project that holds it. policy is read live.
type locatedSchedule struct {
	c       *client
	profile string
	region  string
	policy  *compute.ResourcePolicy
}

func (l *locatedSchedule) name() string            { return l.policy.Name }
func (l *locatedSchedule) resource() string        { return "snapshot-schedule/" + l.policy.Name }
func (l *locatedSchedule) target() platform.Target { return l.c.at(l.region) }
func (l *locatedSchedule) label() string           { return fmt.Sprintf("%s (%s)", l.policy.Name, l.target()) }
func (l *locatedSchedule) spec() scheduleSpec      { return specOf(l.policy) }
func (l *locatedSchedule) url() string             { return l.c.scheduleURL(l.region, l.policy.Name) }

// regionDisks are the disks of the project of the schedule that are in its
// region, regional ones included: the ones it can be on.
func (l *locatedSchedule) regionDisks(ctx context.Context) ([]*compute.Disk, error) {
	disks, _, err := l.c.disksOfScopes(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []*compute.Disk
	for _, d := range disks {
		if diskRegion(d) == l.region {
			out = append(out, d)
		}
	}
	return out, nil
}

// disksWarned lists the disks of the project of the schedule, with a
// warning for the zones and regions that could not be read: the schedule
// may be on more disks there.
func (l *locatedSchedule) disksWarned(ctx context.Context, rt *app.Runtime) ([]*compute.Disk, error) {
	disks, unreachable, err := l.c.disksOfScopes(ctx, "")
	if err != nil {
		return nil, err
	}
	if len(unreachable) > 0 {
		rt.Infof("warning: %s: the disks of %s could not be read: snapshot schedule %s may be on more disks than shown", l.c.at(""), strings.Join(unreachable, ", "), l.name())
	}
	return disks, nil
}

// view is the view of the schedule; disks are the disks of its project.
func (l *locatedSchedule) view(ctx context.Context, disks []*compute.Disk) scheduleView {
	v := scheduleFromAPI(l.policy)
	v.Profile, v.Project, v.Region = l.profile, l.c.project, l.region
	v.Disks = disksOn(disks, l.url())
	if len(v.StorageLocations) == 0 {
		v.StorageDefault = l.c.storageDefault(ctx)
	}
	return v
}

// scheduleLabel is the label of a schedule in a list to choose from:
// "daily-14d  every day at 18:00 UTC  14 days  asia-east2  project p1
// gcp/lab".
func scheduleLabel(l locatedSchedule) string {
	s := l.spec()
	return prompt.Cells(l.name(), s.when(), "kept "+s.keeps(), l.region, "project "+l.c.project, "gcp/"+l.profile)
}

// schedulesNamed finds the snapshot schedules called name (every one for
// "") in every enabled project of every selected GCP account, in region
// or in every region. searched names the scopes read.
func schedulesNamed(ctx context.Context, rt *app.Runtime, name, region string) ([]locatedSchedule, []string, error) {
	var gaps unreached
	hits, searched, missed, err := walkScopes(ctx, rt, "snapshot schedules", func(ctx context.Context, c *client, sc scope) ([]locatedSchedule, error) {
		var policies []*compute.ResourcePolicy
		if name != "" && region != "" {
			p, err := c.schedule(ctx, region, name)
			if absent(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			policies = []*compute.ResourcePolicy{p}
		} else {
			var unreachable []string
			var err error
			if policies, unreachable, err = c.listSchedules(ctx, region); err != nil {
				return nil, err
			}
			gaps.add(rt, sc, unreachable)
		}
		var out []locatedSchedule
		for _, p := range policies {
			if name == "" || p.Name == name {
				out = append(out, locatedSchedule{c: c, profile: sc.profile, region: lastSegment(p.Region), policy: p})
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
		if a.region != b.region {
			return a.region < b.region
		}
		return a.policy.Name < b.policy.Name
	})
	if missed == nil {
		missed = gaps.err()
	}
	if len(hits) == 0 && missed != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every snapshot schedule: %w", missed)
		}
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where snapshot schedule %q is: %w", name, missed))
	}
	return hits, searched, nil
}

// locateSchedule finds the snapshot schedule called name: one is the
// answer, several are a pick on a terminal and exit code 5 in scripts,
// none is exit code 4.
func locateSchedule(ctx context.Context, rt *app.Runtime, name, region string) (*locatedSchedule, error) {
	if err := checkComputeName(name, "<schedule>"); err != nil {
		return nil, err
	}
	hits, searched, err := schedulesNamed(ctx, rt, name, region)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		where := strings.Join(searched, "; ")
		if region != "" {
			where += ", region " + region
		}
		return nil, fmt.Errorf("%w: snapshot schedule %q in %s", platform.ErrNotFound, name, where)
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, where: h.region, detail: h.spec().when()})
	}
	h, err := app.OneOf(rt, ambiguous("snapshot schedule", name, cands, "--region <region>", ""), hits, scheduleLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// scheduleArg finds the schedule of a command: <schedule> through
// locateSchedule, or, without it on a terminal, a pick of the schedules.
func scheduleArg(ctx context.Context, rt *app.Runtime, args []string, region string) (*locatedSchedule, error) {
	if len(args) > 0 {
		return locateSchedule(ctx, rt, strings.TrimSpace(args[0]), region)
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<schedule> is required")
	}
	hits, _, err := schedulesNamed(ctx, rt, "", region)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: "Snapshot schedule", Arg: "<schedule>", What: "snapshot schedule"}, hits, scheduleLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// scheduleDisks finds the disks of an attach or a detach among the disks
// of the region of the schedule: each name once, a name held in two zones
// of the region needs --zone. A name the region does not hold says where
// else the project holds it.
func (l *locatedSchedule) scheduleDisks(ctx context.Context, names []string, zone string) ([]*compute.Disk, error) {
	if zone != "" && zone != l.region && regionOf(zone) != l.region {
		return nil, app.UsageErrf("--zone %s is not a zone of %s, the region of snapshot schedule %s", zone, l.region, l.name())
	}
	all, _, err := l.c.disksOfScopes(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []*compute.Disk
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if err := checkComputeName(name, "<disk>"); err != nil {
			return nil, err
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		var here []*compute.Disk
		var elsewhere []string
		create := "--disk " + name
		for _, d := range all {
			if d.Name != name {
				continue
			}
			z := diskPlace(d)
			switch {
			case diskRegion(d) != l.region:
				elsewhere = append(elsewhere, z)
				if d.Zone == "" {
					create = "--region " + z
				}
			case zone == "" || z == zone:
				here = append(here, d)
			}
		}
		switch {
		case len(here) == 1:
			out = append(out, here[0])
		case len(here) > 1:
			zones := make([]string, 0, len(here))
			for _, d := range here {
				zones = append(zones, diskPlace(d))
			}
			sort.Strings(zones)
			return nil, fmt.Errorf("%w: disk %q is in %s of %s: pass --zone <zone>", platform.ErrAmbiguous, name, strings.Join(zones, " and "), l.c.at(""))
		case len(elsewhere) > 0:
			sort.Strings(elsewhere)
			return nil, fmt.Errorf("disk %s is in %s, and snapshot schedule %s is of region %s: a schedule is put on the disks of its own region; create one in the region of the disk with `polyctl gcp compute snapshot-schedule create <name> %s`",
				name, strings.Join(elsewhere, ", "), l.name(), l.region, create)
		default:
			where := "region " + l.region
			if zone != "" {
				where = "zone " + zone
			}
			return nil, fmt.Errorf("%w: disk %q in %s of %s, the project of snapshot schedule %s", platform.ErrNotFound, name, where, l.c.at(""), l.name())
		}
	}
	return out, nil
}
