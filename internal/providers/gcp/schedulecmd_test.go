package gcp

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// scheduleHarness is the fake with the data disks data-1 and data-2 in
// us-central1-a, the disk logs in europe-west1-b, and the snapshot
// schedule daily-14d of us-central1 (every day at 18:00 UTC, kept 14
// days) on data-1.
func scheduleHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, flags, nil)
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "data-1", SizeGb: 200, Type: "zones/us-central1-a/diskTypes/pd-ssd"})
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "data-2", SizeGb: 100})
	h.gce.addDisk("europe-west1-b", &compute.Disk{Name: "logs", SizeGb: 50})
	h.gce.addSchedule("us-central1", "daily-14d", "18:00", 14)
	h.gce.putOn("us-central1-a", "data-1", "daily-14d")
	return h
}

// schedulesOn are the names of the schedules a disk of the fake has.
func (h *gcpHarness) schedulesOn(zone, disk string) string {
	h.t.Helper()
	d := h.gce.disk(zone, disk)
	if d == nil {
		h.t.Fatalf("no disk %s in %s", disk, zone)
	}
	return strings.Join(schedulesOf(d), ",")
}

func TestScheduleList(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	// A resource policy of another kind is not a snapshot schedule.
	h.gce.mu.Lock()
	h.gce.schedules["proj/us-central1/spread"] = &compute.ResourcePolicy{Name: "spread", GroupPlacementPolicy: &compute.ResourcePolicyGroupPlacementPolicy{}}
	h.gce.mu.Unlock()
	weekly := h.gce.addSchedule("europe-west1", "weekly", "", 0)
	weekly.SnapshotSchedulePolicy.Schedule = &compute.ResourcePolicySnapshotSchedulePolicySchedule{WeeklySchedule: &compute.ResourcePolicyWeeklyCycle{
		DayOfWeeks: []*compute.ResourcePolicyWeeklyCycleDayOfWeek{{Day: "THURSDAY", StartTime: "10:00"}, {Day: "MONDAY", StartTime: "14:00"}}}}
	weekly.SnapshotSchedulePolicy.RetentionPolicy = nil
	weekly.SnapshotSchedulePolicy.SnapshotProperties = &compute.ResourcePolicySnapshotSchedulePolicySnapshotProperties{StorageLocations: []string{"eu"}}

	if err := h.run("compute", "snapshot-schedule", "list"); err != nil {
		t.Fatal(err)
	}
	var got []scheduleView
	h.jsonOut(&got)
	if len(got) != 2 {
		t.Fatalf("rows = %+v", got)
	}
	w, d := got[0], got[1]
	if d.Name != "daily-14d" || d.Profile != "lab" || d.Project != "proj" || d.Region != "us-central1" || d.Status != "READY" || d.Frequency != "daily" ||
		d.StartTime != "18:00" || d.RetentionDays != 14 || d.OnDiskDelete != "keep" || len(d.StorageLocations) != 0 || d.StorageDefault != "nearest-multi-region" ||
		len(d.Disks) != 1 || d.Disks[0] != (scheduleDisk{Name: "data-1", Zone: "us-central1-a"}) {
		t.Errorf("daily = %+v", d)
	}
	if w.Name != "weekly" || w.Frequency != "weekly" || w.StartTime != "" || w.RetentionDays != 0 || len(w.Disks) != 0 || w.StorageDefault != "" ||
		!slices.Equal(w.StorageLocations, []string{"eu"}) || !slices.Equal(w.Days, []scheduleDay{{Day: "monday", StartTime: "14:00"}, {Day: "thursday", StartTime: "10:00"}}) {
		t.Errorf("weekly = %+v", w)
	}
	// Empty lists are lists in JSON.
	for _, f := range []string{`"days": []`, `"storage_locations": []`, `"disks": []`} {
		if !strings.Contains(h.stdout.String(), f) {
			t.Errorf("JSON lacks %s:\n%s", f, h.stdout.String())
		}
	}

	if err := h.run("compute", "snapshot-schedule", "list", "--region", "us-central1"); err != nil {
		t.Fatal(err)
	}
	got = nil
	h.jsonOut(&got)
	if len(got) != 1 || got[0].Name != "daily-14d" {
		t.Errorf("--region = %+v", got)
	}

	// A table: a schedule on no disk says none, one without retention no
	// limit, and the default location says what the project does.
	schedules := h.gce.schedules
	h = scheduleHarness(t, app.Flags{Output: "table"})
	h.gce.schedules = schedules
	if err := h.run("compute", "snapshot-schedule", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String() + h.stderr.String()
	for _, want := range []string{"2 snapshot schedules", "EVERY", "START-UTC", "KEEP", "ON-DISK-DELETE", "LOCATION", "DISKS",
		"day", "18:00", "14 days", "default (nearest multi-region)", "data-1",
		"mon,thu", "14:00,10:00", "no limit", "eu", "none"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "spread") {
		t.Errorf("a placement policy is listed:\n%s", out)
	}
	h.gce.mu.Lock()
	h.gce.schedules = map[string]*compute.ResourcePolicy{}
	h.gce.mu.Unlock()
	if err := h.run("compute", "snapshot-schedule", "list"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String() + h.stderr.String(); !strings.Contains(out, "no snapshot schedules") {
		t.Errorf("empty list:\n%s", out)
	}
}

func TestScheduleGet(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.gce.putOn("us-central1-a", "data-2", "daily-14d")
	if err := h.run("compute", "snapshot-schedule", "get", "daily-14d"); err != nil {
		t.Fatal(err)
	}
	var v scheduleView
	h.jsonOut(&v)
	if v.Name != "daily-14d" || v.Region != "us-central1" || v.RetentionDays != 14 || v.StorageDefault != "nearest-multi-region" ||
		!slices.Equal(v.Disks, []scheduleDisk{{Name: "data-1", Zone: "us-central1-a"}, {Name: "data-2", Zone: "us-central1-a"}}) {
		t.Errorf("view = %+v", v)
	}
	if !strings.Contains(h.stderr.String(), "snapshot schedule daily-14d") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	if err := h.run("compute", "snapshot-schedule", "get", "nosuch"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), `snapshot schedule "nosuch" in gcp/lab, project proj`) {
		t.Errorf("unknown schedule = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "get", "Bad_Name"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}
	// The snapshot settings cannot be read: the location is the default,
	// whatever it is.
	ht := scheduleHarness(t, app.Flags{Output: "table"})
	ht.gce.putOn("us-central1-a", "data-2", "daily-14d")
	ht.gce.storagePolicy = ""
	if err := ht.run("compute", "snapshot-schedule", "get", "daily-14d", "--region", "us-central1"); err != nil {
		t.Fatal(err)
	}
	out := ht.stdout.String()
	for _, want := range []string{"every day at 18:00 UTC", "14 days", "its snapshots are kept until you delete them", "default", "data-1 (us-central1-a)", "data-2 (us-central1-a)"} {
		if !strings.Contains(out, want) {
			t.Errorf("view lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "nearest") {
		t.Errorf("a default nobody read:\n%s", out)
	}
	// On a terminal, without <schedule>, the schedules are offered.
	h.rt.Flags.NonInteractive = false
	p := h.answer("0")
	if err := h.run("compute", "snapshot-schedule", "get"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "daily-14d") || !strings.Contains(l, "every day at 18:00 UTC") || !strings.Contains(l, "kept 14 days") {
		t.Errorf("offered: %s", l)
	}
}

// disk list and disk get name the schedules of each disk, and say none
// for a disk without one.
func TestDiskShowsSchedules(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	if err := h.run("compute", "disk", "list"); err != nil {
		t.Fatal(err)
	}
	var disks []diskView
	h.jsonOut(&disks)
	by := map[string][]string{}
	for _, d := range disks {
		by[d.Name] = d.SnapshotSchedules
	}
	if !slices.Equal(by["data-1"], []string{"daily-14d"}) || by["data-2"] == nil || len(by["data-2"]) != 0 || len(by["logs"]) != 0 {
		t.Errorf("schedules = %v", by)
	}
	if !strings.Contains(h.stdout.String(), `"snapshot_schedules": []`) {
		t.Errorf("JSON lacks the empty list:\n%s", h.stdout.String())
	}
	h = scheduleHarness(t, app.Flags{Output: "table"})
	if err := h.run("compute", "disk", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	lines := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			lines[f[0]] = line
		}
	}
	if !strings.Contains(out, "SCHEDULE") || !strings.Contains(lines["data-1"], "daily-14d") || !strings.Contains(lines["data-2"], "none") || !strings.Contains(lines["logs"], "none") {
		t.Errorf("table:\n%s", out)
	}
	if err := h.run("compute", "disk", "get", "data-2"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stdout.String(), "snapshot schedules") || !strings.Contains(h.stdout.String(), "none") {
		t.Errorf("disk get:\n%s", h.stdout.String())
	}
}

func TestScheduleCreate(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	create := func(args ...string) error {
		return h.run(append([]string{"compute", "snapshot-schedule", "create"}, args...)...)
	}
	for _, c := range []struct {
		args []string
		text string
	}{
		{[]string{"s1", "--start-time", "18:00", "--retention-days", "7"}, "--region is required"},
		{[]string{"s1", "--region", "us-central1", "--retention-days", "7"}, "--start-time is required"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00"}, "--retention-days is required"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "22:13", "--retention-days", "7"}, "on the hour"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "24:00", "--retention-days", "7"}, "on the hour"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "0"}, "1 or more"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7", "--every", "24h"}, "from 1h to 23h"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7", "--every", "mon,funday"}, "days of the week"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7", "--on-disk-delete", "drop"}, "keep or apply-retention"},
		{[]string{"Bad_Name", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7"}, "not a Compute Engine name"},
		{[]string{"s1", "--disk", "data-1", "--disk", "logs", "--start-time", "18:00", "--retention-days", "7", "--yes"}, "not in one project and region"},
		{[]string{"s1", "--disk", "data-1", "--region", "europe-west1", "--start-time", "18:00", "--retention-days", "7", "--yes"}, "is not the region of disk data-1"},
		{[]string{"s1", "--disk", "data-1", "--start-time", "18:00", "--retention-days", "7"}, "--yes"},
		{[]string{"s1", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7"}, "--yes"},
	} {
		if err := create(c.args...); exitClass(err) != "usage" || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%v = %v, want a usage error with %q", c.args, err, c.text)
		}
	}
	if err := create("daily-14d", "--region", "us-central1", "--start-time", "18:00", "--retention-days", "7"); err == nil ||
		!strings.Contains(err.Error(), "snapshot schedule daily-14d already exists") || !strings.Contains(err.Error(), "every day at 18:00 UTC, kept 14 days") {
		t.Errorf("existing name = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Fatalf("writes = %v", w)
	}

	// A dry run creates nothing.
	if err := h.runDry("compute", "snapshot-schedule", "create", "six-hourly", "--region", "us-central1", "--every", "6h", "--start-time", "0:00", "--retention-days", "7"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"snapshot-schedule/six-hourly would_create every 6 hours from 00:00 UTC, kept 7 days"}) {
		t.Errorf("dry run = %v", got)
	}
	if h.gce.schedule("us-central1", "six-hourly") != nil {
		t.Fatal("a dry run created the schedule")
	}
	// On no disk: created, with what to do next.
	if err := create("six-hourly", "--region", "us-central1", "--every", "6h", "--start-time", "0:00", "--retention-days", "7", "--yes"); err != nil {
		t.Fatal(err)
	}
	p := h.gce.schedule("us-central1", "six-hourly")
	if p == nil || p.SnapshotSchedulePolicy.Schedule.HourlySchedule == nil || p.SnapshotSchedulePolicy.Schedule.HourlySchedule.HoursInCycle != 6 ||
		p.SnapshotSchedulePolicy.Schedule.HourlySchedule.StartTime != "00:00" || p.SnapshotSchedulePolicy.RetentionPolicy.MaxRetentionDays != 7 ||
		p.SnapshotSchedulePolicy.RetentionPolicy.OnSourceDiskDelete != schedKeepSnapshots || p.SnapshotSchedulePolicy.SnapshotProperties != nil {
		t.Errorf("hourly = %+v", p)
	}
	if !strings.Contains(h.stderr.String(), "polyctl gcp compute snapshot-schedule attach six-hourly <disk>") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	// Weekly, stored in one location, the retention kept up after the
	// disk is gone.
	if err := create("weekly", "--region", "us-central1", "--every", "Thu,mon", "--start-time", "20:00", "--retention-days", "30",
		"--on-disk-delete", "apply-retention", "--storage-location", "us", "--description", "the long one", "--yes"); err != nil {
		t.Fatal(err)
	}
	p = h.gce.schedule("us-central1", "weekly")
	if p == nil || p.Description != "the long one" || p.SnapshotSchedulePolicy.Schedule.WeeklySchedule == nil || p.SnapshotSchedulePolicy.RetentionPolicy.OnSourceDiskDelete != schedApplyRetention ||
		!slices.Equal(p.SnapshotSchedulePolicy.SnapshotProperties.StorageLocations, []string{"us"}) {
		t.Fatalf("weekly = %+v", p)
	}
	var days []string
	for _, d := range p.SnapshotSchedulePolicy.Schedule.WeeklySchedule.DayOfWeeks {
		days = append(days, d.Day+" "+d.StartTime)
	}
	if !slices.Equal(days, []string{"MONDAY 20:00", "THURSDAY 20:00"}) {
		t.Errorf("days = %v", days)
	}

	// With --disk: the region and the project of the disks, and the
	// schedule goes on them. A dry run needs no --yes.
	if err := h.runDry("compute", "snapshot-schedule", "create", "daily-30d", "--disk", "data-1", "--disk", "data-2", "--start-time", "18:00", "--retention-days", "30"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{
		"snapshot-schedule/daily-30d would_create every day at 18:00 UTC, kept 30 days",
		"disk/data-1 would_update snapshot schedule daily-30d added",
		"disk/data-2 would_update snapshot schedule daily-30d added"}) {
		t.Errorf("dry run with disks = %v", got)
	}
	if err := create("daily-30d", "--disk", "data-1", "--disk", "data-2", "--disk", "data-1", "--start-time", "18:00", "--retention-days", "30", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{
		"snapshot-schedule/daily-30d created every day at 18:00 UTC, kept 30 days",
		"disk/data-1 updated snapshot schedule daily-30d added",
		"disk/data-2 updated snapshot schedule daily-30d added"}) {
		t.Errorf("report = %v", got)
	}
	if h.gce.schedule("us-central1", "daily-30d") == nil || h.schedulesOn("us-central1-a", "data-1") != "daily-14d,daily-30d" || h.schedulesOn("us-central1-a", "data-2") != "daily-30d" {
		t.Errorf("schedules: data-1 %s, data-2 %s", h.schedulesOn("us-central1-a", "data-1"), h.schedulesOn("us-central1-a", "data-2"))
	}
	// The disk that had a schedule keeps it, and the note says how to
	// take it off.
	if e := h.stderr.String(); !strings.Contains(e, "note: disk data-1 keeps snapshot schedule daily-14d too") ||
		!strings.Contains(e, "polyctl gcp compute snapshot-schedule detach daily-14d data-1") || strings.Contains(e, "disk data-2 keeps") {
		t.Errorf("stderr = %s", e)
	}
}

// On a terminal, snapshot-schedule create asks the region, the name, the
// start time and the retention, then shows them and asks.
func TestScheduleCreateAsks(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.rt.Flags.NonInteractive = false
	h.rt.Stdin = strings.NewReader("y\n")
	p := h.answer("us-central1", "daily-14d", "nightly", "22:13", "22:00", "0", "30")
	if err := h.run("compute", "snapshot-schedule", "create"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := p.Titles(); len(got) != 7 || got[0] != "select:Region of the schedule" || !strings.HasPrefix(got[1], "input:Name of the new snapshot schedule") ||
		!strings.HasPrefix(got[3], "input:Start time") || got[5] != "input:Days a snapshot is kept" {
		t.Fatalf("asked %v", got)
	}
	if s := h.gce.schedule("us-central1", "nightly"); s == nil || specOf(s).when() != "every day at 22:00 UTC" || specOf(s).retention != 30 {
		t.Errorf("schedule = %+v", s)
	}
	// With --disk the plan is shown, and "n" creates nothing.
	h.answer()
	h.rt.Stdin = strings.NewReader("n\n")
	err := h.run("compute", "snapshot-schedule", "create", "long", "--disk", "data-1", "--start-time", "18:00", "--retention-days", "60")
	if exitClass(err) != "nothing" || h.gce.schedule("us-central1", "long") != nil {
		t.Errorf("declined = %v", err)
	}
	if e := h.stderr.String(); !strings.Contains(e, "Create snapshot schedule long and put it on disk data-1?") || !strings.Contains(e, "on disk    data-1 (us-central1-a, 200GB pd-ssd)") {
		t.Errorf("stderr = %s", e)
	}
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "snapshot-schedule", "create", "long", "--disk", "data-1", "--start-time", "18:00", "--retention-days", "60"); err != nil {
		t.Fatal(err)
	}
	if h.schedulesOn("us-central1-a", "data-1") != "daily-14d,long" {
		t.Errorf("data-1 has %s", h.schedulesOn("us-central1-a", "data-1"))
	}
}

// The retention and the rule for deleted disks go in one patch: when
// someone else changes the schedule while the question is open, nothing is
// sent that would set it back.
func TestScheduleUpdateChangedMeanwhile(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.interactive()
	h.rt.Stdin = &meanwhile{change: func() {
		h.gce.mu.Lock()
		defer h.gce.mu.Unlock()
		h.gce.schedules["proj/us-central1/daily-14d"].SnapshotSchedulePolicy.RetentionPolicy.OnSourceDiskDelete = schedApplyRetention
	}}
	err := h.run("compute", "snapshot-schedule", "update", "daily-14d", "--retention-days", "30")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "has changed since you were asked") {
		t.Errorf("err = %v", err)
	}
	if len(h.gce.patches) != 0 {
		t.Errorf("patches = %v", h.gce.patches)
	}
}

// The disks of a zone that cannot be read may have the schedule too, which
// a change says; a schedule that is not found may be in a region that
// cannot be read.
func TestScheduleUnreachable(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.gce.unreachable = "zones/europe-west1-b"
	if err := h.run("compute", "snapshot-schedule", "update", "daily-14d", "--retention-days", "30", "--yes"); err != nil {
		t.Fatal(err)
	}
	if s := "the disks of zones/europe-west1-b could not be read: snapshot schedule daily-14d may be on more disks than shown"; !strings.Contains(h.stderr.String(), s) {
		t.Errorf("stderr lacks %q:\n%s", s, h.stderr.String())
	}
	if err := h.run("compute", "snapshot-schedule", "list"); err != nil || !strings.Contains(h.stderr.String(), "could not be read: zones/europe-west1-b, the disks of zones/europe-west1-b") {
		t.Errorf("list = %v\n%s", err, h.stderr.String())
	}
	h.gce.unreachable = "regions/europe-west1"
	if err := h.run("compute", "snapshot-schedule", "get", "nope"); !errors.Is(err, platform.ErrUnanswered) {
		t.Errorf("get nope = %v", err)
	}
}

func TestScheduleUpdate(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	update := func(args ...string) error {
		return h.run(append([]string{"compute", "snapshot-schedule", "update", "daily-14d"}, args...)...)
	}
	patches := func() []map[string]any {
		h.gce.mu.Lock()
		defer h.gce.mu.Unlock()
		return h.gce.patches
	}
	if err := update(); exitClass(err) != "usage" || !strings.Contains(err.Error(), "nothing to change") {
		t.Errorf("no flag = %v", err)
	}
	if err := update("--retention-days", "30"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("no --yes = %v", err)
	}
	if err := update("--retention-days", "0", "--yes"); exitClass(err) != "usage" {
		t.Errorf("0 days = %v", err)
	}
	if len(patches()) != 0 {
		t.Fatalf("patches = %v", patches())
	}
	// The retention: the two fields of the retention policy, and nothing
	// of the schedule.
	if err := update("--retention-days", "30", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"snapshot-schedule/daily-14d updated kept 14 days -> 30 days"}) {
		t.Errorf("report = %v", got)
	}
	b, _ := json.Marshal(patches()[0])
	if string(b) != `{"name":"daily-14d","snapshotSchedulePolicy":{"retentionPolicy":{"maxRetentionDays":30,"onSourceDiskDelete":"KEEP_AUTO_SNAPSHOTS"}}}` {
		t.Errorf("patch = %s", b)
	}
	if e := h.stderr.String(); !strings.Contains(e, "on disk data-1") || !strings.Contains(e, "The snapshots taken so far keep the retention they were taken with.") {
		t.Errorf("stderr = %s", e)
	}
	// The same again changes nothing and asks nothing.
	if err := update("--retention-days", "30"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); len(got) != 1 || !strings.HasPrefix(got[0], "snapshot-schedule/daily-14d unchanged") || len(patches()) != 1 {
		t.Errorf("unchanged = %v, patches %d", got, len(patches()))
	}
	// A dry run shows the change.
	if err := h.runDry("compute", "snapshot-schedule", "update", "daily-14d", "--start-time", "20:00"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"snapshot-schedule/daily-14d would_update snapshots every day at 18:00 UTC -> every day at 20:00 UTC"}) || len(patches()) != 1 {
		t.Errorf("dry run = %v", got)
	}
	// How often, with the start time it had; and the rule of a deleted
	// disk.
	if err := update("--every", "12h", "--on-disk-delete", "apply-retention", "--yes"); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(patches()[1])
	if string(b) != `{"name":"daily-14d","snapshotSchedulePolicy":{"retentionPolicy":{"maxRetentionDays":30,"onSourceDiskDelete":"APPLY_RETENTION_POLICY"},"schedule":{"hourlySchedule":{"hoursInCycle":12,"startTime":"18:00"}}}}` {
		t.Errorf("patch = %s", b)
	}
	if s := specOf(h.gce.schedule("us-central1", "daily-14d")); s.when() != "every 12 hours from 18:00 UTC" || s.onDelete != onDeleteApply || s.afterDisk() != "still deleted after 30 days" {
		t.Errorf("spec = %+v", s)
	}
	// To days of the week, at a new hour.
	if err := update("--every", "sat", "--start-time", "3:00", "--yes"); err != nil {
		t.Fatal(err)
	}
	if s := specOf(h.gce.schedule("us-central1", "daily-14d")); s.when() != "every week on sat at 03:00 UTC" {
		t.Errorf("weekly = %s", s.when())
	}

	// On a terminal, without a flag: what to change is chosen, the
	// change shown, and "n" leaves the schedule alone.
	h.rt.Flags.NonInteractive = false
	p := h.answer("retention-days", "45")
	h.rt.Stdin = strings.NewReader("n\n")
	if err := update(); exitClass(err) != "nothing" || len(patches()) != 3 {
		t.Errorf("declined = %v, patches %d", err, len(patches()))
	}
	p.Done()
	if e := h.stderr.String(); !strings.Contains(e, "Change snapshot schedule daily-14d (") || !strings.Contains(e, "which is on disk data-1?") {
		t.Errorf("stderr = %s", e)
	}
	p = h.answer("retention-days", "45")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := update(); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if s := specOf(h.gce.schedule("us-central1", "daily-14d")); s.retention != 45 {
		t.Errorf("retention = %d", s.retention)
	}
}

// A schedule without a retention cannot apply one to the snapshots of a
// deleted disk; one whose days start at different hours needs the hour to
// change how often it runs.
func TestScheduleUpdateRefusals(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	s := h.gce.addSchedule("us-central1", "odd", "", 0)
	s.SnapshotSchedulePolicy.RetentionPolicy = nil
	s.SnapshotSchedulePolicy.Schedule = &compute.ResourcePolicySnapshotSchedulePolicySchedule{WeeklySchedule: &compute.ResourcePolicyWeeklyCycle{
		DayOfWeeks: []*compute.ResourcePolicyWeeklyCycleDayOfWeek{{Day: "MONDAY", StartTime: "14:00"}, {Day: "FRIDAY", StartTime: "10:00"}}}}
	if err := h.run("compute", "snapshot-schedule", "update", "odd", "--on-disk-delete", "apply-retention", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "needs --retention-days") {
		t.Errorf("apply-retention without retention = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "update", "odd", "--every", "day", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--every needs --start-time too") {
		t.Errorf("--every without an hour = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "update", "odd", "--every", "day", "--start-time", "9:00", "--retention-days", "7", "--on-disk-delete", "apply-retention", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := specOf(h.gce.schedule("us-central1", "odd")); got.when() != "every day at 09:00 UTC" || got.retention != 7 || got.onDelete != onDeleteApply {
		t.Errorf("spec = %+v", got)
	}
}

func TestScheduleDelete(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.gce.addSchedule("us-central1", "unused", "02:00", 3)
	// On a disk: refused, with the command that takes it off.
	err := h.run("compute", "snapshot-schedule", "delete", "daily-14d", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "is on disk data-1") || !strings.Contains(err.Error(), "polyctl gcp compute snapshot-schedule detach daily-14d data-1") {
		t.Errorf("in use = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "delete", "unused"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("no --yes = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "delete", "nosuch", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("unknown = %v", err)
	}
	if err := h.runDry("compute", "snapshot-schedule", "delete", "unused"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"snapshot-schedule/unused would_delete every day at 02:00 UTC, kept 3 days"}) || h.gce.schedule("us-central1", "unused") == nil {
		t.Errorf("dry run = %v", got)
	}
	if err := h.run("compute", "snapshot-schedule", "delete", "unused", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"snapshot-schedule/unused deleted every day at 02:00 UTC, kept 3 days"}) || h.gce.schedule("us-central1", "unused") != nil {
		t.Errorf("report = %v", got)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"DELETE resourcePolicies/unused"}) {
		t.Errorf("writes = %v", w)
	}
	if !strings.Contains(h.stderr.String(), "The snapshots it took are kept") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
}

func TestScheduleAttachDetach(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	run := func(args ...string) error {
		return h.run(append([]string{"compute", "snapshot-schedule"}, args...)...)
	}
	if err := run("attach", "daily-14d"); err == nil {
		t.Errorf("no disk = %v", err)
	}
	if err := run("attach", "daily-14d", "data-2"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("no --yes = %v", err)
	}
	// A disk of another region is told so, with the way out; an unknown
	// one is not found.
	if err := run("attach", "daily-14d", "logs", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "disk logs is in europe-west1-b") ||
		!strings.Contains(err.Error(), "polyctl gcp compute snapshot-schedule create <name> --disk logs") {
		t.Errorf("other region = %v", err)
	}
	if err := run("attach", "daily-14d", "nosuch", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("unknown disk = %v", err)
	}
	if err := run("attach", "daily-14d", "data-2", "--zone", "europe-west1-b", "--yes"); exitClass(err) != "usage" {
		t.Errorf("zone of another region = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Fatalf("writes = %v", w)
	}
	if err := h.runDry("compute", "snapshot-schedule", "attach", "daily-14d", "data-2"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"disk/data-2 would_update snapshot schedule daily-14d added"}) || h.schedulesOn("us-central1-a", "data-2") != "" {
		t.Errorf("dry run = %v", got)
	}
	// One disk gets it, the one that has it is left as it is.
	if err := run("attach", "daily-14d", "data-2", "data-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{
		"disk/data-2 updated snapshot schedule daily-14d added",
		"disk/data-1 unchanged has snapshot schedule daily-14d already"}) {
		t.Errorf("report = %v", got)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST disks/data-2/addResourcePolicies"}) {
		t.Errorf("writes = %v", w)
	}
	if h.schedulesOn("us-central1-a", "data-2") != "daily-14d" {
		t.Errorf("data-2 has %q", h.schedulesOn("us-central1-a", "data-2"))
	}
	// Nothing to do asks nothing.
	if err := run("attach", "daily-14d", "data-1"); err != nil {
		t.Errorf("already on = %v", err)
	}

	// Detach: a disk left without a schedule is warned about.
	if err := run("detach", "daily-14d", "data-1", "logs", "--yes"); exitClass(err) != "general" {
		t.Errorf("detach of another region = %v", err)
	}
	if err := run("detach", "daily-14d", "data-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"disk/data-1 updated snapshot schedule daily-14d removed"}) || h.schedulesOn("us-central1-a", "data-1") != "" {
		t.Errorf("report = %v", got)
	}
	if !strings.Contains(h.stderr.String(), "warning: disk data-1 is left without a snapshot schedule") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	if err := run("detach", "daily-14d", "data-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"disk/data-1 unchanged does not have snapshot schedule daily-14d"}) {
		t.Errorf("not on = %v", got)
	}
	// A disk that keeps another schedule is not warned about.
	h.gce.addSchedule("us-central1", "hourly", "00:00", 2)
	h.gce.putOn("us-central1-a", "data-2", "hourly")
	if err := run("detach", "daily-14d", "data-2", "--yes"); err != nil {
		t.Fatal(err)
	}
	if e := h.stderr.String(); strings.Contains(e, "warning:") || !strings.Contains(e, "note: disk data-2 keeps snapshot schedule hourly") {
		t.Errorf("stderr = %s", e)
	}

	// A name in two zones of the region needs --zone.
	h.gce.addDisk("us-central1-b", &compute.Disk{Name: "data-2", SizeGb: 10})
	if err := run("attach", "daily-14d", "data-2", "--yes"); exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "us-central1-a and us-central1-b") {
		t.Errorf("two zones = %v", err)
	}
	if err := run("attach", "daily-14d", "data-2", "--zone", "us-central1-b", "--yes"); err != nil {
		t.Fatal(err)
	}
	if h.schedulesOn("us-central1-b", "data-2") != "daily-14d" || h.schedulesOn("us-central1-a", "data-2") != "hourly" {
		t.Errorf("--zone: a %q, b %q", h.schedulesOn("us-central1-a", "data-2"), h.schedulesOn("us-central1-b", "data-2"))
	}

	// On a terminal, without <disk>: attach offers the disks of the
	// region without the schedule, detach the ones it is on.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("data-1"))
	h.rt.Stdin = strings.NewReader("y\n")
	if err := run("attach", "daily-14d"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "data-1") || !strings.Contains(l, "schedules hourly") || strings.Contains(l, "logs") || strings.Contains(l, "10GB") {
		t.Errorf("offered: %s", l)
	}
	if e := h.stderr.String(); !strings.Contains(e, "Put snapshot schedule daily-14d (") || !strings.Contains(e, "on disk data-1?") {
		t.Errorf("stderr = %s", e)
	}
	p = h.answer(prompttest.Label("200GB"))
	h.rt.Stdin = strings.NewReader("n\n")
	if err := run("detach", "daily-14d"); exitClass(err) != "nothing" || h.schedulesOn("us-central1-a", "data-1") != "daily-14d" {
		t.Errorf("declined detach = %v", err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "100GB") || !strings.Contains(l, "200GB") {
		t.Errorf("offered: %s", l)
	}
}

func TestScheduleWords(t *testing.T) {
	for _, c := range []struct{ in, want string }{{"18:00", "18:00"}, {"6:00", "06:00"}, {" 0:00 ", "00:00"}, {"23:00", "23:00"}} {
		if got, err := parseStartTime(c.in); err != nil || got != c.want {
			t.Errorf("parseStartTime(%q) = %q, %v", c.in, got, err)
		}
	}
	for _, bad := range []string{"", "18", "18:30", "24:00", "-1:00", "018:00", "a:00"} {
		if _, err := parseStartTime(bad); err == nil {
			t.Errorf("parseStartTime(%q) passes", bad)
		}
	}
	for _, c := range []struct {
		in    string
		hours int64
		days  string
	}{{"day", 0, ""}, {"Daily", 0, ""}, {"1h", 1, ""}, {"23h", 23, ""}, {"sun,mon,Monday", 0, "monday,sunday"}} {
		hours, days, err := parseEvery(c.in)
		var names []string
		for _, d := range days {
			names = append(names, d.Day)
		}
		if err != nil || hours != c.hours || strings.Join(names, ",") != c.days {
			t.Errorf("parseEvery(%q) = %d, %v, %v", c.in, hours, names, err)
		}
	}
	for _, bad := range []string{"", "0h", "24h", "week", "mon,", "2d"} {
		if _, _, err := parseEvery(bad); err == nil {
			t.Errorf("parseEvery(%q) passes", bad)
		}
	}
	if got := diskWords([]string{"a", "b", "c"}); got != "disks a, b and c" {
		t.Errorf("diskWords = %q", got)
	}
	if got := (scheduleSpec{hours: 1, start: "00:00"}).when(); got != "every hour from 00:00 UTC" {
		t.Errorf("hourly = %q", got)
	}
	if got := (scheduleSpec{retention: 1}).keeps(); got != "1 day" {
		t.Errorf("keeps = %q", got)
	}
	// plainUsage is what an input prompt says about a value it refuses.
	_, err := parseStartTime("22:13")
	if got := plainUsage(err).Error(); got != "expected an hour of the day in UTC, on the hour, such as 18:00" {
		t.Errorf("plainUsage = %q", got)
	}
}

// A regional disk, replicated in two zones, takes a schedule of its region
// like any other disk; the lists of schedules name it with its region.
func TestScheduleOnARegionalDisk(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.gce.addDisk("us-central1", &compute.Disk{Name: "wide", SizeGb: 200})
	h.gce.addDisk("europe-west1", &compute.Disk{Name: "far", SizeGb: 200})
	if err := h.run("compute", "snapshot-schedule", "attach", "daily-14d", "wide", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.schedulesOn("us-central1", "wide"); got != "daily-14d" {
		t.Errorf("schedules of wide = %q", got)
	}
	if err := h.run("compute", "snapshot-schedule", "get", "daily-14d"); err != nil {
		t.Fatal(err)
	}
	var v scheduleView
	h.jsonOut(&v)
	if want := []scheduleDisk{{Name: "wide", Region: "us-central1"}, {Name: "data-1", Zone: "us-central1-a"}}; !slices.Equal(v.Disks, want) {
		t.Errorf("disks = %+v, want %+v", v.Disks, want)
	}
	// A schedule on a regional disk alone is not free to be deleted.
	if err := h.run("compute", "snapshot-schedule", "detach", "daily-14d", "data-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "snapshot-schedule", "delete", "daily-14d", "--yes"); err == nil || !strings.Contains(err.Error(), "is on disk wide") {
		t.Errorf("delete = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "attach", "daily-14d", "far", "--yes"); err == nil ||
		!strings.Contains(err.Error(), "disk far is in europe-west1,") || !strings.Contains(err.Error(), "create <name> --region europe-west1`") {
		t.Errorf("a disk of another region = %v", err)
	}
	// The name of a zonal disk too: --zone tells them apart, the region
	// standing for the regional one.
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "wide", SizeGb: 10})
	if err := h.run("compute", "snapshot-schedule", "detach", "daily-14d", "wide", "--yes"); exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "us-central1 and us-central1-a") {
		t.Errorf("two disks of one name = %v", err)
	}
	if err := h.run("compute", "snapshot-schedule", "detach", "daily-14d", "wide", "--zone", "us-central1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.schedulesOn("us-central1", "wide"); got != "" {
		t.Errorf("schedules of wide = %q", got)
	}
}

// A resource policy that takes no snapshots, the consistency group of
// replicated disks, does not pass for a schedule.
func TestDiskWithAnotherPolicyHasNoSchedule(t *testing.T) {
	h := scheduleHarness(t, app.Flags{})
	h.gce.mu.Lock()
	group := apiBase + "projects/proj/regions/us-central1/resourcePolicies/group-1"
	for _, name := range []string{"data-1", "data-2"} {
		d := h.gce.disks["proj/us-central1-a/"+name]
		d.ResourcePolicies = append(d.ResourcePolicies, group)
	}
	h.gce.mu.Unlock()
	if err := h.run("compute", "disk", "list"); err != nil {
		t.Fatal(err)
	}
	var disks []diskView
	h.jsonOut(&disks)
	by := map[string]string{}
	for _, d := range disks {
		by[d.Name] = strings.Join(d.SnapshotSchedules, ",")
	}
	if by["data-1"] != "daily-14d" || by["data-2"] != "" {
		t.Errorf("schedules = %v", by)
	}
	if err := h.run("compute", "disk", "get", "data-2"); err != nil || !strings.Contains(h.stdout.String(), `"snapshot_schedules": []`) {
		t.Errorf("disk get: %v\n%s", err, h.stdout.String())
	}
	if err := h.run("compute", "snapshot-schedule", "detach", "daily-14d", "data-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "warning: disk data-1 is left without a snapshot schedule") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
}
