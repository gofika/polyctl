package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/platform"
)

// fakeHoursAgo is a moment before the clock of the harness
// (2026-01-01T00:00:00Z).
func fakeHoursAgo(hours float64) string {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Duration(hours * float64(time.Hour))).Format(time.RFC3339)
}

// addBackedUpDisk puts a disk of 30 days into the fake that the schedule
// daily is on, with a snapshot of hours ago.
func (f *fakeCompute) addBackedUpDisk(zone, name string, hours float64) {
	f.addDisk(zone, &compute.Disk{Name: name, SizeGb: 100, CreationTimestamp: fakeHoursAgo(720)})
	f.putOn(zone, name, "daily")
	f.addSnapshot(name+"-snap", zone, name, 100, fakeHoursAgo(hours))
}

// backupHarness is a project without a gap: the boot disk and the disk
// data-1 of app-prod, and the database db-1.
func backupHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, flags, nil)
	h.gce.addSchedule("us-central1", "daily", "18:00", 14)
	h.gce.addBackedUpDisk("us-central1-a", "data-1", 6)
	in := h.gce.addInstance("proj", "us-central1-a", "app-prod", "10.0.0.2", "")
	in.DeletionProtection = true
	h.gce.disks["proj/us-central1-a/app-prod-boot"].CreationTimestamp = fakeHoursAgo(720)
	h.gce.putOn("us-central1-a", "app-prod-boot", "daily")
	h.gce.addSnapshot("app-prod-boot-snap", "us-central1-a", "app-prod-boot", 10, fakeHoursAgo(6))
	in.Disks = append(in.Disks, &compute.AttachedDisk{DeviceName: "data-1", Source: apiBase + "projects/proj/zones/us-central1-a/disks/data-1"})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1", CreateTime: fakeHoursAgo(720)})
	h.gce.addSQLRun("db-1", 11, sqlBackupAutomated, sqlBackupSuccessful, fakeHoursAgo(30))
	h.gce.addSQLRun("db-1", 12, sqlBackupAutomated, sqlBackupSuccessful, fakeHoursAgo(6))
	return h
}

// backupRows runs backup check and returns its rows by name.
func (h *gcpHarness) backupRows(args ...string) (map[string]backupView, error) {
	h.t.Helper()
	err := h.run(append([]string{"backup", "check"}, args...)...)
	var rows []backupView
	h.jsonOut(&rows)
	out := map[string]backupView{}
	for _, v := range rows {
		out[v.Name] = v
	}
	return out, err
}

func TestBackupCheckWithoutAGap(t *testing.T) {
	h := backupHarness(t, app.Flags{})
	rows, err := h.backupRows()
	if err != nil {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	yes, no, age := true, false, 6.0
	want := map[string]backupView{
		"data-1": {Name: "data-1", Profile: "lab", Project: "proj", Location: "us-central1-a", Kind: backupOfDisk, Schedule: "daily", Retention: "14 days",
			Newest: "2025-12-31T18:00:00Z", AgeHours: &age, DeletionProtection: &yes, DeletedWith: []string{}, OK: true, Problems: []string{}},
		"db-1": {Name: "db-1", Profile: "lab", Project: "proj", Location: "us-central1", Kind: backupOfDatabase, Schedule: "daily 18:00 UTC",
			Retention: "7 backups, 7 days of logs", Newest: "2025-12-31T18:00:00Z", AgeHours: &age, DeletionProtection: &no, DeletedWith: []string{}, OK: true, Problems: []string{}},
	}
	boot := want["data-1"]
	boot.Name = "app-prod-boot"
	want[boot.Name] = boot
	got, _ := json.Marshal(rows)
	if w, _ := json.Marshal(want); string(got) != string(w) {
		t.Errorf("rows = %s\nwant   %s", got, w)
	}
	for _, s := range []string{"2 disks and 1 database via gcp/lab, project proj", "no gap: the newest backup of each is at most 26 hours old"} {
		if !strings.Contains(h.stderr.String(), s) {
			t.Errorf("stderr lacks %q:\n%s", s, h.stderr.String())
		}
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("a check wrote %v", w)
	}
}

// Every gap is an error, named in the row it is of; rows with one come
// first.
func TestBackupCheckGaps(t *testing.T) {
	h := backupHarness(t, app.Flags{})
	g := h.gce
	old := fakeHoursAgo(720)
	disk := func(zone, name, created string, snapped float64) {
		g.addDisk(zone, &compute.Disk{Name: name, Id: 42, SizeGb: 10, CreationTimestamp: created})
		if snapped > 0 {
			g.addSnapshot(name+"-snap", zone, name, 10, fakeHoursAgo(snapped))
		}
	}
	disk("us-central1-a", "bare", old, 0)
	disk("us-central1-a", "by-hand", old, 3)
	disk("us-central1-a", "fresh", fakeHoursAgo(2), 0)
	disk("us-central1-a", "fresh-bare", fakeHoursAgo(2), 0)
	disk("us-central1-a", "stale", old, 27)
	disk("us-central1-a", "broken", old, 25)
	disk("us-central1-a", "grouped", old, 3)
	disk("us-central1-a", "again", old, 3)
	disk("us-central1", "wide", old, 0)
	for _, name := range []string{"fresh", "stale", "broken", "again"} {
		g.putOn("us-central1-a", name, "daily")
	}
	// The newest snapshot of broken failed; the one of again is of a
	// deleted disk of that name; the policy of grouped takes no snapshots.
	g.addSnapshot("broken-snap-2", "us-central1-a", "broken", 10, fakeHoursAgo(1))
	g.snapshots["proj/broken-snap-2"].Status = snapshotFailed
	g.snapshots["proj/again-snap"].SourceDiskId = "41"
	g.disks["proj/us-central1-a/grouped"].ResourcePolicies = []string{apiBase + "projects/proj/regions/us-central1/resourcePolicies/group-1"}

	sql := func(name, created string, edit func(*sqladmin.DatabaseInstance)) {
		in := g.addSQL("proj", &sqladmin.DatabaseInstance{Name: name, CreateTime: created})
		if edit != nil {
			edit(in)
		}
	}
	sql("db-off", old, func(in *sqladmin.DatabaseInstance) { in.Settings.BackupConfiguration.Enabled = false })
	sql("db-failed", old, nil)
	g.addSQLRun("db-failed", 21, sqlBackupAutomated, sqlBackupSuccessful, fakeHoursAgo(25))
	g.addSQLRun("db-failed", 22, sqlBackupAutomated, sqlBackupFailed, fakeHoursAgo(1)).Error = &sqladmin.OperationError{Code: "INTERNAL_ERROR"}
	sql("db-stopped", old, func(in *sqladmin.DatabaseInstance) { in.Settings.ActivationPolicy = sqlNeverActive })
	g.addSQLRun("db-stopped", 31, sqlBackupAutomated, sqlBackupSuccessful, fakeHoursAgo(100))
	sql("db-vault", old, func(in *sqladmin.DatabaseInstance) {
		in.Settings.BackupConfiguration = &sqladmin.BackupConfiguration{BackupTier: "ENHANCED"}
	})
	sql("db-new", fakeHoursAgo(3), nil)
	sql("db-1-replica", old, func(in *sqladmin.DatabaseInstance) {
		in.InstanceType, in.MasterInstanceName, in.Settings.BackupConfiguration = sqlReplica, "proj:db-1", nil
	})

	rows, err := h.backupRows()
	want := map[string]string{
		"data-1": "ok", "db-1": "ok",
		"app-prod-boot": "ok",
		"bare":          "no snapshot schedule; no snapshot",
		"by-hand":       "no snapshot schedule",
		"fresh":         "ok: new, no snapshot yet",
		"fresh-bare":    "no snapshot schedule; no snapshot",
		"stale":         "the newest snapshot is older than 26 hours",
		"broken":        "the newest snapshot failed",
		"grouped":       "no snapshot schedule",
		"again":         "no snapshot",
		"wide":          "no snapshot schedule; no snapshot",
		"db-off":        "automated backups are off; no backup",
		"db-failed":     "the newest backup failed (INTERNAL_ERROR)",
		"db-stopped":    "the newest backup is older than 26 hours (the instance is stopped, and no automated backup is taken)",
		"db-vault":      "not known: polyctl does not read the enhanced backups of the Backup and DR Service",
		"db-new":        "ok: new, no backup yet",
		"db-1-replica":  "ok: a replica of db-1",
	}
	for name, w := range want {
		if v, ok := rows[name]; !ok || v.result() != w {
			t.Errorf("%s = %q, want %q", name, v.result(), w)
		}
	}
	if len(rows) != len(want) {
		t.Errorf("%d rows, want %d", len(rows), len(want))
	}
	if rows["wide"].Location != "us-central1" {
		t.Errorf("regional disk = %+v", rows["wide"])
	}
	if exitClass(err) != "general" || err.Error() != "12 of 18 disks and databases have a gap in their backups" {
		t.Errorf("err = %v", err)
	}
	var order []backupView
	h.jsonOut(&order)
	if i := slices.IndexFunc(order, func(v backupView) bool { return v.OK }); i != 12 {
		t.Errorf("the first row without a gap is row %d", i)
	}

	// --max-age is what "older" means.
	if rows, _ = h.backupRows("--max-age", "4h"); rows["data-1"].result() != "the newest snapshot is older than 4 hours" {
		t.Errorf("--max-age 4h: %+v", rows["data-1"])
	}
	// --exclude leaves out names and patterns, and nothing is read of what
	// it leaves out: backups that cannot be read do not fail the check.
	h.gce.fail["/db-off/backupRuns"] = fakeErr{403, "forbidden", "permission denied"}
	args := []string{"--exclude", "db-[ofsv]*", "--exclude", "nothing-*"}
	for _, name := range []string{"bare", "by-hand", "fresh-bare", "stale", "broken", "grouped", "again", "wide"} {
		args = append(args, "--exclude", name)
	}
	if rows, err = h.backupRows(args...); err != nil || len(rows) != 6 {
		t.Errorf("excluded: %v, %d rows", err, len(rows))
	}
	for _, s := range []string{"note: --exclude nothing-* matches no disk or database", "note: 12 disks and databases left out by --exclude"} {
		if !strings.Contains(h.stderr.String(), s) {
			t.Errorf("stderr lacks %q:\n%s", s, h.stderr.String())
		}
	}
}

func TestBackupCheckTable(t *testing.T) {
	h := backupHarness(t, app.Flags{Output: "table"})
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "bare", SizeGb: 10, CreationTimestamp: fakeHoursAgo(720)})
	h.gce.addBackedUpDisk("us-central1-a", "taken-along", 72)
	in := h.gce.addInstance("proj", "us-central1-a", "web-1", "10.0.0.3", "")
	in.Disks = append(in.Disks, &compute.AttachedDisk{AutoDelete: true, DeviceName: "x", Source: apiBase + "projects/proj/zones/us-central1-a/disks/taken-along"})
	if err := h.run("backup", "check"); exitClass(err) != "general" {
		t.Errorf("err = %v", err)
	}
	out := h.stdout.String()
	for _, want := range []string{"NEWEST", "2025-12-31T18:00:00Z", "6h", "3d", "14 days", "no: deleted with web-1", "no snapshot schedule; no snapshot", "none"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "bare") > strings.Index(out, "data-1") {
		t.Errorf("a row with a gap comes first:\n%s", out)
	}
}

// What cannot be read makes the check fail, and the rest is still shown.
func TestBackupCheckPartly(t *testing.T) {
	denied := fakeErr{403, "forbidden", "permission denied"}
	for _, tc := range []struct {
		name  string
		setup func(h *gcpHarness)
		says  string
		rows  int
	}{
		{"snapshots", func(h *gcpHarness) { h.gce.fail["GET /projects/proj/global/snapshots"] = denied }, "could not be read: snapshots (", 3},
		{"schedules", func(h *gcpHarness) { h.gce.fail["aggregated/resourcePolicies"] = denied }, "could not be read: snapshot schedules (", 3},
		{"instances", func(h *gcpHarness) { h.gce.fail["aggregated/instances"] = denied }, "could not be read: instances (", 3},
		{"disks", func(h *gcpHarness) { h.gce.fail["aggregated/disks"] = denied }, "could not be read: disks (", 1},
		{"databases", func(h *gcpHarness) { h.gce.fail["GET /v1/projects/proj/instances"] = denied }, "could not be read: Cloud SQL instances (", 2},
		{"backups", func(h *gcpHarness) { h.gce.fail["/db-1/backupRuns"] = denied }, "could not be read: the backups of db-1 (", 3},
		{"the API of the service account's project", func(h *gcpHarness) {
			h.gce.fail["GET /v1/projects/proj/instances"] = fakeErr{403, "accessNotConfigured", "Cloud SQL Admin API has not been used in project 12 before or it is disabled."}
		}, "could not be read: Cloud SQL instances (", 2},
		{"a region of the databases", func(h *gcpHarness) { h.gce.state().sqlUnreachable = []string{"us-central1"} }, "could not be read: the databases of us-central1", 2},
		{"a zone", func(h *gcpHarness) { h.gce.unreachable = "zones/europe-west1-b" }, "could not be read: the disks of zones/europe-west1-b", 3},
		{"the instances of a zone", func(h *gcpHarness) { h.gce.unreachable = "zones/europe-west1-b" }, "the instances of zones/europe-west1-b", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := backupHarness(t, app.Flags{})
			h.gce.mu.Lock()
			tc.setup(h)
			h.gce.mu.Unlock()
			rows, err := h.backupRows()
			if err == nil || !strings.Contains(err.Error(), "not everything could be read (see the warnings)") {
				t.Errorf("err = %v", err)
			}
			if len(rows) != tc.rows || !strings.Contains(h.stderr.String(), tc.says) {
				t.Errorf("%d rows, want %d\n%s", len(rows), tc.rows, h.stderr.String())
			}
			if d := rows["data-1"]; tc.name == "instances" && (d.DeletionProtection != nil || d.protection() != "-") {
				t.Errorf("protection without the instances = %+v", d)
			}
		})
	}
}

// A project without an API has none of its resources: a note, no failure.
func TestBackupCheckAPIOff(t *testing.T) {
	off := fakeErr{403, "accessNotConfigured", "The API has not been used in project proj before or it is disabled."}
	h := backupHarness(t, app.Flags{})
	h.gce.fail["GET /v1/projects/proj/instances"] = off
	rows, err := h.backupRows()
	if err != nil || len(rows) != 2 {
		t.Errorf("err = %v, rows = %v", err, rows)
	}
	if s := "note: gcp/lab: no databases looked for in project proj: the Cloud SQL Admin API is not enabled there"; !strings.Contains(h.stderr.String(), s) {
		t.Errorf("stderr lacks %q:\n%s", s, h.stderr.String())
	}
	h.gce.fail["aggregated/disks"] = off
	if rows, err = h.backupRows(); err != nil || len(rows) != 0 {
		t.Errorf("err = %v, rows = %v", err, rows)
	}
	if s := h.stderr.String(); !strings.Contains(s, "no disks or databases") || strings.Contains(s, "no gap") {
		t.Errorf("nothing found: %s", s)
	}
}

// The hook hears of each gap by name, and of a check that did not run.
func TestBackupCheckNotifies(t *testing.T) {
	h := backupHarness(t, app.Flags{})
	hook := filepath.Join(t.TempDir(), "hook.json")
	cfg, err := h.rt.Config()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Hooks.OnFailure = "cat > " + app.HookArg(hook)
	heard := func() app.Failure {
		b, err := os.ReadFile(hook)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(hook); err != nil {
			t.Fatal(err)
		}
		var f app.Failure
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, err := h.backupRows(); err != nil {
		t.Fatal(err)
	}
	if err := h.run("backup", "check", "--max-age", "0s"); err == nil {
		t.Error("--max-age 0s is accepted")
	}
	if _, err := os.Stat(hook); err == nil {
		t.Error("the hook was called without a gap")
	}
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "bare", CreationTimestamp: fakeHoursAgo(720)})
	if _, err := h.backupRows(); err == nil {
		t.Fatal("no error for a gap")
	}
	f := heard()
	if f.Event != "gcp.backup.check.failed" || f.Platform != string(platform.GCP) || f.Profile != "lab" ||
		f.Error != "1 of 4 disks and databases has a gap in its backups: disk bare (project proj): no snapshot schedule; no snapshot" {
		t.Errorf("failure = %+v", f)
	}
	h.gce.fail["/db-1/backupRuns"] = fakeErr{500, "backendError", "try again"}
	if _, err := h.backupRows("--exclude", "bare"); err == nil {
		t.Fatal("no error for backups that could not be read")
	}
	if f = heard(); !strings.Contains(f.Error, "database db-1 (project proj): its backups could not be read") ||
		!strings.Contains(f.Error, "could not be read: the backups of db-1 (") || !strings.Contains(f.Error, ") of project proj") {
		t.Errorf("failure = %+v", f)
	}
	// An account that cannot be opened is the failure of the whole check.
	if err := creds.NewFile(h.dir).Delete(creds.Key("lab", string(platform.GCP))); err != nil {
		t.Fatal(err)
	}
	if err := h.run("backup", "check"); err == nil {
		t.Fatal("no error without credentials")
	}
	if f = heard(); f.Event != "gcp.backup.check.failed" || f.Error == "" {
		t.Errorf("failure = %+v", f)
	}
}

func TestBackupCheckUsage(t *testing.T) {
	h := backupHarness(t, app.Flags{})
	for _, args := range [][]string{{"--max-age", "0s"}, {"--max-age", "-1h"}, {"--exclude", "[a"}, {"--exclude", " "}} {
		if err := h.run(append([]string{"backup", "check"}, args...)...); exitClass(err) != "usage" {
			t.Errorf("%v = %v", args, err)
		}
	}
}

// Two accounts make one table; one that does not answer makes the check
// fail, whatever the other one says.
func TestBackupCheckAccounts(t *testing.T) {
	h := backupHarness(t, app.Flags{})
	h.addProfile()
	h.gce.addSQL("other", &sqladmin.DatabaseInstance{Name: "db-9", CreateTime: fakeHoursAgo(2)})
	rows, err := h.backupRows()
	if err != nil || len(rows) != 4 || rows["db-9"].Profile != "prod" || rows["db-9"].Project != "other" {
		t.Errorf("err = %v, rows = %+v\n%s", err, rows, h.stderr.String())
	}
	if err := creds.NewFile(h.dir).Delete(creds.Key("prod", string(platform.GCP))); err != nil {
		t.Fatal(err)
	}
	rows, err = h.backupRows()
	if err == nil || !strings.Contains(err.Error(), "not everything could be read") || len(rows) != 3 ||
		!strings.Contains(h.stderr.String(), "warning: gcp/prod: ") {
		t.Errorf("one login gone: err = %v, %d rows\n%s", err, len(rows), h.stderr.String())
	}
}
