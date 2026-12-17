package gcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestSnapshotCreate(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	// Named after the disk and the UTC time; returns once requested.
	if err := h.run("compute", "snapshot", "create", "--disk", "app-prod-boot"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST snapshots"}) {
		t.Errorf("writes = %v", w)
	}
	h.gce.mu.Lock()
	s := h.gce.snapshots["proj/app-prod-boot-20260101-000000"]
	h.gce.mu.Unlock()
	if s == nil || !strings.HasSuffix(s.SourceDisk, "projects/proj/zones/us-central1-a/disks/app-prod-boot") {
		t.Fatalf("snapshot = %+v", s)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"snapshot/app-prod-boot-20260101-000000 created of disk app-prod-boot (us-central1-a, 120GB pd-balanced); CREATING"}) {
		t.Errorf("report = %v", rows)
	}
	stderr := h.stderr.String()
	if !strings.Contains(stderr, "disk app-prod-boot is in use by running instance app-prod") || !strings.Contains(stderr, "is being taken") {
		t.Errorf("stderr: %s", stderr)
	}

	// The same name again is refused; --disk is required in scripts; a
	// dry run writes nothing.
	if err := h.run("compute", "snapshot", "create", "app-prod-boot-20260101-000000", "--disk", "app-prod-boot"); exitClass(err) != "general" ||
		!strings.Contains(err.Error(), "already exists") {
		t.Errorf("same name = %v", err)
	}
	if err := h.run("compute", "snapshot", "create", "x"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--disk is required") {
		t.Errorf("without --disk = %v", err)
	}
	if err := h.run("compute", "snapshot", "create", "Bad_Name", "--disk", "spare"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}
	if err := h.runDry("compute", "snapshot", "create", "dry", "--disk", "spare"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}

	// --wait waits until the snapshot is READY.
	if err := h.run("compute", "snapshot", "create", "spare-1", "--disk", "spare", "--wait"); err != nil {
		t.Fatal(err)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"snapshot/spare-1 created of disk spare (us-central1-b, 30GB pd-balanced); READY"}) {
		t.Errorf("report = %v", rows)
	}
	if strings.Contains(h.stderr.String(), "in use by running instance") {
		t.Errorf("a detached disk is noted: %s", h.stderr.String())
	}
	// A snapshot that fails ends the wait with an error.
	h.gce.stuck["snapshot"] = snapshotFailed
	if err := h.run("compute", "snapshot", "create", "spare-2", "--disk", "spare", "--wait"); exitClass(err) != "general" {
		t.Errorf("failed snapshot = %v", err)
	}
	delete(h.gce.stuck, "snapshot")

	// On a terminal, without --disk, the disk is chosen from a list.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("app-prod-disk"))
	if err := h.run("compute", "snapshot", "create", "data-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	h.gce.mu.Lock()
	s = h.gce.snapshots["proj/data-1"]
	h.gce.mu.Unlock()
	if s == nil || !strings.HasSuffix(s.SourceDisk, "/disks/app-prod-disk") {
		t.Errorf("picked = %+v", s)
	}
}

// The default name keeps the stamp whole when the disk's name is long.
func TestSnapshotNameFits(t *testing.T) {
	diskHarness(t, app.Flags{}) // its clock
	long := strings.Repeat("a", 50) + "-" + strings.Repeat("b", 12)
	got := snapshotName(long)
	if len(got) > 63 || !strings.HasSuffix(got, "-20260101-000000") || !instanceNameRe.MatchString(got) {
		t.Errorf("snapshotName(%q) = %q", long, got)
	}
}

func TestSnapshotList(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.gce.addSnapshot("boot-old", "us-central1-a", "app-prod-boot", 120, fakeDiskTime(1))
	h.gce.addSnapshot("boot-new", "us-central1-a", "app-prod-boot", 120, fakeDiskTime(9))
	h.gce.addSnapshot("spare-1", "us-central1-b", "spare", 30, fakeDiskTime(5))
	if err := h.run("compute", "snapshot", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []snapshotView
	h.jsonOut(&rows)
	var names []string
	for _, r := range rows {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, []string{"boot-new", "spare-1", "boot-old"}) {
		t.Errorf("order = %v", names)
	}
	if r := rows[0]; r.Profile != "lab" || r.Project != "proj" || r.Disk != "app-prod-boot" || r.DiskZone != "us-central1-a" || r.DiskSizeGB != 120 || r.Status != "READY" {
		t.Errorf("row = %+v", r)
	}
	// --disk keeps the snapshots of that disk, --zone those of its zone.
	if err := h.run("compute", "snapshot", "list", "--disk", "app-prod-boot"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&rows)
	if len(rows) != 2 || rows[0].Name != "boot-new" {
		t.Errorf("--disk = %+v", rows)
	}
	if err := h.run("compute", "snapshot", "list", "--zone", "us-central1-b"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&rows)
	if len(rows) != 1 || rows[0].Name != "spare-1" {
		t.Errorf("--zone = %+v", rows)
	}
	// A table: the project folds into the heading.
	h = diskHarness(t, app.Flags{Output: "table"})
	h.gce.addSnapshot("boot-new", "us-central1-a", "app-prod-boot", 120, fakeDiskTime(9))
	if err := h.run("compute", "snapshot", "list", "--disk", "app-prod-boot"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "NAME      DISK           SIZE   STATUS  CREATED                        LOCATION") ||
		!strings.Contains(out, "boot-new  app-prod-boot  120GB  READY   2026-11-09T00:00:00.000-08:00  asia") {
		t.Errorf("table:\n%s", out)
	}
	if !strings.Contains(h.stderr.String(), "1 snapshot via gcp/lab, project proj, disk app-prod-boot") {
		t.Errorf("heading: %s", h.stderr.String())
	}
}

func TestSnapshotDelete(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.gce.addSnapshot("spare-1", "us-central1-b", "spare", 30, fakeDiskTime(5))
	h.gce.addSnapshot("gone-1", "us-central1-b", "gone", 10, fakeDiskTime(6))
	if err := h.run("compute", "snapshot", "delete", "nosuch", "--yes"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), `snapshot "nosuch" in gcp/lab, project proj`) {
		t.Errorf("missing = %v", err)
	}
	if err := h.run("compute", "snapshot", "delete", "spare-1"); exitClass(err) != "usage" {
		t.Errorf("without --yes = %v", err)
	}
	// The snapshot of a disk that is gone is the last copy of its data.
	if err := h.runDry("compute", "snapshot", "delete", "gone-1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "WARNING: disk gone no longer exists") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	if err := h.run("compute", "snapshot", "delete", "spare-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.stderr.String(), "no longer exists") {
		t.Errorf("a disk that is there is called gone: %s", h.stderr.String())
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"DELETE snapshots/spare-1"}) {
		t.Errorf("writes = %v", w)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"snapshot/spare-1 deleted of disk spare"}) {
		t.Errorf("report = %v", rows)
	}
	// On a terminal, without <snapshot>, the snapshots are offered.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("gone-1"))
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "snapshot", "delete"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	h.gce.mu.Lock()
	left := len(h.gce.snapshots)
	h.gce.mu.Unlock()
	if left != 0 {
		t.Errorf("%d snapshots left", left)
	}
}
