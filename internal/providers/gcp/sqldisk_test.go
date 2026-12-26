package gcp

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// sqlDiskHarness is sqlHarness with an instance of 500GB, db-3, that holds
// 120GB, and a read replica of it.
func sqlDiskHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := sqlHarness(t, flags)
	h.gce.state().sqlSmallestGB = 120
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-3", ReplicaNames: []string{"db-3-replica"},
		Settings: &sqladmin.Settings{Tier: "db-custom-2-7680", DataDiskSizeGb: 500, DataDiskType: "PD_SSD"}})
	h.gce.addSQLRun("db-3", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-31T18:05:00Z")
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-3-replica", InstanceType: sqlReplica, MasterInstanceName: "proj:db-3",
		Settings: &sqladmin.Settings{Tier: "db-custom-2-7680", DataDiskSizeGb: 500, DataDiskType: "PD_SSD"}})
	return h
}

func TestSQLDiskGet(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	var d sqlDiskView
	if err := h.run("sql", "disk", "get", "db-3"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&d)
	if d.SizeGB != 500 || d.MinimumSizeGB == nil || *d.MinimumSizeGB != 120 || d.EstimatedTime != "20 minutes" || !d.AutoResize || d.AutoResizeLimitGB != 0 || d.Note != "" {
		t.Errorf("disk = %+v", d)
	}
	// Of a replica and of a stopped instance Cloud SQL does not say it.
	for name, want := range map[string]string{"db-3-replica": "as the one of its primary, db-3, is", "db-1": "polyctl gcp sql instance start db-1"} {
		h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
		if err := h.run("sql", "disk", "get", name); err != nil {
			t.Fatal(err)
		}
		if h.jsonOut(&d); d.MinimumSizeGB != nil || !strings.Contains(d.Note, want) || !strings.Contains(h.stdout.String(), `"minimum_size_gb": null`) {
			t.Errorf("%s = %+v", name, d)
		}
	}
	if err := h.run("sql", "disk", "get", "nope"); exitClass(err) != "notfound" {
		t.Errorf("unknown = %v", err)
	}
}

// A shrink says that the instance goes down, for how long, and which
// backup there is, before it asks.
func TestSQLDiskShrink(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	for _, c := range []struct{ size, class, want string }{
		{"100", "usage", "can be shrunk to 120GB now, not to 100GB"},
		{"600", "usage", "has 500GB: 600GB is no smaller"},
		{"small", "usage", `"small" is not a size in GB`},
		{"200", "usage", "--yes"},
	} {
		if err := h.run("sql", "disk", "shrink", "db-3", c.size); exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s = %v", c.size, err)
		}
	}
	if err := h.run("sql", "disk", "shrink", "db-3", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "polyctl gcp sql disk get db-3") {
		t.Errorf("without a size = %v", err)
	}
	if err := h.runDry("sql", "disk", "shrink", "db-3", "200"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-3/disk would_update 500GB -> 200GB"}) || len(h.sqlSent()) != 0 {
		t.Errorf("dry run = %q, sent %q", got, h.sqlSent())
	}
	h.gce.state().opPolls = 2
	if err := h.run("sql", "disk", "shrink", "db-3", "200GB", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`POST instances/db-3/performDiskShrink {"targetSizeGb":"200"}`}) {
		t.Errorf("sent = %q", got)
	}
	for _, want := range []string{
		"warning: Cloud SQL instance db-3 is down while its disk is shrunk, and restarts at the end; Google Cloud expects it to take 20 minutes",
		"note: 200GB leaves little room",
		"the newest backup of Cloud SQL instance db-3 is 1700000000001",
		"polyctl gcp sql instance update db-3 --disk-auto-resize-limit <GB>",
		"its read replica db-3-replica keeps the disk it has: polyctl gcp sql disk shrink db-3-replica",
	} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	// The same size again changes nothing and asks nothing.
	if err := h.run("sql", "disk", "shrink", "db-3", "200"); err != nil || !slices.Equal(rows(h.report()), []string{"sql-instance/db-3/disk unchanged 200GB"}) {
		t.Errorf("again = %v, %q", err, rows(h.report()))
	}
	// The replica follows its primary.
	if err := h.run("sql", "disk", "shrink", "db-3-replica", "200", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "leave out <GB>") {
		t.Errorf("replica with a size = %v", err)
	}
	if err := h.run("sql", "disk", "shrink", "db-3-replica", "--yes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); got[len(got)-1] != "POST instances/db-3-replica/performDiskShrink {}" {
		t.Errorf("sent = %q", got)
	}
	if c := h.report().Changes; len(c) != 1 || c[0].Action != platform.UpdateRequested {
		t.Errorf("shrink, not waited for = %+v", c)
	}
	if !strings.Contains(h.stderr.String(), "`polyctl gcp sql operation list db-3-replica` shows how it goes") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if err := h.run("sql", "disk", "shrink", "db-3-replica"); err != nil || !strings.Contains(h.stderr.String(), "shrink that one first") {
		t.Errorf("a replica as large as its primary = %v, %s", err, h.stderr.String())
	}
}

func TestSQLDiskShrinkRefused(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	h.sqlOf("db-3").Settings.ActivationPolicy = sqlStopped
	if err := h.run("sql", "disk", "shrink", "db-3", "200", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "polyctl gcp sql instance start db-3") {
		t.Errorf("stopped = %v", err)
	}
	h.sqlOf("db-3").Settings.ActivationPolicy, h.sqlOf("db-3").Settings.Tier = sqlRunning, "db-g1-small"
	if err := h.run("sql", "disk", "shrink", "db-3", "200", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "shares a core") {
		t.Errorf("shared core = %v", err)
	}
	h.sqlOf("db-3").InstanceType = sqlReadPool
	if err := h.run("sql", "disk", "shrink", "db-3", "200", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "it is a read pool") {
		t.Errorf("read pool = %v", err)
	}
	if len(h.sqlSent()) != 0 {
		t.Errorf("sent = %q", h.sqlSent())
	}
}

// A replica gets the version of its primary with the size, is not shrunk
// to another size than was confirmed, and not at all when it follows a
// replica.
func TestSQLDiskShrinkOfAReplica(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	primary, replica := h.sqlOf("db-3"), h.sqlOf("db-3-replica")
	primary.Settings.DataDiskSizeGb = 200
	primary.DatabaseInstalledVersion, replica.DatabaseInstalledVersion = "MYSQL_8_0_41", "MYSQL_8_0_39"
	const version = "warning: Cloud SQL makes the replica again for this, with the version of its primary: db-3-replica has MYSQL_8_0_39 and gets MYSQL_8_0_41"
	if err := h.runDry("sql", "disk", "shrink", "db-3-replica"); err != nil || !strings.Contains(h.stderr.String(), version) {
		t.Errorf("another version = %v: %s", err, h.stderr.String())
	}
	h.interactive()
	h.rt.Stdin = &meanwhile{change: func() { primary.Settings.DataDiskSizeGb = 300 }}
	if err := h.run("sql", "disk", "shrink", "db-3-replica"); exitClass(err) != "general" || !strings.Contains(err.Error(), "has 300GB by now, not 200GB: the replica was not shrunk") {
		t.Errorf("a primary that grew = %v", err)
	}
	h.nonInteractive()
	primary.InstanceType, primary.MasterInstanceName = sqlReplica, "proj:db-1"
	if err := h.run("sql", "disk", "shrink", "db-3-replica", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "it is a replica of a replica, db-3") {
		t.Errorf("cascading = %v", err)
	}
	if len(h.sqlSent()) != 0 {
		t.Errorf("sent = %q", h.sqlSent())
	}
}

// On a terminal the size is asked for, with one that leaves room proposed.
func TestSQLDiskShrinkAsks(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	p := h.interactive("300")
	h.rt.Stdin = strings.NewReader("n\n")
	if err := h.run("sql", "disk", "shrink", "db-3"); err != nil && exitClass(err) != "declined" && !strings.Contains(err.Error(), "was not shrunk") {
		t.Fatal(err)
	}
	p.Done()
	if q := p.Asked[0]; !strings.Contains(q.Title, "New size of the disk of db-3 in GB, 120 or more (now 500)") {
		t.Errorf("asked %+v", q)
	}
	if !strings.Contains(h.stderr.String(), "Take Cloud SQL instance db-3 (") || !strings.Contains(h.stderr.String(), "from 500GB to 300GB?") || len(h.sqlSent()) != 0 {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

// The list says what runs, for how long, and why something failed, and
// never who asked for it.
func TestSQLOperationList(t *testing.T) {
	h := sqlHarness(t, app.Flags{Output: "table"})
	add := func(h *gcpHarness) {
		for _, op := range []*sqladmin.Operation{
			{OperationType: "BACKUP_VOLUME", Status: sqlOpDone, StartTime: "2026-01-01T18:00:00Z", EndTime: "2026-01-01T18:03:20Z"},
			{OperationType: "UPDATE", Status: sqlOpDone, StartTime: "2026-01-02T01:00:00Z", EndTime: "2026-01-02T01:01:00Z",
				Error: &sqladmin.OperationErrors{Errors: []*sqladmin.OperationError{{Code: "INVALID", Message: "no room"}}}},
			{OperationType: "UPDATE", Status: "RUNNING", StartTime: "2026-01-02T02:00:00Z"},
		} {
			h.gce.addSQLOp("db-1", op)
		}
	}
	add(h)
	if err := h.run("sql", "operation", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	if i, j := strings.Index(out, "RUNNING"), strings.Index(out, "BACKUP_VOLUME"); i < 0 || j < i || !strings.Contains(out, "3m20s") || !strings.Contains(out, "INVALID no room") || strings.Contains(out, "alice") {
		t.Errorf("table:\n%s", out)
	}
	if !strings.Contains(h.stderr.String(), "3 operations of Cloud SQL instance db-1 via gcp/lab, project proj") {
		t.Errorf("title: %s", h.stderr.String())
	}
	h = sqlHarness(t, app.Flags{})
	add(h)
	if err := h.run("sql", "operation", "list", "db-1", "--limit", "1"); err != nil {
		t.Fatal(err)
	}
	var got []sqlOperationView
	if h.jsonOut(&got); len(got) != 1 || got[0].Status != "RUNNING" || got[0].Project != "proj" || strings.Contains(h.stdout.String(), "alice") {
		t.Errorf("newest = %+v", got)
	}
	if !strings.Contains(h.stderr.String(), "the newest 1 operation of Cloud SQL instance db-1") {
		t.Errorf("title: %s", h.stderr.String())
	}
	if err := h.run("sql", "operation", "list", "db-1", "--limit", "0"); exitClass(err) != "usage" {
		t.Errorf("--limit 0 = %v", err)
	}
}

// While an operation runs a terminal shows for how long; a wait that ends
// before it does says that it goes on.
func TestSQLWaitShowsProgress(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	c, _, err := openGCP(t.Context(), h.rt)
	if err != nil {
		t.Fatal(err)
	}
	var line bytes.Buffer
	c.progress = app.NewProgress(&line, func() int { return 0 })
	m := h.gce.state()
	m.opPolls = 2
	op := &sqladmin.Operation{OperationType: "UPDATE"}
	h.gce.addSQLOp("db-3", op)
	if _, err := c.finishSQLOp(t.Context(), op, nil, "sql-instance/db-3", "shrunk", true, sqlShrinkTimeout); err != nil {
		t.Fatal(err)
	}
	if out := line.String(); !strings.Contains(out, "sql-instance/db-3: UPDATE RUNNING, 0s so far") || !strings.HasSuffix(out, "\r\x1b[K") {
		t.Errorf("line = %q", out)
	}
	m.opPolls = 1 << 20
	_, err = c.finishSQLOp(t.Context(), op, nil, "sql-instance/db-3", "shrunk", true, 3*instancePollInterval)
	if err == nil || !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "goes on in Google Cloud: `polyctl gcp sql operation list db-3` shows how it ends") {
		t.Errorf("timeout = %v", err)
	}
}
