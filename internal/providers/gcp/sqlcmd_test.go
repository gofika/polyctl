package gcp

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
)

// sqlHarness is a harness with two Cloud SQL instances in project proj:
// db-1, a MySQL primary with backups, and db-2, a PostgreSQL instance
// that is highly available, protected and not backed up.
func sqlHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, flags, nil)
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1", RootPassword: "never-shown", ConnectionName: "proj:us-central1:db-1",
		IpAddresses: []*sqladmin.IpMapping{{Type: "PRIVATE", IpAddress: "10.0.0.5"}, {Type: "OUTGOING", IpAddress: "203.0.113.9"}}})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2", DatabaseVersion: "POSTGRES_17", SecondaryGceZone: "us-central1-b",
		IpAddresses: []*sqladmin.IpMapping{{Type: "PRIVATE", IpAddress: "10.0.0.6"}, {Type: "PRIMARY", IpAddress: "203.0.113.20"}},
		Settings: &sqladmin.Settings{Tier: "db-custom-4-15360", AvailabilityType: "REGIONAL", DataDiskSizeGb: 200, DataDiskType: "PD_SSD",
			DeletionProtectionEnabled: true, RetainBackupsOnDelete: true, FinalBackupConfig: &sqladmin.FinalBackupConfig{Enabled: true, RetentionDays: 30},
			BackupConfiguration: &sqladmin.BackupConfiguration{Enabled: false}}})
	return h
}

func TestSQLInstanceList(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []sqlInstanceView
	h.jsonOut(&rows)
	if len(rows) != 2 || rows[0].Name != "db-1" || rows[1].Name != "db-2" {
		t.Fatalf("rows = %+v", rows)
	}
	a, b := rows[0], rows[1]
	if !slices.Equal(a.PrivateIPs, []string{"10.0.0.5"}) || len(a.PublicIPs) != 0 || a.Project != "proj" || a.Profile != "lab" {
		t.Errorf("db-1 = %+v", a)
	}
	if !a.Backup.Enabled || a.Backup.StartTime != "18:00" || a.Backup.RetainedBackups != 7 || !a.Backup.PointInTimeRecovery || a.Backup.LogRetentionDays != 7 ||
		a.HighAvailability || a.DeletionProtection || a.Backup.RetainedAfterDelete {
		t.Errorf("db-1 protection = %+v", a)
	}
	if b.Backup.Enabled || !b.HighAvailability || !b.DeletionProtection || !b.Backup.RetainedAfterDelete || !b.Backup.FinalBackup ||
		b.Backup.FinalBackupRetentionDays != 30 || !slices.Equal(b.PublicIPs, []string{"203.0.113.20"}) {
		t.Errorf("db-2 = %+v", b)
	}
	// Neither a password nor a connection string leaves the command.
	for _, secret := range []string{"never-shown", "proj:us-central1:db-1", "root_password", "connection"} {
		if strings.Contains(h.stdout.String(), secret) {
			t.Errorf("stdout holds %q:\n%s", secret, h.stdout.String())
		}
	}
	if !strings.Contains(h.stderr.String(), "2 Cloud SQL instances via gcp/lab, project proj") {
		t.Errorf("title: %s", h.stderr.String())
	}
}

func TestSQLInstanceListTable(t *testing.T) {
	h := sqlHarness(t, app.Flags{Output: "table"})
	if err := h.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{"PRIVATE_IP", "10.0.0.5", "18:00 UTC, keeps 7", "7 days", "off"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	// No instance: the title says so, once.
	h2 := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	if err := h2.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if got := h2.stdout.String() + h2.stderr.String(); strings.Count(got, "no Cloud SQL instances") != 1 {
		t.Errorf("empty list: %q", got)
	}
}

func TestSQLInstanceGet(t *testing.T) {
	h := sqlHarness(t, app.Flags{Output: "table"})
	if err := h.run("sql", "instance", "get", "db-2"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{"POSTGRES_17", "yes: standby in us-central1-b", "automated backups", "kept", "taken when the instance is deleted, kept 30 days",
		"10.0.0.6", "203.0.113.20", "200GB PD_SSD"} {
		if !strings.Contains(out, want) {
			t.Errorf("get lacks %q:\n%s", want, out)
		}
	}
	if err := h.run("sql", "instance", "get", "db-1"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"on: daily, in the 4 hours from 18:00 UTC", "the newest 7 automated backups", "on: any moment of the last 7 days", "deleted with the instance"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("get lacks %q:\n%s", want, h.stdout.String())
		}
	}
	if err := h.run("sql", "instance", "get", "nope"); exitClass(err) != "notfound" {
		t.Errorf("missing instance = %v", err)
	}
	if err := h.run("sql", "instance", "get", "Bad_Name"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}
	if err := h.run("sql", "instance", "get"); err == nil {
		t.Error("no name in a script is accepted")
	}
}

func TestSQLBackupList(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQLRun("db-1", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-30T18:05:00.000Z")
	failed := h.gce.addSQLRun("db-1", 1700000000002, sqlBackupAutomated, sqlBackupFailed, "2025-12-31T18:05:00.000Z")
	failed.Error = &sqladmin.OperationError{Code: "INTERNAL_ERROR", Message: "the backup could not be taken"}
	manual := h.gce.addSQLRun("db-1", 1700000000003, sqlBackupOnDemand, sqlBackupSuccessful, "2025-12-31T23:00:00.000Z")
	manual.Description = "before the schema change"
	h.gce.mu.Lock()
	h.gce.state().sqlBackups["proj"][0].ExpiryTime = "2026-01-06T18:05:00.000Z"
	h.gce.mu.Unlock()
	if err := h.run("sql", "backup", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	var rows []sqlBackupView
	h.jsonOut(&rows)
	if len(rows) != 3 || rows[0].ID != "1700000000003" || rows[2].ID != "1700000000001" {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Type != sqlBackupOnDemand || rows[0].Description != "before the schema change" || rows[0].Name != "projects/proj/backups/b1700000000003" || rows[0].SizeBytes != 3<<30 {
		t.Errorf("on demand = %+v", rows[0])
	}
	if rows[1].Status != sqlBackupFailed || rows[1].Error != "INTERNAL_ERROR the backup could not be taken" {
		t.Errorf("failed = %+v", rows[1])
	}
	if rows[2].ExpiryTime != "2026-01-06T18:05:00.000Z" || rows[2].Location != "us" {
		t.Errorf("automated = %+v", rows[2])
	}
	if !strings.Contains(h.stderr.String(), "3 backups of Cloud SQL instance db-1") {
		t.Errorf("title: %s", h.stderr.String())
	}
	// The list of the project's backups is an extra: without it the runs
	// are listed.
	h.gce.fail["GET /v1/projects/proj/backups"] = fakeErr{403, "forbidden", "not allowed"}
	if err := h.run("sql", "backup", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	var plain []sqlBackupView
	h.jsonOut(&plain)
	if len(plain) != 3 || plain[0].Name != "" || plain[2].ExpiryTime != "" {
		t.Errorf("without the project's backups = %+v", plain)
	}
	delete(h.gce.fail, "GET /v1/projects/proj/backups")
	// An instance without backups.
	h2 := sqlHarness(t, app.Flags{Output: "table"})
	if err := h2.run("sql", "backup", "list", "db-2"); err != nil {
		t.Fatal(err)
	}
	if got := h2.stdout.String() + h2.stderr.String(); strings.Count(got, "no backups") != 1 {
		t.Errorf("empty list: %q", got)
	}
}

// A project in which the Cloud SQL Admin API is not enabled holds no
// instance: a list over the projects skips it with a note, and a command
// on that project alone says what is missing (exit code 3).
func TestSQLAPINotEnabled(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.visible = []string{"other", "proj"}
	h.gce.fail["GET /v1/projects/other/instances"] = fakeErr{403, "accessNotConfigured", "Cloud SQL Admin API has not been used in project 12 before or it is disabled."}
	if err := h.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []sqlInstanceView
	h.jsonOut(&rows)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	if !strings.Contains(h.stderr.String(), "skipped 1 project") || !strings.Contains(h.stderr.String(), "other (Cloud SQL Admin API)") {
		t.Errorf("note: %s", h.stderr.String())
	}
	// A lookup by name passes the project over too.
	if err := h.run("sql", "instance", "get", "db-1"); err != nil {
		t.Fatal(err)
	}
	err := h.run("sql", "instance", "list", "--project", "other")
	if exitClass(err) != "auth" || !strings.Contains(err.Error(), "Cloud SQL Admin API (sqladmin.googleapis.com) is not enabled in project other, or in the project of the service account") {
		t.Errorf("pinned project = %v", err)
	}
	// A missing permission names the permissions.
	h.gce.fail["GET /v1/projects/other/instances"] = fakeErr{403, "forbidden", "The client is not authorized to make this request."}
	if err := h.run("sql", "instance", "list", "--project", "other"); exitClass(err) != "auth" || !strings.Contains(err.Error(), "cloudsql.instances.list") {
		t.Errorf("no permission = %v", err)
	}
}

// The same name in two projects is asked about; in scripts it is exit
// code 5, and --project chooses.
func TestSQLInstanceInTwoProjects(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.visible = []string{"other", "proj"}
	h.gce.addSQL("other", &sqladmin.DatabaseInstance{Name: "db-1", Region: "europe-west1", GceZone: "europe-west1-b"})
	err := h.run("sql", "instance", "get", "db-1")
	if exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "--project <id>") {
		t.Fatalf("two projects = %v", err)
	}
	if err := h.run("sql", "instance", "get", "db-1", "--project", "other"); err != nil {
		t.Fatal(err)
	}
	var v sqlInstanceView
	h.jsonOut(&v)
	if v.Project != "other" || v.Region != "europe-west1" {
		t.Errorf("v = %+v", v)
	}
}

// The requests of a person's credentials are counted against the project
// they are about; a service account brings its own project.
func TestManagedRequestsNameTheirProject(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	c, err := openAccount(context.Background(), h.rt, "lab")
	if err != nil {
		t.Fatal(err)
	}
	quota := func() []string {
		h.gce.mu.Lock()
		defer h.gce.mu.Unlock()
		q := h.gce.state().quota
		h.gce.state().quota = nil
		return q
	}
	if _, err := c.listSQLInstances(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q := quota(); !slices.Equal(q, []string{""}) {
		t.Errorf("service account: %q", q)
	}
	user := *c
	user.userCreds = true
	if _, err := user.inProject("other").listSQLInstances(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := user.sqlInstance(context.Background(), "db-1"); err != nil {
		t.Fatal(err)
	}
	if q := quota(); !slices.Equal(q, []string{"other", "proj"}) {
		t.Errorf("user: %q", q)
	}
	if !userCredentials([]byte(`{"type":"authorized_user","refresh_token":"x"}`)) || userCredentials([]byte(`{"type":"service_account"}`)) || userCredentials(nil) {
		t.Error("userCredentials tells the kinds of credentials wrongly")
	}
}
