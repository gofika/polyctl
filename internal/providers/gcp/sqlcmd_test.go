package gcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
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

// A region that cannot be read leaves its instances out of the list, which
// says so.
func TestSQLInstanceListPartly(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-3", Region: "europe-west1"})
	h.gce.state().sqlUnreachable = []string{"europe-west1"}
	if err := h.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []sqlInstanceView
	h.jsonOut(&rows)
	if len(rows) != 2 || !strings.Contains(h.stderr.String(), "warning: gcp/lab, project proj: could not be read: europe-west1") {
		t.Errorf("rows = %+v\n%s", rows, h.stderr.String())
	}
}

// The disk of an instance grows without a limit unless the instance says
// otherwise, and an instance its owner stopped is RUNNABLE for the API.
func TestSQLInstanceDiskGrowthAndStop(t *testing.T) {
	off := false
	settings := func(resize *bool, limit int64, policy string) *sqladmin.Settings {
		return &sqladmin.Settings{Edition: "ENTERPRISE", DataDiskSizeGb: 100, StorageAutoResize: resize, StorageAutoResizeLimit: limit, ActivationPolicy: policy}
	}
	for _, tc := range []struct {
		settings      *sqladmin.Settings
		grows, status string
	}{
		{settings(nil, 0, sqlRunning), "no limit", "RUNNABLE"},
		{settings(nil, 500, sqlRunning), "to 500GB", "RUNNABLE"},
		{settings(&off, 500, sqlStopped), "no", "STOPPED"},
	} {
		v := sqlInstanceFromAPI(&sqladmin.DatabaseInstance{Name: "db-1", State: sqlRunnable, Settings: tc.settings})
		if v.grows() != tc.grows || v.status() != tc.status || v.State != sqlRunnable || v.Edition != "ENTERPRISE" {
			t.Errorf("%+v: grows %q, status %q", v, v.grows(), v.status())
		}
	}
	// An instance that failed is not one that was stopped.
	v := sqlInstanceFromAPI(&sqladmin.DatabaseInstance{Name: "db-1", State: "FAILED", Settings: settings(nil, 0, sqlStopped)})
	if v.status() != "FAILED" {
		t.Errorf("status = %q", v.status())
	}
}

// The API names the primary of a replica with its project.
func TestSQLInstanceOfAReplica(t *testing.T) {
	v := sqlInstanceFromAPI(&sqladmin.DatabaseInstance{Name: "db-1-replica", InstanceType: sqlReplica, MasterInstanceName: "acme-prod:db-1"})
	if !v.Replica || v.Primary != "db-1" {
		t.Errorf("replica = %+v", v)
	}
}

func TestSQLInstanceListTable(t *testing.T) {
	h := sqlHarness(t, app.Flags{Output: "table"})
	if err := h.run("sql", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{"PRIVATE_IP", "10.0.0.5", "18:00 UTC, keeps 7", "7 days", "off", "GROWS", "100GB", "no limit"} {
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
		"10.0.0.6", "203.0.113.20", "200GB PD_SSD", "on: the disk grows as it fills up, without a limit"} {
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
	h.gce.fail["GET /v1/projects/other/instances"] = fakeErr{403, "accessNotConfigured", "Cloud SQL Admin API has not been used in project 100 before or it is disabled."} // the number of other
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
	if exitClass(err) != "auth" || !strings.Contains(err.Error(), "Cloud SQL Admin API (sqladmin.googleapis.com) is not enabled in project ") {
		t.Errorf("pinned project = %v", err)
	}
	// The requests of a service account are counted against its own project:
	// the API off there says nothing about the project asked, so that a list
	// fails and does not take it for one that holds nothing.
	h.gce.fail["GET /v1/projects/other/instances"] = fakeErr{403, "accessNotConfigured", "Cloud SQL Admin API has not been used in project 12 before or it is disabled."}
	if err := h.run("sql", "instance", "list"); exitClass(err) != "auth" ||
		!strings.Contains(err.Error(), "is not enabled in project 12, which the requests of the service account are counted against") {
		t.Errorf("API off in the project of the service account = %v", err)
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
	h.gce.addSQL("other", &sqladmin.DatabaseInstance{Name: "db-1", DatabaseVersion: "MYSQL_8_4", Region: "europe-west1", GceZone: "europe-west1-b"})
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
	// The command a message names takes the project too: the name alone
	// would not find the instance again.
	if err := h.run("sql", "flag", "list", "db-1", "--project", "other"); err != nil || !strings.Contains(h.stderr.String(), "`polyctl gcp sql flag list db-1 --project other <text>` finds one") {
		t.Errorf("flag list = %v\n%s", err, h.stderr.String())
	}
	if err := h.run("sql", "instance", "stop", "db-1", "--project", "other", "--yes", "--no-wait"); err != nil || !strings.Contains(h.stderr.String(), "`polyctl gcp sql instance get db-1 --project other` shows its state") {
		t.Errorf("stop = %v\n%s", err, h.stderr.String())
	}
	// A script reads from the action that the stop is requested, not done.
	if c := h.report().Changes; len(c) != 1 || c[0].Action != platform.UpdateRequested || !strings.HasPrefix(c[0].Attrs["operation"], "op-") {
		t.Errorf("stop, not waited for = %+v", c)
	}
	// The lists that follow the choice of one of the two say which one it
	// was; an instance whose name finds it has the name alone.
	h.sqlOf("db-1").Settings.DatabaseFlags = nil
	for label, want := range map[string]string{"project other": "db-1 in project other", "project proj": "db-1 in project proj", "db-2": "db-2"} {
		p := h.interactive(prompttest.Label(label), "max_connections", "500")
		if err := h.runDry("sql", "flag", "set"); err != nil {
			t.Fatalf("%s = %v", label, err)
		}
		p.Done()
		if got := p.Titles(); len(got) != 3 || got[1] != "select:Database flag of "+want+" to set" || !strings.HasPrefix(got[2], "input:max_connections of "+want+" (now default)") {
			t.Errorf("%s: titles = %q", label, got)
		}
	}
}

// A name that one project has is named alone in what a command says to
// run next.
func TestSQLInstanceNamedAlone(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "flag", "list", "db-2"); err != nil || !strings.Contains(h.stderr.String(), "`polyctl gcp sql flag list db-2 <text>` finds one") {
		t.Errorf("flag list = %v\n%s", err, h.stderr.String())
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
	if _, _, err := c.listSQLInstances(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q := quota(); !slices.Equal(q, []string{""}) {
		t.Errorf("service account: %q", q)
	}
	user := *c
	user.userCreds = true
	if _, _, err := user.inProject("other").listSQLInstances(context.Background()); err != nil {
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

// sqlOf reads an instance of the fake.
func (h *gcpHarness) sqlOf(name string) *sqladmin.DatabaseInstance {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	return h.gce.state().sqlInstances["proj/"+name]
}

// sqlPatches returns the bodies of the instance patches sent so far.
func (h *gcpHarness) sqlPatches() []string {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	return append([]string(nil), h.gce.state().patches...)
}

// update changes only what the flags name, in one request, and reports
// each setting; what is as asked already is unchanged and sends nothing.
func TestSQLInstanceUpdate(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	// db-2 has no automated backups: switch them on with a time and a count.
	if err := h.run("sql", "instance", "update", "db-2", "--backup", "--backup-start-time", "03:00", "--retained-backups", "14", "--yes"); err != nil {
		t.Fatal(err)
	}
	got := rows(h.report())
	want := []string{"sql-instance/db-2/backup updated off -> on", "sql-instance/db-2/backup-start-time updated the default -> 03:00 UTC",
		"sql-instance/db-2/retained-backups updated the default -> 14"}
	if !slices.Equal(got, want) {
		t.Errorf("report = %q", got)
	}
	bc := h.sqlOf("db-2").Settings.BackupConfiguration
	if !bc.Enabled || bc.StartTime != "03:00" || bc.BackupRetentionSettings == nil || bc.BackupRetentionSettings.RetainedBackups != 14 {
		t.Errorf("backup configuration = %+v", bc)
	}
	if p := h.sqlPatches(); len(p) != 1 || strings.Contains(p[0], "deletionProtection") || strings.Contains(p[0], "tier") {
		t.Errorf("patches = %q", p)
	}
	if strings.Contains(h.stderr.String(), "restarts") {
		t.Errorf("no restart was due: %s", h.stderr.String())
	}
	// The same again changes nothing and sends nothing.
	if err := h.run("sql", "instance", "update", "db-2", "--backup", "--retained-backups", "14"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-2/backup unchanged on", "sql-instance/db-2/retained-backups unchanged 14"}) {
		t.Errorf("report = %q", got)
	}
	if p := h.sqlPatches(); len(p) != 1 {
		t.Errorf("patches = %q", p)
	}
	// Deletion protection off, on an instance that has it on.
	if err := h.run("sql", "instance", "update", "db-2", "--deletion-protection=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	if h.sqlOf("db-2").Settings.DeletionProtectionEnabled {
		t.Error("deletion protection stays on")
	}
	if p := h.sqlPatches(); len(p) != 2 || !strings.Contains(p[1], `"deletionProtectionEnabled":false`) || strings.Contains(p[1], "backupConfiguration") {
		t.Errorf("patches = %q", p)
	}
}

// How large the disk grows by itself is set without touching the rest,
// and a limit is taken off again with 0.
func TestSQLInstanceUpdateDiskGrowth(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "update", "db-1", "--disk-auto-resize-limit", "500", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1/disk-auto-resize-limit updated no limit -> 500GB"}) {
		t.Errorf("report = %q", got)
	}
	if p := h.sqlPatches(); len(p) != 1 || p[0] != `{"settings":{"storageAutoResizeLimit":"500"}}`+"\n" {
		t.Errorf("patches = %q", p)
	}
	if err := h.run("sql", "instance", "update", "db-1", "--disk-auto-resize-limit", "0", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1/disk-auto-resize-limit updated 500GB -> no limit"}) {
		t.Errorf("report = %q", got)
	}
	if p := h.sqlPatches(); len(p) != 2 || !strings.Contains(p[1], `"storageAutoResizeLimit":"0"`) {
		t.Errorf("patches = %q", p)
	}
	if err := h.run("sql", "instance", "update", "db-1", "--disk-auto-resize=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	if s := h.sqlOf("db-1").Settings; s.StorageAutoResize == nil || *s.StorageAutoResize {
		t.Error("the disk still grows")
	}
	if p := h.sqlPatches(); len(p) != 3 || !strings.Contains(p[2], `"storageAutoResize":false`) {
		t.Errorf("patches = %q", p)
	}
	if strings.Contains(h.stderr.String(), "restarts") {
		t.Errorf("no restart was due: %s", h.stderr.String())
	}
}

// What is left of the backups once the instance is deleted.
func TestSQLInstanceUpdateBackupsAfterDeletion(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "update", "db-1", "--keep-backups-on-delete", "--final-backup", "--final-backup-retention-days", "90", "--yes"); err != nil {
		t.Fatal(err)
	}
	want := []string{"sql-instance/db-1/keep-backups-on-delete updated off -> on", "sql-instance/db-1/final-backup updated off -> on",
		"sql-instance/db-1/final-backup-retention-days updated the default -> 90"}
	if got := rows(h.report()); !slices.Equal(got, want) {
		t.Errorf("report = %q", got)
	}
	s := h.sqlOf("db-1").Settings
	if !s.RetainBackupsOnDelete || s.FinalBackupConfig == nil || !s.FinalBackupConfig.Enabled || s.FinalBackupConfig.RetentionDays != 90 || !s.BackupConfiguration.Enabled {
		t.Errorf("settings = %+v, final %+v", s, s.FinalBackupConfig)
	}
	if err := h.run("sql", "instance", "update", "db-1", "--keep-backups-on-delete=false", "--final-backup=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	if s := h.sqlOf("db-1").Settings; s.RetainBackupsOnDelete || s.FinalBackupConfig.Enabled {
		t.Errorf("settings = %+v, final %+v", s, s.FinalBackupConfig)
	}
}

// A read replica has the disk settings of its primary, and a backup plan
// says what is kept of enhanced backups.
func TestSQLInstanceUpdateNotItsOwnSetting(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1-replica", InstanceType: sqlReplica, MasterInstanceName: "proj:db-1"})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-3", Settings: &sqladmin.Settings{BackupConfiguration: &sqladmin.BackupConfiguration{Enabled: true, BackupTier: "ENHANCED"}}})
	for _, tc := range []struct{ instance, flag, want string }{
		{"db-1-replica", "--disk-auto-resize-limit=500", "a setting of its primary, db-1"},
		{"db-1-replica", "--final-backup", "a setting of its primary, db-1"},
		{"db-3", "--keep-backups-on-delete", "its backup plan says"},
	} {
		err := h.run("sql", "instance", "update", tc.instance, tc.flag, "--yes")
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %s = %v", tc.instance, tc.flag, err)
		}
	}
	if p := h.sqlPatches(); len(p) != 0 {
		t.Errorf("patches = %q", p)
	}
}

// A change of point-in-time recovery, and switching the backups off,
// restart the instance: the command says so and asks.
func TestSQLInstanceUpdateRestart(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	// In scripts a change needs --yes.
	err := h.run("sql", "instance", "update", "db-1", "--point-in-time-recovery=false")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.sqlPatches()) != 0 {
		t.Fatalf("without --yes = %v", err)
	}
	// A dry run asks nothing and writes nothing.
	if err := h.runDry("sql", "instance", "update", "db-1", "--point-in-time-recovery=false"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1/point-in-time-recovery would_update on -> off"}) || len(h.sqlPatches()) != 0 {
		t.Errorf("dry run = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "this restarts Cloud SQL instance db-1") {
		t.Errorf("dry run says nothing of the restart: %s", h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "the logs kept so far are deleted") {
		t.Errorf("dry run says nothing of the logs: %s", h.stderr.String())
	}
	// On a terminal the question names the restart; no leaves it.
	h.interactive()
	h.rt.Stdin = strings.NewReader("n\n")
	err = h.run("sql", "instance", "update", "db-1", "--point-in-time-recovery=false")
	if !strings.Contains(fmt.Sprint(err), "cancelled; Cloud SQL instance db-1 was not changed") {
		t.Errorf("declined = %v", err)
	}
	if q := h.stderr.String(); !strings.Contains(q, "Restart Cloud SQL instance db-1 (") || !strings.Contains(q, "point-in-time recovery on -> off") {
		t.Errorf("question: %s", q)
	}
	if len(h.sqlPatches()) != 0 {
		t.Error("a declined change was sent")
	}
	// MySQL recovers from its binary log.
	h.nonInteractive()
	if err := h.run("sql", "instance", "update", "db-1", "--point-in-time-recovery=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	if p := h.sqlPatches(); len(p) != 1 || !strings.Contains(p[0], `"binaryLogEnabled":false`) || strings.Contains(p[0], "pointInTimeRecoveryEnabled") {
		t.Errorf("patches = %q", p)
	}
	// PostgreSQL names the setting.
	if err := h.run("sql", "instance", "update", "db-2", "--backup", "--point-in-time-recovery", "--log-retention-days", "3", "--retained-backups", "7", "--yes"); err != nil {
		t.Fatal(err)
	}
	if p := h.sqlPatches(); len(p) != 2 || !strings.Contains(p[1], `"pointInTimeRecoveryEnabled":true`) || !strings.Contains(p[1], `"transactionLogRetentionDays":3`) {
		t.Errorf("patches = %q", p)
	}
	// Switching the backups off takes point-in-time recovery with it.
	if err := h.run("sql", "instance", "update", "db-2", "--backup=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-2/backup updated on -> off", "sql-instance/db-2/point-in-time-recovery updated on -> off"}) {
		t.Errorf("report = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "goes off with the automated backups") || !strings.Contains(h.stderr.String(), "this restarts Cloud SQL instance db-2") {
		t.Errorf("notes: %s", h.stderr.String())
	}
	if bc := h.sqlOf("db-2").Settings.BackupConfiguration; bc.Enabled || bc.PointInTimeRecoveryEnabled {
		t.Errorf("backup configuration = %+v", bc)
	}
}

// What the flags of update refuse, before anything is asked or sent.
func TestSQLInstanceUpdateRefusals(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"db-1"}, "nothing to update"},
		{[]string{"db-1", "--backup-start-time", "25:00"}, "not a time of day"},
		{[]string{"db-1", "--retained-backups", "0"}, "1 to 365"},
		{[]string{"db-1", "--log-retention-days", "40"}, "1 to 7"},
		{[]string{"db-1", "--log-retention-days", "8"}, "Enterprise Plus"},
		{[]string{"db-1", "--backup=false", "--retained-backups", "3"}, "--backup=false switches off"},
		{[]string{"db-1", "--backup=false", "--point-in-time-recovery"}, "needs the automated backups"},
		{[]string{"db-1", "--point-in-time-recovery=false", "--log-retention-days", "3"}, "switches off"},
		{[]string{"db-2", "--retained-backups", "3"}, "has off: pass --backup too"},
		{[]string{"db-2", "--point-in-time-recovery"}, "has off: pass --backup too"},
		{[]string{"db-2", "--backup", "--log-retention-days", "3"}, "pass --point-in-time-recovery too"},
		{[]string{"db-1", "--retained-backups", "3"}, "at least as many backups as days of logs"},
		{[]string{"db-1", "--disk-auto-resize-limit", "5"}, "10 or more, or 0 for no limit"},
		{[]string{"db-1", "--disk-auto-resize-limit", "99"}, "less than the 100GB the disk"},
		{[]string{"db-1", "--disk-auto-resize=false", "--disk-auto-resize-limit", "500"}, "--disk-auto-resize=false switches off"},
		{[]string{"db-1", "--final-backup-retention-days", "30"}, "has off: pass --final-backup too"},
		{[]string{"db-1", "--final-backup", "--final-backup-retention-days", "400"}, "1 to 365"},
	} {
		err := h.run(append([]string{"sql", "instance", "update"}, append(c.args, "--yes")...)...)
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v = %v, want %q", c.args, err, c.want)
		}
	}
	if p := h.sqlPatches(); len(p) != 0 {
		t.Errorf("patches = %q", p)
	}
	// An operation that fails is exit code 1 and says why.
	h.gce.mu.Lock()
	h.gce.state().opError = "the instance is busy"
	h.gce.mu.Unlock()
	err := h.run("sql", "instance", "update", "db-1", "--deletion-protection", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "the instance is busy") {
		t.Errorf("failed operation = %v", err)
	}
}

// On a terminal the limit of the disk is typed in, and one below the size
// of the disk is asked again.
func TestSQLInstanceUpdateAsksDiskLimit(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	p := h.interactive(sqlOptGrowLimit, "500")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "update", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "Disk auto-resize limit: no limit") || !strings.Contains(l, "Final backup: off") {
		t.Errorf("offered: %s", l)
	}
	if n := h.sqlOf("db-1").Settings.StorageAutoResizeLimit; n != 500 {
		t.Errorf("limit = %d", n)
	}
}

// Google's documentation says which changes restart an instance: the
// others are made without a word about it.
func TestSQLRestarts(t *testing.T) {
	on := sqlConfig{backup: true, pitr: true, keep: true, final: true, finalDays: 30, retained: 7}
	for _, c := range []struct {
		name   string
		change func(*sqlConfig)
		// off, on say whether switching it off or on restarts.
		off, on bool
	}{
		{sqlOptPITR, func(p *sqlConfig) { p.pitr = false }, true, true},
		{sqlOptKeep, func(p *sqlConfig) { p.keep = false }, true, true},
		{sqlOptFinal, func(p *sqlConfig) { p.final = false }, true, true},
		{sqlOptBackup, func(p *sqlConfig) { p.backup = false }, true, false},
		{sqlOptFinalDays, func(p *sqlConfig) { p.finalDays = 90 }, false, false},
		{sqlOptRetained, func(p *sqlConfig) { p.retained = 14 }, false, false},
		{sqlOptGrowLimit, func(p *sqlConfig) { p.growLimit = 500 }, false, false},
	} {
		to := on
		c.change(&to)
		if got := on.restarts(to); got != c.off {
			t.Errorf("%s off restarts: %v", c.name, got)
		}
		if got := to.restarts(on); got != c.on {
			t.Errorf("%s on restarts: %v", c.name, got)
		}
	}
}

// On a terminal, update without a flag asks for the setting and its value.
func TestSQLInstanceUpdateAsks(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	p := h.interactive(sqlOptRetained, "10")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "update", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "Automated backups: on") || !strings.Contains(l, "Automated backups kept: 7") ||
		!strings.Contains(l, "Point-in-time recovery: on (a change restarts the instance)") || !strings.Contains(l, "Deletion protection: off") ||
		!strings.Contains(l, "Final backup: off (a change restarts the instance)") {
		t.Errorf("offered: %s", l)
	}
	if n := h.sqlOf("db-1").Settings.BackupConfiguration.BackupRetentionSettings.RetainedBackups; n != 10 {
		t.Errorf("retained backups = %d", n)
	}
}

// backup create takes an on-demand backup, waits for it and reports its
// id; one that ends FAILED is exit code 1.
func TestSQLBackupCreate(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "backup", "create", "db-1"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.gce.state().sqlRuns["proj/db-1"]) != 0 {
		t.Errorf("without --yes = %v", err)
	}
	if err := h.run("sql", "backup", "create", "db-1", "--description", "before release 2.4", "--yes"); err != nil {
		t.Fatal(err)
	}
	rep := h.report()
	if len(rep.Changes) != 1 || rep.Changes[0].Action != platform.Created || rep.Changes[0].ID == "" || !strings.HasSuffix(rep.Changes[0].Detail, "; SUCCESSFUL") {
		t.Fatalf("report = %+v", rep.Changes)
	}
	if err := h.run("sql", "backup", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	var list []sqlBackupView
	h.jsonOut(&list)
	if len(list) != 1 || list[0].ID != rep.Changes[0].ID || list[0].Type != sqlBackupOnDemand || list[0].Description != "before release 2.4" {
		t.Errorf("list = %+v", list)
	}
	// A dry run takes none.
	if err := h.runDry("sql", "backup", "create", "db-1"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-backup/db-1 would_create on-demand backup of Cloud SQL instance db-1"}) {
		t.Errorf("dry run = %q", got)
	}
	h.gce.mu.Lock()
	runs := len(h.gce.state().sqlRuns["proj/db-1"])
	h.gce.state().backupStatus = sqlBackupFailed
	h.gce.mu.Unlock()
	if runs != 1 {
		t.Errorf("runs after the dry run = %d", runs)
	}
	err := h.run("sql", "backup", "create", "db-1", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "ended FAILED") || !strings.Contains(err.Error(), "could not be taken") {
		t.Errorf("failed backup = %v", err)
	}
	// Without waiting the backup is requested, whatever becomes of it.
	if err := h.run("sql", "backup", "create", "db-1", "--no-wait", "--yes"); err != nil {
		t.Errorf("--no-wait = %v", err)
	}
	// A script reads from the action that it is requested, not taken.
	if c := h.report().Changes; len(c) != 1 || c[0].Action != platform.CreateRequested || !strings.HasPrefix(c[0].Attrs["operation"], "op-") || c[0].ID == "" {
		t.Errorf("--no-wait = %+v", c)
	}
	// An operation that does not name its backup: the backup requested
	// then is the one reported.
	h.gce.mu.Lock()
	h.gce.state().backupStatus, h.gce.state().noBackupContext = "", true
	h.gce.mu.Unlock()
	if err := h.run("sql", "backup", "create", "db-1", "--description", "mine", "--yes"); err != nil {
		t.Fatal(err)
	}
	if ch := h.report().Changes; len(ch) != 1 || ch[0].ID == "" || !strings.HasSuffix(ch[0].Detail, "; SUCCESSFUL") {
		t.Errorf("report = %+v", ch)
	}
	// Of two that were requested then nobody can tell which one it is.
	if err := h.run("sql", "backup", "create", "db-1", "--description", "mine", "--yes"); err != nil {
		t.Fatal(err)
	}
	if ch := h.report().Changes; len(ch) != 1 || ch[0].ID != "" || strings.Contains(ch[0].Detail, "SUCCESSFUL") {
		t.Errorf("report of one of two = %+v", ch)
	}
}

// sqlRestores returns the restore and clone requests sent so far, and the
// instances a restore was sent to that existed.
func (h *gcpHarness) sqlRestores() (requests, overwritten []string) {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	m := h.gce.state()
	return append([]string(nil), m.restores...), append([]string(nil), m.overwritten...)
}

// restore makes a new instance of a backup, never touching one that
// exists: the newest successful backup for "latest", one by its id.
func TestSQLInstanceRestoreBackup(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQLRun("db-1", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-30T18:05:00.000Z")
	h.gce.addSQLRun("db-1", 1700000000002, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-31T18:05:00.000Z")
	h.gce.addSQLRun("db-1", 1700000000003, sqlBackupAutomated, sqlBackupFailed, "2026-01-01T18:05:00.000Z")
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}, {Name: "slow_query_log", Value: "on"}}
	// In scripts: what to restore, and --yes.
	if err := h.run("sql", "instance", "restore", "db-1"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--backup <id|latest> or --point-in-time") {
		t.Errorf("nothing named = %v", err)
	}
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "latest"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without --yes = %v", err)
	}
	// A dry run names the new instance and creates none.
	if err := h.runDry("sql", "instance", "restore", "db-1", "db-1-drill", "--backup", "latest"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1-drill would_create from backup 1700000000002 of db-1 (AUTOMATED, 2025-12-31T18:05:00.000Z)"}) {
		t.Errorf("dry run = %q", got)
	}
	if req, _ := h.sqlRestores(); len(req) != 0 {
		t.Errorf("a dry run sent %q", req)
	}
	// The newest successful backup, into a new instance.
	if err := h.run("sql", "instance", "restore", "db-1", "db-1-drill", "--backup", "latest", "--yes"); err != nil {
		t.Fatal(err)
	}
	req, over := h.sqlRestores()
	if len(req) != 1 || !strings.HasPrefix(req[0], "db-1-drill ") || !strings.Contains(req[0], `"backup":"projects/proj/backups/b1700000000002"`) ||
		!strings.Contains(req[0], `"restoreInstanceSettings":{}`) || strings.Contains(req[0], "restoreBackupContext") || len(over) != 0 {
		t.Fatalf("requests = %q, overwritten %q", req, over)
	}
	// Cloud SQL carries neither the database flags nor the backup settings
	// over to an instance made from a backup.
	for _, want := range []string{"Cloud SQL instance db-1 is not touched", "billed like it until it is deleted", "private ip 10.0.0.50",
		"its backup settings are the defaults of Cloud SQL", "the database flags of db-1 are not set on it; once it is there: polyctl gcp sql flag set db-1-drill max_connections=500 slow_query_log=on",
		"polyctl gcp sql instance delete db-1-drill"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
		}
	}
	// The name is taken now: a restore never goes into an instance that
	// exists, the one the backup is of included.
	for _, target := range []string{"db-1-drill", "db-1", "db-2"} {
		err := h.run("sql", "instance", "restore", "db-1", target, "--backup", "1700000000001", "--yes")
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), "never overwritten") {
			t.Errorf("into %s = %v", target, err)
		}
	}
	if req, over := h.sqlRestores(); len(req) != 1 || len(over) != 0 {
		t.Errorf("requests = %q, overwritten %q", req, over)
	}
	// Without a name the instance is named after the source and the time.
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "1700000000001", "--yes"); err != nil {
		t.Fatal(err)
	}
	if ch := h.report().Changes; len(ch) != 1 || ch[0].ID != "db-1-restore-20260101-0000" || ch[0].Action != platform.Created {
		t.Errorf("report = %+v", ch)
	}
	// A backup that failed, one that does not exist, an instance with none.
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "1700000000003", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "only a SUCCESSFUL backup") {
		t.Errorf("failed backup = %v", err)
	}
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "42", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("unknown backup = %v", err)
	}
	if err := h.run("sql", "instance", "restore", "db-2", "--backup", "latest", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("no backup = %v", err)
	}
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "latest", "--point-in-time", "2025-12-31T00:00:00Z"); exitClass(err) != "usage" {
		t.Errorf("both = %v", err)
	}
}

// restore --point-in-time makes a new instance of the instance as it was
// at that moment; it needs point-in-time recovery.
func TestSQLInstanceRestoreMoment(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "restore", "db-1", "db-1-noon", "--point-in-time", "2025-12-31T12:00:00+09:00", "--yes"); err != nil {
		t.Fatal(err)
	}
	req, over := h.sqlRestores()
	if len(req) != 1 || !strings.HasPrefix(req[0], "db-1 ") || !strings.Contains(req[0], `"destinationInstanceName":"db-1-noon"`) ||
		!strings.Contains(req[0], `"pointInTime":"2025-12-31T03:00:00Z"`) || len(over) != 0 {
		t.Fatalf("requests = %q", req)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1-noon created from db-1 as it was at 2025-12-31T03:00:00Z"}) {
		t.Errorf("report = %q", got)
	}
	// A clone keeps the flags.
	if strings.Contains(h.stderr.String(), "defaults of Cloud SQL") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	for _, c := range []struct{ instance, moment, want string }{
		{"db-1", "yesterday", "not a moment"},
		{"db-1", "2999-01-01T00:00:00Z", "not in the past"},
		{"db-2", "2025-12-31T03:00:00Z", "has point-in-time recovery off"},
	} {
		if err := h.run("sql", "instance", "restore", c.instance, "--point-in-time", c.moment, "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s = %v", c.instance, c.moment, err)
		}
	}
	// On a terminal the backups are offered, and a moment when the
	// instance can recover to one.
	h.gce.addSQLRun("db-1", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-30T18:05:00.000Z")
	p := h.interactive("1700000000001")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "restore", "db-1", "db-1-picked"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "2025-12-30T18:05:00.000Z") || !strings.Contains(l, "A moment within the logs kept") {
		t.Errorf("offered: %s", l)
	}
	if h.sqlOf("db-1-picked") == nil {
		t.Error("the picked backup was not restored")
	}
}

// An instance of that name made while the question is open is not restored
// into.
func TestSQLInstanceRestoreTakenMeanwhile(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQLRun("db-1", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-30T18:05:00.000Z")
	h.interactive()
	h.rt.Stdin = &meanwhile{change: func() { h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1-drill"}) }}
	if err := h.run("sql", "instance", "restore", "db-1", "db-1-drill", "--backup", "latest"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "never overwritten") {
		t.Errorf("err = %v", err)
	}
	if req, over := h.sqlRestores(); len(req) != 0 || len(over) != 0 {
		t.Errorf("requests = %q, overwritten %q", req, over)
	}
}

// Enhanced backups are taken and kept by the Backup and DR Service: Cloud
// SQL lists none of them, and they outlive the instance.
func TestSQLEnhancedBackups(t *testing.T) {
	h := sqlHarness(t, app.Flags{Output: "table"})
	h.sqlOf("db-1").Settings.BackupConfiguration = &sqladmin.BackupConfiguration{BackupTier: "ENHANCED"}
	if err := h.run("sql", "instance", "get", "db-1"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enhanced: taken by the Backup and DR Service", "a backup vault"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("get lacks %q:\n%s", want, h.stdout.String())
		}
	}
	note := "note: Cloud SQL instance db-1 has enhanced backups"
	if err := h.run("sql", "backup", "list", "db-1"); err != nil || !strings.Contains(h.stderr.String(), note) {
		t.Errorf("backup list = %v\n%s", err, h.stderr.String())
	}
	if err := h.run("sql", "instance", "restore", "db-1", "--backup", "latest", "--yes"); exitClass(err) != "notfound" || !strings.Contains(h.stderr.String(), note) {
		t.Errorf("restore = %v\n%s", err, h.stderr.String())
	}
	if err := h.runDry("sql", "instance", "delete", "db-1"); err != nil || !strings.Contains(h.stderr.String(), "its enhanced backups stay in their backup vault") ||
		strings.Contains(h.stderr.String(), "gone for good") {
		t.Errorf("delete = %v\n%s", err, h.stderr.String())
	}
}

// delete removes an instance after showing what becomes of its backups;
// one with deletion protection or with replicas is refused.
func TestSQLInstanceDelete(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1-drill"})
	err := h.run("sql", "instance", "delete", "db-2", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "has deletion protection") ||
		!strings.Contains(err.Error(), "polyctl gcp sql instance update db-2 --deletion-protection=false") {
		t.Errorf("protected = %v", err)
	}
	h.sqlOf("db-1").ReplicaNames = []string{"db-1-replica"}
	if err := h.run("sql", "instance", "delete", "db-1", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "read replicas (db-1-replica)") {
		t.Errorf("with replicas = %v", err)
	}
	if err := h.run("sql", "instance", "delete", "db-1-drill"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without --yes = %v", err)
	}
	if err := h.runDry("sql", "instance", "delete", "db-1-drill"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1-drill would_delete MYSQL_8_4, db-custom-2-7680"}) || h.sqlOf("db-1-drill") == nil {
		t.Errorf("dry run = %q", got)
	}
	if err := h.run("sql", "instance", "delete", "db-1-drill", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1-drill deleted MYSQL_8_4, db-custom-2-7680"}) || h.sqlOf("db-1-drill") != nil {
		t.Errorf("delete = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "its backups are deleted with it and no final backup is taken") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if h.sqlOf("db-1") == nil || h.sqlOf("db-2") == nil {
		t.Error("another instance was deleted")
	}
	if err := h.run("sql", "instance", "delete", "db-1-drill", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("gone already = %v", err)
	}
	// Not waited for, it is requested: a script reads so from the action.
	h.sqlOf("db-2").Settings.DeletionProtectionEnabled = false
	if err := h.run("sql", "instance", "delete", "db-2", "--yes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes; len(c) != 1 || c[0].Action != platform.DeleteRequested || !strings.HasPrefix(c[0].Attrs["operation"], "op-") || strings.Contains(c[0].Detail, "requested") {
		t.Errorf("--no-wait = %+v", c)
	}
}

// What the question said must still hold once it is answered: another
// instance of the name, or one whose backups would go after all, stays.
func TestSQLInstanceDeleteOfAnotherOne(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.RetainBackupsOnDelete = true
	h.interactive()
	for _, c := range []struct {
		do   func()
		want string
	}{
		{func() { h.sqlOf("db-1").Settings.RetainBackupsOnDelete = false }, "what becomes of the backups of Cloud SQL instance db-1 (gcp/lab, project proj, region us-central1) was changed meanwhile: it was not deleted"},
		{func() { h.sqlOf("db-1").CreateTime = "2026-01-01T00:00:00Z" }, "is another one by now, created 2026-01-01T00:00:00Z: it was not deleted"},
	} {
		h.rt.Stdin = &meanwhile{change: c.do}
		if err := h.run("sql", "instance", "delete", "db-1"); exitClass(err) != "general" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("err = %v, want %q", err, c.want)
		}
	}
	if len(h.sqlSent()) != 0 || h.sqlOf("db-1") == nil {
		t.Fatalf("sent %q", h.sqlSent())
	}
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "delete", "db-1"); err != nil || h.sqlOf("db-1") != nil {
		t.Errorf("unchanged = %v", err)
	}
}
