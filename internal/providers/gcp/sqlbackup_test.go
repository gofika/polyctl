package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// leftHarness is sqlHarness with two automated backups and one on
// demand of db-1.
func leftHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := sqlHarness(t, flags)
	h.gce.addSQLRun("db-1", 1700000000001, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-30T18:05:00Z")
	h.gce.addSQLRun("db-1", 1700000000002, sqlBackupOnDemand, sqlBackupSuccessful, "2025-12-31T09:00:00Z").Description = "before release 2.4"
	h.gce.addSQLRun("db-1", 1700000000003, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-31T18:05:00Z")
	return h
}

// deleteKeeping deletes db-1 of the harness with its backups kept and a
// final one taken.
func (h *gcpHarness) deleteKeeping() {
	h.t.Helper()
	s := h.sqlOf("db-1").Settings
	s.RetainBackupsOnDelete, s.FinalBackupConfig = true, &sqladmin.FinalBackupConfig{Enabled: true, RetentionDays: 30}
	if err := h.run("sql", "instance", "delete", "db-1", "--yes"); err != nil {
		h.t.Fatal(err)
	}
}

// Of an instance that exists only the backups taken on demand are for you
// to delete.
func TestSQLBackupDelete(t *testing.T) {
	h := leftHarness(t, app.Flags{})
	err := h.run("sql", "backup", "delete", "db-1", "1700000000002", "1700000000001", "--yes")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "is AUTOMATED: Cloud SQL deletes those itself") {
		t.Errorf("automated = %v", err)
	}
	if err := h.run("sql", "backup", "delete", "db-1", "42", "--yes"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), "`polyctl gcp sql backup list db-1` shows the ids") {
		t.Errorf("unknown = %v", err)
	}
	if err := h.run("sql", "backup", "delete", "db-1", "1700000000002"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without --yes = %v", err)
	}
	if err := h.runDry("sql", "backup", "delete", "db-1", "1700000000002"); err != nil {
		t.Fatal(err)
	}
	want := `sql-backup/db-1/1700000000002 would_delete ON_DEMAND, 2025-12-31T09:00:00Z, SUCCESSFUL, "before release 2.4"`
	if got := rows(h.report()); !slices.Equal(got, []string{want}) || len(h.sqlSent()) != 0 {
		t.Errorf("dry run = %q, sent %q", got, h.sqlSent())
	}
	if err := h.run("sql", "backup", "delete", "db-1", "1700000000002", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{"DELETE instances/db-1/backupRuns/1700000000002 "}) {
		t.Errorf("sent = %q", got)
	}
	if strings.Contains(h.stderr.String(), "no successful backup") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

// On a terminal the on-demand backups are offered, with what they are for.
func TestSQLBackupDeleteAsks(t *testing.T) {
	h := leftHarness(t, app.Flags{})
	p := h.interactive([]string{"1700000000002"})
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "backup", "delete", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "before release 2.4") || strings.Contains(l, sqlBackupAutomated) {
		t.Errorf("offered: %s", l)
	}
	if !strings.Contains(h.stderr.String(), "Delete backup 1700000000002 of Cloud SQL instance db-1 (") {
		t.Errorf("question: %s", h.stderr.String())
	}
}

// A deleted instance is found by the backups it left: they are listed,
// restored and deleted like those of one that exists.
func TestSQLBackupsOfADeletedInstance(t *testing.T) {
	h := leftHarness(t, app.Flags{})
	h.deleteKeeping()
	if !strings.Contains(h.stderr.String(), "polyctl gcp sql backup list db-1 --deleted") {
		t.Errorf("delete does not say how to find the backups: %s", h.stderr.String())
	}
	// Every backup that deleted instances left.
	var got []sqlBackupView
	if err := h.run("sql", "backup", "list", "--deleted"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&got)
	if len(got) != 4 || got[0].ID != "final-1" || got[0].Type != "FINAL" || got[0].Instance != "db-1" || got[0].Project != "proj" ||
		got[0].InstanceDeletedAt == "" || got[0].ExpiryTime == "" || got[1].ID != "b1700000000003" || got[1].StartTime != "2025-12-31T18:05:00Z" {
		t.Fatalf("left = %+v", got)
	}
	// The name alone finds them too, and says that the instance is gone.
	if err := h.run("sql", "backup", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&got); len(got) != 4 || !strings.Contains(h.stderr.String(), "note: Cloud SQL instance db-1 is deleted; these are the backups it left") ||
		!strings.Contains(h.stderr.String(), "4 backups of deleted Cloud SQL instance db-1 via gcp/lab, project proj") {
		t.Errorf("by name = %d backups: %s", len(got), h.stderr.String())
	}
	// The newest is restored, here under the old name.
	if err := h.run("sql", "instance", "restore", "db-1", "db-1", "--backup", "latest", "--yes"); err != nil {
		t.Fatal(err)
	}
	if reqs, over := h.sqlRestores(); len(reqs) != 1 || !strings.HasPrefix(reqs[0], "db-1 ") || !strings.Contains(reqs[0], `"backup":"projects/proj/backups/final-1"`) || len(over) != 0 {
		t.Errorf("restores = %q, overwritten %q", reqs, over)
	}
	if out := h.stderr.String(); !strings.Contains(out, "it gets the settings db-1 had (db-custom-2-7680, us-central1) and is billed until it is deleted") || strings.Contains(out, "is not touched") {
		t.Errorf("stderr: %s", out)
	}
	// The name is taken again: --deleted means the one that is gone.
	if err := h.run("sql", "backup", "delete", "db-1", "final-1", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("of the new instance = %v", err)
	}
	n := len(h.sqlSent())
	// An automated backup of a deleted instance may go, by the id it had
	// while the instance was there as well.
	if err := h.run("sql", "backup", "delete", "db-1", "1700000000001", "final-1", "--deleted", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent()[n:]; !slices.Equal(got, []string{"DELETE backups/b1700000000001 ", "DELETE backups/final-1 "}) {
		t.Errorf("sent = %q", got)
	}
	if strings.Contains(h.stderr.String(), "gone for good") {
		t.Errorf("two are left: %s", h.stderr.String())
	}
	// The last ones: its data is gone then.
	if err := h.run("sql", "backup", "delete", "db-1", "b1700000000002", "b1700000000003", "--deleted", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "no successful backup of deleted Cloud SQL instance db-1 is left then: its data is gone for good") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if err := h.run("sql", "backup", "list", "--deleted"); err != nil || strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Errorf("none left = %v, %q", err, h.stdout.String())
	}
	if err := h.run("sql", "backup", "delete", "db-1", "final-1", "--deleted", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("nothing left = %v", err)
	}
}

// A moment needs the logs of an instance that exists.
func TestSQLRestoreOfADeletedInstanceNeedsABackup(t *testing.T) {
	h := leftHarness(t, app.Flags{})
	h.deleteKeeping()
	err := h.run("sql", "instance", "restore", "db-1", "--point-in-time", "2025-12-31T12:00:00Z", "--yes")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "is deleted: restore one of the backups it left") {
		t.Errorf("moment = %v", err)
	}
	if err := h.run("sql", "instance", "restore", "nope", "--backup", "latest", "--yes"); exitClass(err) != "notfound" ||
		!strings.Contains(err.Error(), "nor a backup that a deleted instance of that name left") {
		t.Errorf("unknown = %v", err)
	}
}

// The table of what deleted instances left names the instance and the day
// it went; a terminal offers those instances after the ones that exist.
func TestSQLBackupsLeftOnATerminal(t *testing.T) {
	h := leftHarness(t, app.Flags{Output: "table"})
	h.deleteKeeping()
	if err := h.run("sql", "backup", "list", "--deleted"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"INSTANCE", "DELETED", "db-1", "2026-01-05", "final-1", "FINAL"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, h.stdout.String())
		}
	}
	p := h.interactive("1", "final-1")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "restore"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "db-2") || !strings.Contains(l, "db-1  deleted 2026-01-05  4 backups  project proj") {
		t.Errorf("offered: %s", l)
	}
}
