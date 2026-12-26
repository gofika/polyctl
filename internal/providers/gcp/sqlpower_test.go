package gcp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestSQLInstanceStopAndStart(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "stop", "db-1"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("without --yes = %v", err)
	}
	if err := h.run("sql", "instance", "stop", "db-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1 updated stopped"}) {
		t.Errorf("report = %q", got)
	}
	// Its backups would go with it: the time to say so is before the stop.
	if !strings.Contains(h.stderr.String(), "polyctl gcp sql instance update db-1 --keep-backups-on-delete") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if p := h.sqlPatches(); len(p) != 1 || strings.TrimSpace(p[0]) != `{"settings":{"activationPolicy":"NEVER"}}` {
		t.Errorf("patches = %q", p)
	}
	var v sqlInstanceView
	if err := h.run("sql", "instance", "get", "db-1"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&v); !v.Stopped || v.State != sqlRunnable {
		t.Errorf("get = %+v", v)
	}
	// Again: unchanged, without a question or a request.
	if err := h.run("sql", "instance", "stop", "db-1"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1 unchanged stopped"}) || len(h.sqlPatches()) != 1 {
		t.Errorf("report = %q", got)
	}
	// A setting Cloud SQL refuses to change now names the way out.
	h.gce.mu.Lock()
	h.gce.state().opError = "the instance is not running"
	h.gce.mu.Unlock()
	err := h.run("sql", "instance", "update", "db-1", "--deletion-protection", "--yes")
	if err == nil || !strings.Contains(err.Error(), "polyctl gcp sql instance start db-1") {
		t.Errorf("update of a stopped instance = %v", err)
	}
	if err := h.run("sql", "instance", "start", "db-1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1 updated started"}) || h.sqlOf("db-1").Settings.ActivationPolicy != sqlRunning {
		t.Errorf("report = %q", got)
	}
}

func TestSQLInstanceStopReplica(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1-replica", InstanceType: sqlReplica, MasterInstanceName: "proj:db-1"})
	err := h.run("sql", "instance", "stop", "db-1-replica", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "a read replica of db-1") || len(h.sqlPatches()) != 0 {
		t.Errorf("replica = %v", err)
	}
}

// On a terminal, stop offers the instances that run and start the stopped
// ones.
func TestSQLInstanceStopAsks(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	p := h.interactive("0")
	h.rt.Stdin = strings.NewReader("n\n")
	err := h.run("sql", "instance", "stop")
	if !strings.Contains(fmt.Sprint(err), "cancelled; Cloud SQL instance db-1 was not stopped") {
		t.Errorf("declined = %v", err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "db-1") || strings.Contains(l, "db-2") {
		t.Errorf("stop offers %s", l)
	}
	p = h.interactive("0")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "start"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "db-1") || !strings.Contains(l, "db-2  POSTGRES_17  STOPPED") {
		t.Errorf("start offers %s", l)
	}
}
