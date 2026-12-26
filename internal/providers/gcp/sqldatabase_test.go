package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// databaseHarness is sqlHarness with the databases of a server that has
// been in use.
func databaseHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := sqlHarness(t, flags)
	h.gce.addSQLDatabases("db-1",
		&sqladmin.Database{Name: "mysql", Charset: "utf8mb3", Collation: "utf8mb3_general_ci"},
		&sqladmin.Database{Name: "shop", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"},
		&sqladmin.Database{Name: "sys", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"},
		&sqladmin.Database{Name: "books_old", Charset: "utf8", Collation: "utf8_general_ci"})
	h.gce.addSQLDatabases("db-2", &sqladmin.Database{Name: "postgres", Charset: "UTF8", Collation: "en_US.UTF8"})
	return h
}

// databaseNames are the databases an instance of the fake has now.
func (h *gcpHarness) databaseNames(instance string) []string {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	var out []string
	for _, d := range h.gce.state().sqlDatabases["proj/"+instance] {
		out = append(out, d.Name)
	}
	return out
}

func TestSQLDatabaseList(t *testing.T) {
	h := databaseHarness(t, app.Flags{})
	if err := h.run("sql", "database", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	var got []sqlDatabaseView
	h.jsonOut(&got)
	var names []string
	for _, d := range got {
		names = append(names, d.Name)
	}
	// Its own databases first, then those of the server.
	if !slices.Equal(names, []string{"books_old", "shop", "mysql", "sys"}) {
		t.Fatalf("databases = %q", names)
	}
	if d := got[1]; d.Charset != "utf8mb4" || d.Collation != "utf8mb4_0900_ai_ci" || d.System || d.Instance != "db-1" || d.Project != "proj" || d.Profile != "lab" {
		t.Errorf("shop = %+v", d)
	}
	if !got[2].System || !got[3].System {
		t.Errorf("system databases = %+v", got[2:])
	}
	if !strings.Contains(h.stderr.String(), "4 databases of Cloud SQL instance db-1 via gcp/lab, project proj") {
		t.Errorf("title: %s", h.stderr.String())
	}
	// An instance without databases is an empty list.
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-3"})
	if err := h.run("sql", "database", "list", "db-3"); err != nil || strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Errorf("no databases = %v, %q", err, h.stdout.String())
	}
}

// A stopped instance has no server to answer: the error says how to start
// it.
func TestSQLDatabaseListStopped(t *testing.T) {
	h := databaseHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
	err := h.run("sql", "database", "list", "db-1")
	if err == nil || !strings.Contains(err.Error(), "is stopped: `polyctl gcp sql instance start db-1` starts it") {
		t.Errorf("stopped = %v", err)
	}
}

func TestSQLDatabaseCreate(t *testing.T) {
	h := databaseHarness(t, app.Flags{})
	if err := h.run("sql", "database", "create", "db-1", "ledger", "--charset", "utf8mb4", "--collation", "utf8mb4_bin", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-database/db-1/ledger created character set utf8mb4, collation utf8mb4_bin"}) {
		t.Errorf("report = %q", got)
	}
	sent := h.sqlSent()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "POST instances/db-1/databases ") || !strings.Contains(sent[0], `"charset":"utf8mb4"`) ||
		!strings.Contains(sent[0], `"collation":"utf8mb4_bin"`) || !strings.Contains(sent[0], `"name":"ledger"`) {
		t.Errorf("sent = %q", sent)
	}
	// Without a character set Cloud SQL chooses, and nothing is sent of it.
	if err := h.run("sql", "database", "create", "db-1", "plain", "--yes"); err != nil {
		t.Fatal(err)
	}
	if sent := h.sqlSent(); len(sent) != 2 || strings.Contains(sent[1], "charset") {
		t.Errorf("sent = %q", sent)
	}
	for _, c := range []struct {
		args  []string
		class string
		want  string
	}{
		{[]string{"db-1", "shop", "--yes"}, "usage", "has a database shop already (utf8mb4, utf8mb4_0900_ai_ci)"},
		{[]string{"db-1", "a/b", "--yes"}, "usage", "leave out slashes"},
		{[]string{"db-1", strings.Repeat("x", 65), "--yes"}, "usage", "at most 64 characters"},
		{[]string{"db-1", "other"}, "usage", "--yes"},
		{[]string{"db-2", "app", "--charset", "LATIN1", "--yes"}, "usage", "CREATE DATABASE in a SQL client"},
		{[]string{"nope", "app", "--yes"}, "notfound", "nope"},
	} {
		err := h.run(append([]string{"sql", "database", "create"}, c.args...)...)
		if exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v = %v", c.args, err)
		}
	}
	// The defaults of PostgreSQL may be named.
	if err := h.run("sql", "database", "create", "db-2", "app", "--charset", "utf8", "--collation", "en_US.UTF8", "--yes"); err != nil {
		t.Error(err)
	}
	if n := len(h.sqlSent()); n != 3 {
		t.Errorf("%d writes", n)
	}
}

func TestSQLDatabaseDelete(t *testing.T) {
	h := databaseHarness(t, app.Flags{})
	h.gce.addSQLRun("db-1", 1767290700000, sqlBackupAutomated, sqlBackupSuccessful, "2025-12-31T18:05:00Z")
	// A database of the server, or one that is not there, stops the command
	// before anything is deleted.
	for _, c := range []struct{ name, class, want string }{
		{"mysql", "usage", "cannot be deleted"},
		{"nope", "notfound", "polyctl gcp sql database list db-1"},
	} {
		err := h.run("sql", "database", "delete", "db-1", "books_old", c.name, "--yes")
		if exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s = %v", c.name, err)
		}
	}
	if err := h.runDry("sql", "database", "delete", "db-1", "books_old"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-database/db-1/books_old would_delete utf8 utf8_general_ci"}) || len(h.sqlSent()) != 0 {
		t.Errorf("dry run = %q, sent %q", got, h.sqlSent())
	}
	if err := h.run("sql", "database", "delete", "db-1", "books_old", "shop", "shop", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); len(got) != 2 || !strings.HasPrefix(got[0], "sql-database/db-1/books_old deleted") || !strings.HasPrefix(got[1], "sql-database/db-1/shop deleted") {
		t.Errorf("report = %q", got)
	}
	if got := h.databaseNames("db-1"); !slices.Equal(got, []string{"mysql", "sys"}) {
		t.Errorf("left = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "the newest backup of Cloud SQL instance db-1 is 1767290700000 (AUTOMATED, 2025-12-31T18:05:00Z)") {
		t.Errorf("backup: %s", h.stderr.String())
	}
}

// On a terminal the databases are ticked in a list without those of the
// server, and an instance without a backup is warned about.
func TestSQLDatabaseDeleteAsks(t *testing.T) {
	h := databaseHarness(t, app.Flags{})
	p := h.interactive([]string{"books_old"})
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "database", "delete", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "books_old") || !strings.Contains(l, "shop") || strings.Contains(l, "mysql") {
		t.Errorf("offered: %s", l)
	}
	if got := h.databaseNames("db-1"); !slices.Equal(got, []string{"mysql", "shop", "sys"}) {
		t.Errorf("left = %q", got)
	}
	for _, want := range []string{"Delete database books_old of Cloud SQL instance db-1 (", "has no successful backup"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
}
