package gcp

import (
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// flagHarness is sqlHarness with flags set on db-1.
func flagHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := sqlHarness(t, flags)
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wait_timeout", Value: "28800"}, {Name: "general_log", Value: "ON"}, {Name: "bare"}}
	return h
}

func TestSQLFlagList(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	list := func(args ...string) (rows []sqlFlagView) {
		t.Helper()
		if err := h.run(append([]string{"sql", "flag", "list"}, args...)...); err != nil {
			t.Fatal(err)
		}
		h.jsonOut(&rows)
		return rows
	}
	got := list("db-1")
	if len(got) != 3 || got[0].Name != "bare" || got[1].Name != "general_log" || got[2].Name != "wait_timeout" || *got[2].Value != "28800" || got[2].Unit != "s" ||
		*got[2].Minimum != 1 || *got[2].Maximum != 31536000 || got[2].RequiresRestart || got[2].Instance != "db-1" || got[2].Project != "proj" || got[2].Profile != "lab" {
		t.Errorf("set flags = %+v", got)
	}
	if !strings.Contains(h.stderr.String(), "3 database flags set, Cloud SQL instance db-1 via gcp/lab, project proj") {
		t.Errorf("title: %s", h.stderr.String())
	}
	// A part of the name finds flags that are not set too.
	if got = list("db-1", "Timeout"); len(got) != 2 || got[0].Name != "interactive_timeout" || got[0].Value != nil || !strings.Contains(h.stdout.String(), `"value": null`) {
		t.Errorf("timeout = %+v", got)
	}
	// Where the value of a flag that is not set can be read.
	if !strings.Contains(h.stderr.String(), `note: "default" is the value the server has by itself, which Cloud SQL does not tell; in a SQL client, SHOW GLOBAL VARIABLES LIKE 'interactive_timeout' shows it`) {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	// What PostgreSQL has per user is named when it is looked for among
	// the flags.
	list("db-2", "timeout")
	for _, want := range []string{"in a SQL client, SHOW idle_in_transaction_session_timeout shows it",
		"note: idle_session_timeout is no flag of Cloud SQL: a user or a database has it instead, set in a SQL client with ALTER ROLE <user> SET idle_session_timeout = '10min' or ALTER DATABASE <database> SET idle_session_timeout = '10min'",
		"note: statement_timeout is no flag of Cloud SQL"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	if list("db-1"); strings.Contains(h.stderr.String(), "note:") {
		t.Errorf("the flags that are set need no note: %s", h.stderr.String())
	}
	if got = list("db-1", "--all"); len(got) != len(sqlFlagLists["MYSQL_8_4"]) {
		t.Errorf("--all = %d flags", len(got))
	}
	// Nothing found, and nothing set, are no failures.
	if got = list("db-1", "nothing"); len(got) != 0 || !strings.Contains(h.stderr.String(), `no database flags of MYSQL_8_4 with "nothing" in the name`) {
		t.Errorf("nothing = %+v, %s", got, h.stderr.String())
	}
	if got = list("db-2"); len(got) != 0 || !strings.Contains(h.stderr.String(), "`polyctl gcp sql flag list db-2 <text>` finds one") {
		t.Errorf("db-2 = %+v, %s", got, h.stderr.String())
	}
	if err := h.run("sql", "flag", "list", "nope"); exitClass(err) != "notfound" {
		t.Errorf("unknown = %v", err)
	}
	// RESTART is about an instance that runs: a stopped one says so, to
	// people and to a script.
	const stopped = "note: Cloud SQL instance db-2 is stopped: no change of a flag restarts it now, and it has a change from its next start; RESTART has `not now` for a flag that restarts an instance that runs"
	if got = list("db-2", "max_connections"); got[0].Stopped || !got[0].RequiresRestart || strings.Contains(h.stderr.String(), stopped) || strings.Contains(h.stdout.String(), `"stopped"`) {
		t.Errorf("a running instance = %+v\n%s", got, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	if got = list("db-2", "max_connections"); !got[0].Stopped || !got[0].RequiresRestart || !strings.Contains(h.stderr.String(), stopped) || !strings.Contains(h.stdout.String(), `"stopped": true`) {
		t.Errorf("a stopped instance = %+v\n%s", got, h.stderr.String())
	}
	// Flags that take no restart need no such note.
	if list("db-2", "idle_in_transaction"); strings.Contains(h.stderr.String(), "is stopped") {
		t.Errorf("a stopped instance, no flag that restarts: %s", h.stderr.String())
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = ""
	h.gce.state().noFlags = true
	if err := h.run("sql", "flag", "list", "db-1"); exitClass(err) != "general" || !strings.Contains(err.Error(), "the flags of MYSQL_8_4 could not be read") {
		t.Errorf("refused = %v", err)
	}
}

func TestSQLFlagListTable(t *testing.T) {
	h := flagHarness(t, app.Flags{Output: "table"})
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "idle_in_transaction_session_timeout", Value: "600"}, {Name: "anon.salt", Value: "never-shown"}, {Name: "gone_flag", Value: "7"}}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"db-1", "--all"}, []string{"RESTART", "28800s (8h)", "default", "1 to 100000", "on or off", "one of FILE, TABLE, NONE", "one or more of ANSI_QUOTES", "5242880B or more", "a time zone, such as +09:00", "a number", "no value"}},
		{[]string{"db-2"}, []string{"600ms", "0 to 2147483647ms", "(hidden)", "gone_flag"}},
	} {
		if err := h.run(append([]string{"sql", "flag", "list"}, c.args...)...); err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(h.stdout.String(), want) {
				t.Errorf("%q lacks %q:\n%s", c.args, want, h.stdout.String())
			}
		}
	}
	// RESTART is before TAKES, whose long lists then wrap by themselves.
	if !strings.Contains(h.stdout.String(), "NAME                                 VALUE     RESTART  TAKES") {
		t.Errorf("columns:\n%s", h.stdout.String())
	}
	// A long list of values is cut short among other flags, and says where
	// it is whole: for the flag alone, or named by its whole name.
	const whole, short, note = "hebrew, utf8mb4", "latin2, swe7, ...", "note: a list of values that ends in \"...\" is cut short; `polyctl gcp sql flag list db-1 <name>` has the whole one"
	for _, c := range []struct {
		args       []string
		cut, whole int
	}{
		{[]string{"db-1", "--all"}, 2, 0},
		{[]string{"db-1", "character"}, 2, 0},
		{[]string{"db-1", "character_set_server"}, 1, 1},
		{[]string{"db-1", "Character-Set-Server_x"}, 0, 1},
	} {
		if err := h.run(append([]string{"sql", "flag", "list"}, c.args...)...); err != nil {
			t.Fatal(err)
		}
		out := h.stdout.String()
		if strings.Count(out, short) != c.cut || strings.Count(out, whole) != c.whole || strings.Contains(h.stderr.String(), note) != (c.cut > 0) {
			t.Errorf("%q: %d cut, %d whole\n%s%s", c.args, strings.Count(out, short), strings.Count(out, whole), out, h.stderr.String())
		}
	}
	if err := h.run("sql", "instance", "get", "db-2"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); !strings.Contains(out, "idle_in_transaction_session_timeout=600ms, anon.salt=(hidden), gone_flag=7") || !strings.Contains(out, "db-custom-4-15360 (4 vCPUs, 15GB)") {
		t.Errorf("instance get: %s", out)
	}
	h2 := flagHarness(t, app.Flags{})
	h2.sqlOf("db-2").Settings.DatabaseFlags = h.sqlOf("db-2").Settings.DatabaseFlags
	for _, args := range [][]string{{"sql", "instance", "list"}, {"sql", "flag", "list", "db-2"}} {
		if err := h2.run(args...); err != nil || strings.Contains(h2.stdout.String(), "never-shown") {
			t.Errorf("%q = %v\n%s", args, err, h2.stdout.String())
		}
	}
}

// Setting a flag sends the others along: Cloud SQL replaces the whole list.
func TestSQLFlagSet(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	args := []string{"sql", "flag", "set", "db-1", "max_connections=500", "wait-timeout=10m", "general_log=on"}
	want := []string{"sql-instance/db-1/flag/max_connections would_update default -> 500", "sql-instance/db-1/flag/wait_timeout would_update 28800s (8h) -> 600s (10m)",
		"sql-instance/db-1/flag/general_log unchanged ON"}
	if err := h.runDry(args...); err != nil {
		t.Fatal(err)
	}
	const sessions = "note: connections that are open keep the old value of wait_timeout until they connect again"
	if got := rows(h.report()); !slices.Equal(got, want) || len(h.sqlSent()) != 0 || strings.Contains(h.stderr.String(), "warning") || !strings.Contains(h.stderr.String(), sessions) {
		t.Errorf("dry run = %q, sent %q\n%s", got, h.sqlSent(), h.stderr.String())
	}
	// A script reads the values and the restart from the report: a flag
	// that is not set has no value, and one that holds a time or a size
	// has its unit. It reads what the note says too: the open connections
	// keep the old timeout until they connect again.
	if c := h.report().Changes; !maps.Equal(c[0].Attrs, map[string]string{"to": "500", "restart": "false", "request_restart": "false"}) ||
		!maps.Equal(c[1].Attrs, map[string]string{"from": "28800", "to": "600", "restart": "false", "request_restart": "false", "unit": "s", "reconnect": "true"}) || !maps.Equal(c[2].Attrs, map[string]string{"from": "ON", "to": "ON", "request_restart": "false"}) {
		t.Errorf("attrs = %v, %v, %v", c[0].Attrs, c[1].Attrs, c[2].Attrs)
	}
	if err := h.run(args...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.sqlSent()) != 0 {
		t.Fatalf("without --yes = %v, sent %q", err, h.sqlSent())
	}
	h.sqlOf("db-1").ReplicaNames = []string{"db-1-replica"}
	if err := h.run(append(args, "--yes")...); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-1 {"settings":{"databaseFlags":[{"name":"general_log","value":"ON"},{"name":"bare"},{"name":"max_connections","value":"500"},{"name":"wait_timeout","value":"600"}]}}`}) {
		t.Errorf("sent %q", got)
	}
	for _, want := range []string{sessions, "note: its read replicas have database flags of their own: db-1-replica",
		"to go back: polyctl gcp sql flag set db-1 wait_timeout=28800 --remove max_connections\n"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	// Again: nothing changes, nothing is asked.
	if err := h.run(args...); err != nil || len(h.sqlSent()) != 1 {
		t.Errorf("again = %v, sent %q", err, h.sqlSent())
	}
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=600", "wait_timeout=700", "--yes", "--no-wait"); err != nil || !strings.Contains(h.stderr.String(), "`polyctl gcp sql operation list db-1` shows how it goes") {
		t.Errorf("--no-wait = %v\n%s", err, h.stderr.String())
	}
	// Every flag of the request says that it is only requested.
	for _, c := range h.report().Changes {
		if c.Action != platform.UpdateRequested || !strings.HasPrefix(c.Attrs["operation"], "op-") || c.Attrs["to"] == "" {
			t.Errorf("%s, not waited for = %s %v", c.Resource, c.Action, c.Attrs)
		}
	}
	h.gce.state().opError = "INVALID_FLAG"
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=700", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "INVALID_FLAG") {
		t.Errorf("a failed change = %v", err)
	}
}

// An instance that was started while the question was open is left as it
// is, and the error does not say that it is stopped, as it was when it was
// shown.
func TestSQLFlagStartedMeanwhile(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
	reads := 0
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-1" {
			if reads++; reads == 2 {
				h.gce.state().sqlInstances["proj/db-1"].Settings.ActivationPolicy = "ALWAYS"
			}
		}
		return nil
	}
	err := h.run("sql", "flag", "set", "db-1", "max_connections=500", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "Cloud SQL instance db-1 was started meanwhile: nothing was changed; run the command again") ||
		strings.Contains(err.Error(), "is stopped") || len(h.sqlSent()) != 0 {
		t.Errorf("started meanwhile = %v, sent %q", err, h.sqlSent())
	}
}

// The value of a secret is shown nowhere, so that nothing here sets it
// again once it is replaced or taken off: the command says so before it
// asks and after the change, and the report marks the flag, whose from and
// to are not its values.
func TestSQLFlagSecret(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "anon.salt", Value: "never-shown"}}
	const before = "note: the value anon.salt has now is a secret, which polyctl does not show: no command here sets it again after this change, so keep it where you can find it again\n"
	const after = "note: to have the anon.salt of before again, set it with the value you kept: polyctl gcp sql flag set db-2 anon.salt=<value>\n"
	said := func() string { return h.stdout.String() + h.stderr.String() }
	if err := h.runDry("sql", "flag", "remove", "db-2", "anon.salt"); err != nil || !strings.Contains(h.stderr.String(), before) || strings.Contains(said(), "never-shown") {
		t.Errorf("a dry run = %v\n%s", err, said())
	}
	if a := h.report().Changes[0].Attrs; a["secret"] != "true" || a["from"] != "(hidden)" || a["from_lost"] != "true" {
		t.Errorf("attrs = %v", a)
	}
	for _, args := range [][]string{{"sql", "flag", "set", "db-2", "anon.salt=another-one", "--yes"}, {"sql", "flag", "remove", "db-2", "anon.salt", "--yes"}} {
		if err := h.run(args...); err != nil {
			t.Fatal(err)
		}
		if out := said(); !strings.Contains(out, before) || !strings.Contains(out, after) || strings.Contains(out, "to go back") ||
			strings.Contains(out, "never-shown") || strings.Contains(out, "another-one") {
			t.Errorf("%q:\n%s", args, out)
		}
		if a := h.report().Changes[0].Attrs; a["secret"] != "true" || a["from"] != "(hidden)" || args[2] == "set" && a["to"] != "(hidden)" {
			t.Errorf("%q: attrs = %v", args, a)
		}
	}
	// One that is not set has nothing to lose: what goes back takes it off.
	if err := h.run("sql", "flag", "set", "db-2", "anon.salt=another-one", "--yes"); err != nil || strings.Contains(said(), "is a secret") ||
		!strings.Contains(h.stderr.String(), "to go back: polyctl gcp sql flag remove db-2 anon.salt\n") || h.report().Changes[0].Attrs["secret"] != "true" || h.report().Changes[0].Attrs["from_lost"] != "" {
		t.Errorf("a secret that was not set = %v\n%s", err, said())
	}
	// The list marks the flag as well.
	if err := h.run("sql", "flag", "list", "db-2"); err != nil {
		t.Fatal(err)
	}
	var rows []sqlFlagView
	h.jsonOut(&rows)
	if len(rows) != 1 || !rows[0].Secret || *rows[0].Value != "(hidden)" || strings.Contains(said(), "another-one") {
		t.Errorf("list = %+v\n%s", rows, said())
	}
}

// --remove takes flags off with the request that sets others, and the way
// back is one command too: one restart at most.
func TestSQLFlagSetAndRemove(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=500", "--remove", "Wait-Timeout,interactive_timeout", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-1 {"settings":{"databaseFlags":[{"name":"general_log","value":"ON"},{"name":"bare"},{"name":"max_connections","value":"500"}]}}`}) {
		t.Errorf("sent %q", got)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1/flag/max_connections updated default -> 500",
		"sql-instance/db-1/flag/wait_timeout updated 28800s (8h) -> default", "sql-instance/db-1/flag/interactive_timeout unchanged default"}) {
		t.Errorf("rows = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "to go back: polyctl gcp sql flag set db-1 wait_timeout=28800 --remove max_connections\n") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	// The way back is taken as it is printed.
	if err := h.run("sql", "flag", "set", "db-1", "wait_timeout=28800", "--remove", "max_connections", "--yes"); err != nil ||
		!strings.Contains(h.stderr.String(), "to go back: polyctl gcp sql flag set db-1 max_connections=500 --remove wait_timeout\n") {
		t.Errorf("back = %v\n%s", err, h.stderr.String())
	}
	// --remove alone is the change of sql flag remove.
	if err := h.run("sql", "flag", "set", "db-1", "--remove", "wait_timeout", "--remove", "general_log", "--yes"); err != nil ||
		!strings.Contains(h.stderr.String(), "to go back: polyctl gcp sql flag set db-1 wait_timeout=28800 general_log=ON\n") {
		t.Errorf("--remove alone = %v\n%s", err, h.stderr.String())
	}
	if got := h.sqlSent(); !strings.HasSuffix(got[len(got)-1], `{"settings":{"databaseFlags":[{"name":"bare"}]}}`) {
		t.Errorf("sent %q", got)
	}
	sent := len(h.sqlSent())
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"db-1", "max_connections=5", "--remove", "nothing"}, `--remove: MYSQL_8_4 has no flag called "nothing"`},
		{[]string{"db-1", "max_connections=5", "--remove", "Max-Connections"}, "--remove: the flag max_connections is set by <name>=<value> too"},
	} {
		if err := h.run(append(append([]string{"sql", "flag", "set"}, c.args...), "--yes")...); exitClass(err) != "usage" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q = %s %v", c.args, exitClass(err), err)
		}
	}
	// Without --remove a <name>=<value> is still needed.
	if err := h.run("sql", "flag", "set", "db-1", "--yes"); err == nil || !strings.Contains(err.Error(), "requires at least 2 arg") {
		t.Errorf("neither = %v", err)
	}
	if len(h.sqlSent()) != sent {
		t.Errorf("sent %q", h.sqlSent())
	}
}

// A text that is empty, or that is the word for a flag that is not set, is
// told from a flag that is not set: it is in quotes.
func TestSQLFlagTextLikeDefault(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	for spec, want := range map[string]string{"log_statement=default": `default -> 'default'`, "log_statement=": `default -> ''`, "bare": "default -> set", "log_statement=all": "default -> all"} {
		if err := h.runDry("sql", "flag", "set", "db-2", spec); err != nil {
			t.Fatal(err)
		}
		if got := rows(h.report()); len(got) != 1 || !strings.HasSuffix(got[0], " "+want) {
			t.Errorf("%s = %q, want %s", spec, got, want)
		}
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "default"}, {Name: "anon.salt"}, {Name: "bare"}}
	if err := h.runDry("sql", "flag", "remove", "db-2", "log_statement", "anon.salt", "bare"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{`sql-instance/db-2/flag/log_statement would_update 'default' -> default`,
		`sql-instance/db-2/flag/anon.salt would_update '' -> default`, "sql-instance/db-2/flag/bare would_update set -> default"}) {
		t.Errorf("remove = %q", got)
	}
	// The same value again changes nothing.
	if err := h.runDry("sql", "flag", "set", "db-2", "log_statement=default"); err != nil || !slices.Equal(rows(h.report()), []string{`sql-instance/db-2/flag/log_statement unchanged 'default'`}) {
		t.Errorf("again = %v %q", err, rows(h.report()))
	}
	table := flagHarness(t, app.Flags{Output: "table"})
	table.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "default"}}
	if err := table.run("sql", "flag", "list", "db-2"); err != nil || !strings.Contains(table.stdout.String(), `log_statement  'default'`) {
		t.Errorf("list = %v\n%s", err, table.stdout.String())
	}
}

// The table of a stopped instance has no "yes" that a note would have to
// take back.
func TestSQLFlagListStopped(t *testing.T) {
	const stopped = "note: Cloud SQL instance db-2 is stopped: no change of a flag restarts it now, and it has a change from its next start; RESTART has `not now` for a flag that restarts an instance that runs"
	table := flagHarness(t, app.Flags{Output: "table"})
	table.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	if err := table.run("sql", "flag", "list", "db-2", "max_connections"); err != nil || !strings.Contains(table.stdout.String(), "default  not now  14 to 262143") || !strings.Contains(table.stderr.String(), stopped) {
		t.Errorf("the table of a stopped instance = %v\n%s%s", err, table.stdout.String(), table.stderr.String())
	}
	if err := table.run("sql", "flag", "list", "db-2", "idle_in_transaction"); err != nil || !strings.Contains(table.stdout.String(), "default  no  ") || strings.Contains(table.stdout.String(), "not now") {
		t.Errorf("a flag that restarts nothing = %v\n%s", err, table.stdout.String())
	}
}

// The table of a change that was not waited for does not call it done, and
// names the operation.
func TestSQLFlagRequestedTable(t *testing.T) {
	table := flagHarness(t, app.Flags{Output: "table"})
	if err := table.run("sql", "flag", "set", "db-1", "max_connections=600", "wait_timeout=700", "--yes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"update requested  default -> 600; operation op-", "update requested  28800s (8h) -> 700s (11m40s); operation op-"} {
		if !strings.Contains(table.stdout.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, table.stdout.String())
		}
	}
	if !strings.Contains(table.stderr.String(), "update requested 2 via gcp/lab") {
		t.Errorf("heading: %s", table.stderr.String())
	}
}

// A flag that restarts the server says so; its read replicas restart too.
func TestSQLFlagRestart(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2"})
	if err := h.runDry("sql", "flag", "set", "db-2", "max_connections=300", "idle_in_transaction_session_timeout=5m"); err != nil {
		t.Fatal(err)
	}
	if out := h.stderr.String(); !strings.Contains(out, "warning: this restarts Cloud SQL instance db-2, for max_connections: its connections are closed and must be opened again; its read replicas restart too") {
		t.Errorf("stderr: %s", out)
	}
	if got := rows(h.report()); got[0] != "sql-instance/db-2/flag/max_connections would_update default -> 300; restarts the instance" ||
		got[1] != "sql-instance/db-2/flag/idle_in_transaction_session_timeout would_update default -> 300000ms (5m)" {
		t.Errorf("rows = %q", got)
	}
	// A script reads which replicas restart with which flag, and which
	// of them take the flag over, as the note has it.
	if want := "note: its read replica db-2-replica gets max_connections=300 from it too: it has not set the flag\n"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	// The request restarts the instance, which the row of the flag that
	// takes no restart says too: a script that reads that row alone does
	// not take the change for one without a restart.
	if c := h.report().Changes; !maps.Equal(c[0].Attrs, map[string]string{"to": "300", "restart": "true", "request_restart": "true", "request_replicas_restart": "true", "replicas": "db-2-replica", "replicas_restart": "true", "replicas_follow": "db-2-replica"}) ||
		!maps.Equal(c[1].Attrs, map[string]string{"to": "300000", "restart": "false", "request_restart": "true", "request_replicas_restart": "true", "replicas": "db-2-replica", "replicas_restart": "false", "unit": "ms"}) {
		t.Errorf("attrs = %v, %v", c[0].Attrs, c[1].Attrs)
	}
	// So does the row of a flag that is as asked already, set or not: it
	// may be the first of the report, and the request restarts all the same.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "work_mem", Value: "8192"}}
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=8192", "max_connections=300", "--remove", "log_statement"); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes; c[0].Action != platform.Unchanged || c[0].Attrs["request_restart"] != "true" || c[0].Attrs["request_replicas_restart"] != "true" || c[0].Attrs["restart"] != "" ||
		c[2].Action != platform.Unchanged || !maps.Equal(c[2].Attrs, map[string]string{"request_restart": "true", "request_replicas_restart": "true"}) {
		t.Errorf("unchanged rows = %v, %v", c[0], c[2])
	}
	// Nothing is sent when every flag is as asked: there is no request.
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=8192"); err != nil || h.report().Changes[0].Attrs["request_restart"] != "" {
		t.Errorf("all unchanged = %v, %v", err, h.report().Changes[0].Attrs)
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	if err := h.runDry("sql", "flag", "set", "db-2", "idle_in_transaction_session_timeout=5m"); err != nil || strings.Contains(h.stderr.String(), "restarts") {
		t.Errorf("no restart = %v\n%s", err, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	if err := h.runDry("sql", "flag", "set", "db-2", "max_connections=300"); err != nil || strings.Contains(h.stderr.String(), "restarts") || strings.Contains(h.stdout.String(), "restarts") {
		t.Errorf("stopped = %v\n%s", err, h.stderr.String())
	}
	// It stays stopped, which a note and the report say.
	if a := h.report().Changes[0].Attrs; a["stopped"] != "true" || a["restart"] != "false" ||
		!strings.Contains(h.stderr.String(), "note: Cloud SQL instance db-2 is stopped and stays so; `polyctl gcp sql instance start db-2` starts it") {
		t.Errorf("stopped: attrs %v\n%s", a, h.stderr.String())
	}
	// The row of a flag that is as asked says it too, when another changes.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "work_mem", Value: "8192"}}
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=8192", "max_connections=300"); err != nil {
		t.Fatal(err)
	}
	if a := h.report().Changes[0].Attrs; a["stopped"] != "true" || a["request_restart"] != "false" {
		t.Errorf("stopped, unchanged row: %v", a)
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	// Nor is anything said about the connections of a stopped instance.
	h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
	if err := h.runDry("sql", "flag", "set", "db-1", "wait_timeout=10m"); err != nil || strings.Contains(h.stderr.String(), "connections") || h.report().Changes[0].Attrs["reconnect"] != "" {
		t.Errorf("stopped = %v\n%s", err, h.stderr.String())
	}
}

// Every flag of MySQL that a connection has a value of its own of says that
// the open connections keep the old one: the time after which a query is a
// slow one as the timeouts do, and a flag the server alone has does not.
func TestSQLFlagSetSessionFlags(t *testing.T) {
	if !slices.IsSorted(sqlSessionFlags) || len(slices.Compact(slices.Clone(sqlSessionFlags))) != len(sqlSessionFlags) {
		t.Errorf("sqlSessionFlags are not in the order of their names, each once")
	}
	for _, name := range []string{"wait_timeout", "interactive_timeout", "net_read_timeout", "net_write_timeout", "lock_wait_timeout", "innodb_lock_wait_timeout",
		"max_execution_time", "long_query_time", "sort_buffer_size", "join_buffer_size", "tmp_table_size", "sql_mode", "max_allowed_packet", "default_time_zone"} {
		if !slices.Contains(sqlSessionFlags, name) {
			t.Errorf("sqlSessionFlags lack %s", name)
		}
	}
	for _, name := range []string{"max_connections", "slow_query_log", "general_log", "innodb_buffer_pool_size", "innodb_log_buffer_size"} {
		if slices.Contains(sqlSessionFlags, name) {
			t.Errorf("sqlSessionFlags have %s, which the server alone has", name)
		}
	}
	h := flagHarness(t, app.Flags{})
	if err := h.runDry("sql", "flag", "set", "db-1", "long_query_time=1.5", "sql_mode=ANSI_QUOTES", "log_output=TABLE"); err != nil {
		t.Fatal(err)
	}
	c := h.report().Changes
	if c[0].Attrs["reconnect"] != "true" || c[1].Attrs["reconnect"] != "true" || c[2].Attrs["reconnect"] != "" ||
		!strings.Contains(h.stderr.String(), "note: connections that are open keep the old value of long_query_time, sql_mode until they connect again\n") {
		t.Errorf("attrs = %v, %v, %v\n%s", c[0].Attrs, c[1].Attrs, c[2].Attrs, h.stderr.String())
	}
	// PostgreSQL has no such flags: a change reaches the open connections.
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=64MB"); err != nil || h.report().Changes[0].Attrs["reconnect"] != "" || strings.Contains(h.stderr.String(), "connect again") {
		t.Errorf("PostgreSQL = %v %v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
}

// A text is the value as it is typed, on a terminal as in an argument: the
// spaces at its ends are part of it. The report has such a text in quotes,
// and one that is two quotes apart from one that is empty.
func TestSQLFlagTextAsTyped(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	p := h.interactive("log_statement", " ddl  ")
	if err := h.run("sql", "flag", "set", "db-2", "--yes"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := p.Titles(); !strings.HasSuffix(got[1], "a text (Cloud SQL lists no values), taken as it is typed, with the spaces at its ends") {
		t.Errorf("the question = %q", got)
	}
	if c := h.report().Changes[0]; c.Attrs["to"] != " ddl  " || c.Detail != `default -> ' ddl  '` || h.sqlOf("db-2").Settings.DatabaseFlags[0].Value != " ddl  " {
		t.Errorf("typed on a terminal = %q %v", c.Detail, c.Attrs)
	}
	// An argument says the same, and the list has the quotes too.
	if err := h.runDry("sql", "flag", "set", "db-2", "log_statement= ddl  "); err != nil || h.report().Changes[0].Action != platform.Unchanged || h.report().Changes[0].Detail != `' ddl  '` {
		t.Errorf("the same as an argument = %v %+v", err, h.report().Changes[0])
	}
	// A secret is shown nowhere, so that spaces at its ends would not be
	// seen: typed on a terminal it is taken without them.
	p = h.interactive("anon.salt", "  salt ")
	if err := h.run("sql", "flag", "set", "db-2", "--yes"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := sqlFlagsSet(h.sqlOf("db-2"))["anon.salt"]; got != "salt" || strings.Contains(p.Titles()[1], "as it is typed") {
		t.Errorf("a secret typed on a terminal = %q; %q", got, p.Titles())
	}
	// An empty text and two quotes are not the same value, and do not look
	// the same.
	if err := h.run("sql", "flag", "set", "db-2", "log_statement=", "--yes"); err != nil || h.report().Changes[0].Detail != `' ddl  ' -> ''` {
		t.Fatalf("an empty text = %v %+v", err, h.report().Changes[0])
	}
	if err := h.runDry("sql", "flag", "set", "db-2", `log_statement=""`); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Detail != `'' -> '""'` || c.Attrs["from"] != "" || c.Attrs["to"] != `""` {
		t.Errorf("two quotes = %q %v", c.Detail, c.Attrs)
	}
	// The quotes are those a shell takes: what is between them is the
	// text, a $ and a backslash too, so that the text typed back as it is
	// shown is the text. One a shell takes as it is has none.
	for value, want := range map[string]string{`%m "app" `: `'%m "app" '`, `"%m"`: `'"%m"'`, `%m "app" x`: `'%m "app" x'`, "default": `'default'`, "ddl": "ddl",
		" %m $zone ": `' %m $zone '`, "a`b\\c": "'a`b\\c'", "it's": `'it'\''s'`, "%m:%p/%u_%d-1.0,x@y+z=w": "%m:%p/%u_%d-1.0,x@y+z=w", "a;b": "'a;b'", "a>b": "'a>b'", "*": "'*'", "~x": "'~x'"} {
		got := shownFlag("POSTGRES_17", "log_statement", value)
		if got != want {
			t.Errorf("%q is shown as %s, want %s", value, got, want)
		}
		// A shell gives the text back, where there is one to ask.
		if runtime.GOOS == "windows" {
			continue
		}
		out, err := exec.Command("sh", "-c", "printf %s "+got).Output()
		if err != nil || string(out) != value {
			t.Errorf("%q, shown as %s, is %q to a shell (%v)", value, got, out, err)
		}
	}
	// A number is none of it, and a secret stays hidden.
	if got := shownFlag("POSTGRES_17", "anon.salt", " x "); got != "(hidden)" {
		t.Errorf("a secret with spaces = %q", got)
	}
}

// A read replica of PostgreSQL takes no value below that of its primary.
func TestSQLFlagReplica(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2"})
	set := func(spec string) error { return h.run("sql", "flag", "set", "db-2-replica", spec, "--yes") }
	// The primary has its default: Cloud SQL says whether the value is
	// high enough, and the command where to read the default.
	if err := set("max_connections=300"); err != nil || !strings.Contains(h.stderr.String(), "note: Cloud SQL takes a max_connections on a read replica that is that of its primary or higher; db-2 has its default, which a SQL client shows with SHOW max_connections") {
		t.Errorf("default on the primary = %v\n%s", err, h.stderr.String())
	}
	// The report has what the note says: the least is not known here.
	if a := h.report().Changes[0].Attrs; a["primary_default"] != "true" || a["primary_value"] != "" || a["primary"] != "db-2" {
		t.Errorf("default on the primary: attrs %v", a)
	}
	// The value the replica has then is told the same of, and so is taking
	// it off: what the replica has without it is not known here, nor
	// whether Cloud SQL takes the value again.
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=300"); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Action != platform.Unchanged || c.Attrs["primary_default"] != "true" || c.Attrs["primary"] != "db-2" {
		t.Errorf("the value it has: %v %v", c.Action, c.Attrs)
	}
	const off = "note: without a value of its own, db-2-replica has its default of max_connections, or that of its primary db-2 when that is higher: Cloud SQL tells neither, and a SQL client shows what it has with SHOW max_connections; it takes max_connections=300 on db-2-replica again while that is the value of db-2 or higher\n"
	if err := h.runDry("sql", "flag", "remove", "db-2-replica", "max_connections"); err != nil || !strings.Contains(h.stderr.String(), off) {
		t.Errorf("taken off = %v\n%s", err, h.stderr.String())
	}
	if a := h.report().Changes[0].Attrs; a["primary_default"] != "true" || a["primary"] != "db-2" || a["from"] != "300" || a["to"] != "" {
		t.Errorf("taken off: attrs %v", a)
	}
	// One that a replica does not take over has none of it.
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "work_mem=8MB"); err != nil || h.report().Changes[0].Attrs["primary_default"] != "" {
		t.Errorf("another flag = %v, attrs %v", err, h.report().Changes[0].Attrs)
	}
	sent := len(h.sqlSent())
	if err := set("max_parallel_workers=4"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "max_parallel_workers is not set on db-2, the primary of the read replica db-2-replica") ||
		!strings.Contains(err.Error(), "`polyctl gcp sql flag set db-2 max_parallel_workers=<value>`") {
		t.Errorf("a flag the primary must have first = %v", err)
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}, {Name: "max_parallel_workers", Value: "8"}}
	if err := set("max_connections=400"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "max_connections=400 is below the 500 of db-2, the primary of the read replica db-2-replica") {
		t.Errorf("below the primary = %v", err)
	}
	// A dry run refuses it too.
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=400"); exitClass(err) != "usage" {
		t.Errorf("dry run below the primary = %v", err)
	}
	if got := len(h.sqlSent()); got != sent {
		t.Errorf("sent %d requests more", got-sent)
	}
	// The replica has what its primary has for as long as it sets nothing
	// itself: the report says so, since "default -> 500" would read as a
	// change of what is in effect.
	for _, c := range []struct {
		flags []*sqladmin.DatabaseFlags
		want  string
	}{
		{nil, "default (its primary has 500) -> 500; restarts the instance"},
		{[]*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "300"}}, "300 (its primary has 500) -> 500; restarts the instance"},
		{[]*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "600"}}, "600 -> 500; restarts the instance"},
	} {
		h.sqlOf("db-2-replica").Settings.DatabaseFlags = c.flags
		if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=500", "idle_in_transaction_session_timeout=5m"); err != nil {
			t.Fatal(err)
		}
		if got := h.report().Changes; got[0].Detail != c.want || got[0].Attrs["primary_value"] != "500" || got[0].Attrs["primary"] != "db-2" ||
			strings.Contains(got[1].Detail, "primary") || got[1].Attrs["primary_value"] != "" || got[1].Attrs["primary"] != "" {
			t.Errorf("as its primary = %+v, want %q", got, c.want)
		}
		// From 300 or from nothing the replica has the 500 of its primary
		// before and after, and restarts for the value that is set alone:
		// a note says so, and the report. From 600 it has 100 less.
		const stays = "note: this leaves what db-2-replica has of max_connections as it is: the 500 of its primary db-2, before the change and after it; what changes is the value set on db-2-replica itself, and the restart is for that alone\n"
		same := !strings.HasPrefix(c.want, "600")
		if got := h.report().Changes; (got[0].Attrs["in_effect_unchanged"] == "true") != same || got[1].Attrs["in_effect_unchanged"] != "" || strings.Contains(h.stderr.String(), stays) != same {
			t.Errorf("%s: in effect: %+v\n%s", c.want, got[0].Attrs, h.stderr.String())
		}
	}
	// A value above that of the primary is one the replica has itself.
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=700"); err != nil || h.report().Changes[0].Attrs["in_effect_unchanged"] != "" || strings.Contains(h.stderr.String(), "this leaves what") {
		t.Errorf("above the primary = %v, %+v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
	for _, spec := range []string{"max_connections=500", "max_parallel_workers=16", "idle_in_transaction_session_timeout=5m"} {
		if err := set(spec); err != nil {
			t.Errorf("%s = %v", spec, err)
		}
	}
	// Taken off the replica, a flag is that of the primary again: the
	// report and a note say which value that is.
	if err := h.runDry("sql", "flag", "remove", "db-2-replica", "max_parallel_workers", "idle_in_transaction_session_timeout"); err != nil {
		t.Fatal(err)
	}
	c := h.report().Changes
	if c[0].Detail != "16 -> default (its primary has 8)" || c[0].Attrs["primary_value"] != "8" ||
		strings.Contains(c[1].Detail, "primary") || c[1].Attrs["primary_value"] != "" {
		t.Errorf("taken off = %+v", c)
	}
	if want := "note: without a value of its own, db-2-replica gets max_parallel_workers=8 from its primary db-2"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	// On a terminal the question for the value has the lowest one the
	// replica takes, and a lower one is asked again.
	p := h.interactive("max_connections", "300", "600")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "set", "db-2-replica"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := p.Titles(); !strings.HasSuffix(got[1], "(now 500): 14 to 262143; 500 or more on this read replica, as its primary db-2 has 500") {
		t.Errorf("titles = %q", got)
	}
	if sent := h.sqlSent(); !strings.Contains(sent[len(sent)-1], `{"name":"max_connections","value":"600"}`) {
		t.Errorf("sent %q", sent)
	}
	// A replica whose value is below that of its primary: the lists to
	// choose from have both, the value there is can be typed again and
	// changes nothing, and what takes a change back leaves out a value
	// Cloud SQL would not take again.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}, {Name: "log_statement", Value: "ddl"}}
	p = h.interactive("max_connections", "450")
	if err := h.run("sql", "flag", "set", "db-2-replica"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "max_connections  450 (its primary has 500)  restarts the instance") || !strings.Contains(l, "max_parallel_workers  default (its primary has 8)") ||
		!strings.Contains(l, "log_statement  ddl\n") {
		t.Errorf("flags offered: %s", l)
	}
	if c := h.report().Changes; len(c) != 1 || c[0].Action != platform.Unchanged || c[0].Detail != "450 (its primary has 500)" || c[0].Attrs["primary_value"] != "500" || c[0].Attrs["primary"] != "db-2" {
		t.Errorf("the value there is = %+v", c)
	}
	p = h.interactive([]string{"max_connections"})
	if err := h.run("sql", "flag", "remove", "db-2-replica", "--yes"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "max_connections  450 (its primary has 500)") {
		t.Errorf("flags to take off: %s", l)
	}
	// A value below that of the primary cannot be set again: that is said
	// before the change is made, and a script reads it from the report.
	// Taken off, the flag is the value of the primary, as it was.
	// What the replica has is the 500 before and after: the restart is paid
	// for the value that is set, which the note says and the report has.
	const stays = "note: this leaves what db-2-replica has of max_connections as it is: the 500 of its primary db-2, before the change and after it; what changes is the value set on db-2-replica itself, and the restart is for that alone"
	const lost = "note: max_connections=450 cannot be set on db-2-replica again after this change while its primary db-2 has 500: Cloud SQL takes a value on a read replica that is that of its primary or higher"
	if out := h.stderr.String(); strings.Contains(out, "to go back") || !strings.Contains(out, lost+"\n"+stays+"\nupdated 1 ") ||
		!strings.Contains(out, "\nnote: max_connections of db-2-replica is the 500 of its primary db-2, as before this change: there is nothing to take back\n") {
		t.Errorf("stderr: %s", out)
	}
	if a := h.report().Changes[0].Attrs; a["from_lost"] != "true" || a["from"] != "450" || a["primary_value"] != "500" {
		t.Errorf("attrs = %v", a)
	}
	// The other flags of the same change go back as ever, and the flag is
	// taken off with them: the replica then has what it had before.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}, {Name: "log_statement", Value: "ddl"}}
	if err := h.run("sql", "flag", "set", "db-2-replica", "max_connections=600", "log_statement=all", "--yes"); err != nil {
		t.Fatal(err)
	}
	if out := h.stderr.String(); !strings.Contains(out, "to go back, with a restart like this one: polyctl gcp sql flag set db-2-replica log_statement=ddl --remove max_connections\n") ||
		!strings.Contains(out, lost+"; db-2-replica has the 500 of its primary now, and has it again when the flag is taken off\nupdated 2 ") ||
		!strings.Contains(out, "\nnote: going back takes max_connections off db-2-replica, which then has the 500 of its primary db-2 again, as before this change\n") {
		t.Errorf("stderr: %s", out)
	}
	if c := h.report().Changes; c[0].Attrs["from_lost"] != "true" || c[1].Attrs["from_lost"] != "" {
		t.Errorf("changes = %+v", c)
	}
	// What goes back does: the flag is off, and nothing more is lost.
	if err := h.run("sql", "flag", "set", "db-2-replica", "log_statement=ddl", "--remove", "max_connections", "--yes"); err != nil {
		t.Fatal(err)
	}
	if out, c := h.stderr.String(), h.report().Changes; strings.Contains(out, "cannot be set") || c[0].Attrs["from_lost"] != "" || c[1].Attrs["from_lost"] != "" ||
		!strings.Contains(out, "to go back, with a restart like this one: polyctl gcp sql flag set db-2-replica log_statement=all max_connections=600\n") {
		t.Errorf("going back: %+v\n%s", c, out)
	}
	// A dry run says it too.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}}
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=600"); err != nil || h.report().Changes[0].Attrs["from_lost"] != "true" ||
		!strings.Contains(h.stderr.String(), lost+"; db-2-replica has the 500 of its primary now") {
		t.Errorf("dry run = %v, %v\n%s", err, h.report().Changes, h.stderr.String())
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "600"}}
	// One the primary must have first is marked in the list; chosen all
	// the same, it says why, and the list comes again.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}}
	p = h.interactive("max_parallel_workers", "max_connections", "600")
	if err := h.run("sql", "flag", "set", "db-2-replica"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); len(p.Asked) != 3 || !strings.Contains(l, "max_parallel_workers  default  set on its primary first") ||
		!strings.Contains(h.stderr.String(), "max_parallel_workers is not set on db-2, the primary of the read replica db-2-replica, and Cloud SQL then leaves the one of the replica as it is: set it on the primary first, with `polyctl gcp sql flag set db-2 max_parallel_workers=<value>`") {
		t.Errorf("a flag the primary must have first: asked %d times, %s\n%s", len(p.Asked), l, h.stderr.String())
	}
	// Named on the command line, it says so before a value is asked for.
	p = h.interactive()
	if err := h.run("sql", "flag", "set", "db-2-replica", "max_parallel_workers"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "max_parallel_workers is not set on db-2, the primary of the read replica db-2-replica") {
		t.Errorf("a flag the primary must have first = %v", err)
	}
	p.Done()
	// A primary with its default: the question says that this is the least
	// the replica takes, and the report that it is not known here.
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	p = h.interactive("max_connections", "700")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "set", "db-2-replica"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := p.Titles(); !strings.HasSuffix(got[1], "(now 600): 14 to 262143; the default of its primary db-2 or more on this read replica") || h.report().Changes[0].Attrs["primary_default"] != "true" {
		t.Errorf("titles = %q, attrs %v", got, h.report().Changes[0].Attrs)
	}
	// A primary takes any value.
	if err := h.run("sql", "flag", "set", "db-2", "max_connections=100", "--yes"); err != nil {
		t.Errorf("the primary = %v", err)
	}
}

// The list of a read replica of PostgreSQL has what its primary has of the
// flags it gets from there, and says which ones it gets.
func TestSQLFlagListReplica(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}, {Name: "max_parallel_workers", Value: "8"}, {Name: "log_statement", Value: "ddl"}}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{DatabaseFlags: []*sqladmin.DatabaseFlags{{Name: "max_parallel_workers", Value: "16"}}}})
	list := func(args ...string) (rows []sqlFlagView) {
		t.Helper()
		if err := h.run(append([]string{"sql", "flag", "list"}, args...)...); err != nil {
			t.Fatal(err)
		}
		h.jsonOut(&rows)
		return rows
	}
	const note = "note: db-2, the primary of this read replica, has "
	// Not set on the replica: it has the 500 of its primary.
	got := list("db-2-replica", "max_")
	if len(got) != 2 || got[0].Name != "max_connections" || got[0].Value != nil || got[0].PrimaryValue == nil || *got[0].PrimaryValue != "500" || got[0].Primary != "db-2" ||
		*got[1].Value != "16" || *got[1].PrimaryValue != "8" {
		t.Errorf("replica = %+v", got)
	}
	// A script reads which value counts without comparing the two itself.
	if !got[0].FromPrimary || got[1].FromPrimary || strings.Count(h.stdout.String(), `"from_primary": true`) != 1 {
		t.Errorf("from_primary: %s", h.stdout.String())
	}
	if want := note + "max_connections=500: Cloud SQL gives a read replica the value of its primary when its own is lower or not set"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	// What it has of max_connections is in the row, so that nothing says
	// that Cloud SQL does not tell it; of a flag it does not get from its
	// primary and has not set, that is said.
	const untold = `note: "default" is the value the server has by itself, which Cloud SQL does not tell`
	if strings.Contains(h.stderr.String(), untold) {
		t.Errorf("a value from the primary is told: %s", h.stderr.String())
	}
	if list("db-2-replica", "max_connections", "--all"); strings.Contains(h.stderr.String(), untold) {
		t.Errorf("a value from the primary is told, with --all: %s", h.stderr.String())
	}
	if list("db-2-replica", "work_mem"); !strings.Contains(h.stderr.String(), untold+"; in a SQL client, SELECT name, setting, unit FROM pg_settings WHERE name LIKE '%work_mem%' shows them") {
		t.Errorf("a default of its own: %s", h.stderr.String())
	}
	// Its own value is lower than that of the primary, or it is not.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "400"}, {Name: "max_parallel_workers", Value: "4"}}
	if list("db-2-replica"); !strings.Contains(h.stderr.String(), note+"max_connections=500, max_parallel_workers=8:") {
		t.Errorf("lower: %s", h.stderr.String())
	}
	// The table has the value the replica gets beside its own, in the row
	// of the flag: the one that counts is not in a note alone.
	defs := newSQLFlagDefs("POSTGRES_17", nil)
	theirs := map[string]string{"max_connections": "500", "max_parallel_workers": "8", "log_statement": "ddl"}
	value := func(s string) *string { return &s }
	views := []sqlFlagView{{Name: "max_connections", Value: value("400")}, {Name: "max_locks_per_transaction"}, {Name: "max_parallel_workers", Value: value("16")}, {Name: "log_statement"}}
	theirs["max_locks_per_transaction"] = "128"
	primaryValues(views, "db-2", theirs)
	g, _ := sqlFlagGrid(defs, views, "", 0)
	for i, want := range []string{"400 (its primary has 500)", "default (its primary has 128)", "16", "default"} {
		if g.Rows[i][1] != want {
			t.Errorf("VALUE of %s = %q, want %q", views[i].Name, g.Rows[i][1], want)
		}
	}
	// TAKES has the lowest value the replica takes, that of its primary:
	// the range of the version alone would offer values Cloud SQL refuses.
	for i, want := range []string{"; 500 or more on this read replica", "; 128 or more on this read replica", "; 8 or more on this read replica", ""} {
		if got := g.Rows[i][3]; want == "" && strings.Contains(got, "read replica") || !strings.HasSuffix(got, want) {
			t.Errorf("TAKES of %s = %q, want %q", views[i].Name, got, want)
		}
	}
	// A flag the primary has no value of says what that means here: one
	// the replica takes none of before its primary has one, and one that
	// is not to be below a default Cloud SQL does not tell.
	views = []sqlFlagView{{Name: "max_connections"}, {Name: "max_parallel_workers", Value: value("16")}, {Name: "log_statement"}}
	_, first := primaryValues(views, "db-2", map[string]string{"log_statement": "ddl"})
	g, _ = sqlFlagGrid(defs, views, "", 0)
	if !strings.HasSuffix(g.Rows[0][3], "; the default of its primary or more on this read replica") || !strings.HasSuffix(g.Rows[1][3], "; on this read replica once its primary has a value") ||
		strings.Contains(g.Rows[2][3], "replica") || !slices.Equal(first, []string{"max_parallel_workers"}) {
		t.Errorf("TAKES without a value of the primary = %q, first %q", g.Rows, first)
	}
	// A primary that could not be read says nothing.
	views = []sqlFlagView{{Name: "max_connections"}, {Name: "max_parallel_workers"}}
	if _, first := primaryValues(views, "", nil); len(first) != 0 || views[0].PrimaryDefault || views[1].PrimaryFirst {
		t.Errorf("no primary = %+v", views)
	}
	had := h.sqlOf("db-2").Settings.DatabaseFlags
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "ddl"}}
	if got = list("db-2-replica", "max_"); len(got) != 2 || !got[0].PrimaryDefault || got[0].PrimaryFirst || !got[1].PrimaryFirst || got[1].PrimaryDefault || got[0].Primary != "db-2" || got[1].Primary != "db-2" ||
		!strings.Contains(h.stdout.String(), `"primary_default": true`) || !strings.Contains(h.stdout.String(), `"primary_first": true`) ||
		!strings.Contains(h.stderr.String(), "note: Cloud SQL leaves max_parallel_workers of this read replica as it is until db-2, its primary, has a value of it: `polyctl gcp sql flag set db-2 <name>=<value>` sets one there") {
		t.Errorf("without a value of the primary = %+v\n%s", got, h.stderr.String())
	}
	// The 400 of the replica is what is set on it, not what it has when
	// the default of its primary is higher: the list says so, with the
	// statement that shows what it has.
	const set = "note: max_connections=400 is the value set on this read replica; it has the default of its primary db-2 instead when that is higher, which Cloud SQL does not tell: SHOW max_connections in a SQL client on the replica shows what it has\n"
	if !strings.Contains(h.stderr.String(), set) {
		t.Errorf("a value of its own beside a default of the primary: %s", h.stderr.String())
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = append(h.sqlOf("db-2-replica").Settings.DatabaseFlags, &sqladmin.DatabaseFlags{Name: "max_locks_per_transaction", Value: "128"})
	if list("db-2-replica"); !strings.Contains(h.stderr.String(), "note: max_connections=400, max_locks_per_transaction=128 are the values set on this read replica; of each it has the default of its primary db-2 instead when that is higher, "+
		"which Cloud SQL does not tell: SHOW max_connections, SHOW max_locks_per_transaction in a SQL client on the replica show what it has\n") {
		t.Errorf("two values of its own beside defaults of the primary: %s", h.stderr.String())
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = had
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}, {Name: "max_parallel_workers", Value: "8"}}
	if got = list("db-2-replica"); strings.Contains(h.stderr.String(), note) || strings.Contains(h.stderr.String(), "set on this read replica;") || *got[0].PrimaryValue != "500" || !strings.Contains(h.stderr.String(), "2 database flags set, Cloud SQL instance db-2-replica") {
		t.Errorf("as high: %+v\n%s", got, h.stderr.String())
	}
	// A replica with no flag of its own lists what it gets from its primary:
	// the plain list does not read as if every flag had its default.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = nil
	got = list("db-2-replica")
	if len(got) != 2 || got[0].Name != "max_connections" || got[0].Value != nil || *got[0].PrimaryValue != "500" || got[1].Name != "max_parallel_workers" || strings.Contains(h.stdout.String(), "log_statement") {
		t.Errorf("nothing of its own = %+v", got)
	}
	for _, want := range []string{"2 database flags set on it or on its primary, Cloud SQL instance db-2-replica", note + "max_connections=500, max_parallel_workers=8:"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	if strings.Contains(h.stderr.String(), "every flag has its default") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}}
	// The other flags are the replica's own, and so are those of a primary
	// and of a replica of MySQL.
	for _, args := range [][]string{{"db-2-replica", "log_statement"}, {"db-2", "--all"}} {
		if list(args...); strings.Contains(h.stdout.String(), "primary_value") || strings.Contains(h.stderr.String(), note) {
			t.Errorf("%q: %s%s", args, h.stdout.String(), h.stderr.String())
		}
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1-replica", DatabaseVersion: "MYSQL_8_4", InstanceType: sqlReplica, MasterInstanceName: "proj:db-1"})
	if list("db-1-replica", "max_connections"); strings.Contains(h.stdout.String(), "primary_value") {
		t.Errorf("MySQL: %s", h.stdout.String())
	}
	// A primary that cannot be read leaves the list as it is.
	h.sqlOf("db-2-replica").MasterInstanceName = "proj:gone"
	if got = list("db-2-replica", "--all"); len(got) == 0 || strings.Contains(h.stdout.String(), "primary_") {
		t.Errorf("no primary: %s", h.stdout.String())
	}
}

// A value that holds memory is held against the memory of the instance: one
// Cloud SQL cannot take is refused, in a dry run too, and one outside what
// Google documents for that much memory is warned of.
func TestSQLFlagMemory(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	sent := len(h.sqlSent())
	// db-2 is PostgreSQL with 15GB.
	for _, c := range []struct{ spec, want string }{
		{"shared_buffers=64GB", "<name>=<value>: shared_buffers=8388608 x 8KB (64GB) is more than the 15GB of memory of Cloud SQL instance db-2, and Cloud SQL allows this flag a share of the memory only: Google documents 10% to 60% of the memory, 1.5GB to 9GB"},
		{"shared_buffers=15GB", "shared_buffers=1966080 x 8KB (15GB) is as much as the 15GB of memory of Cloud SQL instance db-2"},
		{"effective_cache_size=16GB", "Google documents 10% to 70% of the memory, 1.5GB to 10.5GB"},
	} {
		for _, run := range []func(...string) error{h.run, h.runDry} {
			if err := run("sql", "flag", "set", "db-2", c.spec, "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s = %v", c.spec, err)
			}
		}
	}
	if got := len(h.sqlSent()); got != sent {
		t.Errorf("sent %d requests", got-sent)
	}
	for _, c := range []struct{ spec, warned, attr string }{
		{"shared_buffers=10GB", "warning: shared_buffers=1310720 x 8KB (10GB) is above the 9GB that Google documents as the most for it with the 15GB of memory of the instance (60%): Cloud SQL may refuse the change", "over_memory"},
		{"shared_buffers=1GB", "warning: shared_buffers=131072 x 8KB (1GB) is below the 1.5GB that Google documents as the least for it with the 15GB of memory of the instance (10%): Cloud SQL may refuse the change", "under_memory"},
		{"work_mem=16GB", "warning: work_mem=16777216KB (16GB) is more than the 15GB of memory of the instance", "over_memory"},
		// All of the memory leaves none either.
		{"work_mem=15GB", "warning: work_mem=15728640KB (15GB) is as much as the 15GB of memory of the instance", "over_memory"},
		{"work_mem=15359MB", "", ""},
		{"shared_buffers=5GB", "", ""},
		{"work_mem=64MB", "", ""},
		{"wal_buffers=1GB", "warning: wal_buffers=131072 x 8KB (1024MB) is above the 768MB that Google documents as the most for it with the 15GB of memory of the instance (5%): Cloud SQL may refuse the change", "over_memory"},
		{"wal_buffers=768MB", "", ""},
		// A -1 is no amount.
		{"wal_buffers=-1", "", ""},
	} {
		if err := h.runDry("sql", "flag", "set", "db-2", c.spec); err != nil {
			t.Fatal(err)
		}
		a := h.report().Changes[0].Attrs
		if out := h.stderr.String(); !strings.Contains(out, c.warned) || c.warned == "" && strings.Contains(out, " of memory of the instance") ||
			(a["over_memory"] == "true") != (c.attr == "over_memory") || (a["under_memory"] == "true") != (c.attr == "under_memory") {
			t.Errorf("%s: attrs %v\n%s", c.spec, a, out)
		}
	}
	// The buffer pool of MySQL: a share Google gives about, and no flag of
	// an instance with less than 3,840MiB.
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=5GB"); err != nil ||
		!strings.Contains(h.stderr.String(), "warning: innodb_buffer_pool_size=5368709120B (5GB) is above the 3.9GB that Google documents as the most for it with the 7.5GB of memory of the instance (about 52%): Cloud SQL may refuse the change") {
		t.Errorf("above its share = %v\n%s", err, h.stderr.String())
	}
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=8GB"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "Google documents about 20% to 52% of the memory, 1.5GB to 3.9GB") {
		t.Errorf("more than the memory = %v", err)
	}
	// An amount too little for the unit the range is written in is as the
	// flag has it anywhere: no "(0GB)".
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=5MB"); err != nil ||
		!strings.Contains(h.stderr.String(), "warning: innodb_buffer_pool_size=5242880B (5MB) is below the 1.5GB that Google documents as the least for it with the 7.5GB of memory of the instance (about 20%)") {
		t.Errorf("far below its share = %v\n%s", err, h.stderr.String())
	}
	h.sqlOf("db-1").Settings.Tier = "db-g1-small"
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=512MB"); exitClass(err) != "usage" ||
		!strings.Contains(err.Error(), "<name>=<value>: Cloud SQL takes innodb_buffer_pool_size on instances with 3.75GB of memory or more only, and Cloud SQL instance db-1 has 1.7GB") {
		t.Errorf("a small instance = %v", err)
	}
	// Taking the flag off is always possible.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "536870912"}}
	if err := h.runDry("sql", "flag", "remove", "db-1", "innodb_buffer_pool_size"); err != nil {
		t.Errorf("remove = %v", err)
	}
	// On a terminal a value the memory rules out is asked for again.
	p := h.interactive("64GB", "4GB")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "set", "db-2", "shared_buffers"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := h.sqlSent(); len(p.Asked) != 2 || !strings.Contains(got[len(got)-1], `{"name":"shared_buffers","value":"524288"}`) {
		t.Errorf("asked %d times, sent %q", len(p.Asked), got[sent:])
	}
	// The question has what the flag takes with the memory there is, not
	// the range of the version alone; so has the list.
	if want := "shared_buffers of db-2 (now default): 16 to 1073741823 x 8KB, or a size such as 2GB or 5GB; less than the 15GB of memory here; Google documents 1.5GB to 9GB for it"; p.Asked[0].Title != want {
		t.Errorf("asked %q", p.Asked[0].Title)
	}
	// A flag an instance with so little memory cannot have says so before
	// a value is asked for.
	h.sqlOf("db-1").Settings.Tier = "db-g1-small"
	p = h.interactive()
	if err := h.run("sql", "flag", "set", "db-1", "innodb_buffer_pool_size"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "Cloud SQL instance db-1 has 1.7GB") {
		t.Errorf("a small instance asked = %v", err)
	}
	p.Done()
	// The list of flags marks it; chosen all the same, it says why, and
	// the list comes again.
	p = h.interactive("innodb_buffer_pool_size", "max_connections", "500")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "set", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); len(p.Asked) != 3 || !strings.Contains(l, "innodb_buffer_pool_size  536870912B (512MB)  needs more memory") ||
		!strings.Contains("\n"+h.stderr.String(), "\nCloud SQL takes innodb_buffer_pool_size on instances with 3.75GB of memory or more only, and Cloud SQL instance db-1 has 1.7GB") {
		t.Errorf("a small instance in the list: asked %d times, %s\n%s", len(p.Asked), l, h.stderr.String())
	}
	// Every flag that holds memory is held against it, and a value that
	// reads like its limit when both are rounded is told from it.
	if err := h.runDry("sql", "flag", "set", "db-2", "temp_buffers=16GB", "autovacuum_work_mem=16GB", "logical_decoding_work_mem=16GB", "shared_buffers=1500MB"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"warning: temp_buffers=2097152 x 8KB (16GB) is more than the 15GB of memory of the instance", "warning: autovacuum_work_mem=16777216KB (16GB) is more than",
		"warning: logical_decoding_work_mem=16777216KB (16GB) is more than",
		// An amount of whole MB is held against an end in MB: 1500MB reads
		// as no less than 1.5GB.
		"warning: shared_buffers=192000 x 8KB (1500MB) is below the 1536MB that Google documents as the least for it"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	for _, c := range h.report().Changes[:3] {
		if c.Attrs["over_memory"] != "true" {
			t.Errorf("%s: attrs %v", c.ID, c.Attrs)
		}
	}
}

// TAKES has what a flag that is allowed a share of the memory takes on this
// instance, beside the range of the version.
func TestSQLFlagListTakesWithMemory(t *testing.T) {
	h := flagHarness(t, app.Flags{Output: "table"})
	for _, c := range []struct{ instance, tier, flag, want string }{
		// What Cloud SQL refuses comes before what Google documents.
		{"db-2", "", "shared_buffers", "16 to 1073741823 x 8KB; less than the 15GB of memory here; Google documents 1.5GB to 9GB for it"},
		{"db-1", "db-custom-2-7680", "innodb_buffer_pool_size", "; less than the 7.5GB of memory here; Google documents about 1.5GB to 3.9GB for it"},
		{"db-1", "db-g1-small", "innodb_buffer_pool_size", "; not on an instance with less than 3.75GB of memory, as this one"},
		// A least of -1 is a word of its own, not a number of the unit.
		{"db-2", "", "log_min_duration_statement", "-1, or 0 to 2147483647ms"},
		// Both ends are amounts that can be typed as the value: 2.3GB is
		// no whole number of blocks of 8KB.
		{"db-2", "db-custom-1-3840", "shared_buffers", "; less than the 3.75GB of memory here; Google documents 384MB to 2304MB for it"},
		{"db-2", "db-custom-2-8192", "effective_cache_size", "; less than the 8GB of memory here; Google documents 820MB to 5734MB for it"},
	} {
		if c.tier != "" {
			h.sqlOf(c.instance).Settings.Tier = c.tier
		}
		if err := h.run("sql", "flag", "list", c.instance, c.flag); err != nil || !strings.Contains(h.stdout.String(), c.want) {
			t.Errorf("%s of %s = %v\n%s", c.flag, c.instance, err, h.stdout.String())
		}
	}
	// A flag that holds memory without a share of it has from where on it
	// is warned of, which the JSON has as memory_warned_above: the amount
	// can be typed, and is the first one with the warning.
	if err := h.run("sql", "flag", "list", "db-2", "work_mem"); err != nil || strings.Contains(h.stdout.String(), "Google documents") ||
		!strings.Contains(h.stdout.String(), "64 to 2147483647KB; the 8GB of memory here or more is warned of") {
		t.Errorf("work_mem = %v\n%s", err, h.stdout.String())
	}
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=8GB"); err != nil || !strings.Contains(h.stderr.String(), "warning: work_mem=8388608KB (8GB) is as much as the 8GB of memory of the instance") {
		t.Errorf("work_mem=8GB = %v\n%s", err, h.stderr.String())
	}
	if err := h.runDry("sql", "flag", "set", "db-2", "work_mem=8388607"); err != nil || strings.Contains(h.stderr.String(), "warning") {
		t.Errorf("work_mem=8388607 = %v\n%s", err, h.stderr.String())
	}
	// Another flag has the range of the version alone.
	if err := h.run("sql", "flag", "list", "db-2", "max_connections"); err != nil || strings.Contains(h.stdout.String(), "memory here") {
		t.Errorf("max_connections = %v\n%s", err, h.stdout.String())
	}
}

// A script reads what TAKES says about the memory of the instance: the two
// ends as numbers of the unit of the flag.
// The value of a set of MySQL is its members, in whatever order: the ones the
// instance has, asked for in another order, are the value it has, and
// nothing is sent. Another flag with commas in its value is as it is typed.
func TestSQLFlagSetOfMySQLInAnyOrder(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	if !slices.IsSorted(sqlSetFlags) || len(slices.Compact(slices.Clone(sqlSetFlags))) != len(sqlSetFlags) || !slices.Contains(sqlSetFlags, "sql_mode") {
		t.Errorf("sqlSetFlags are not in the order of their names, each once: %v", sqlSetFlags)
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "sql_mode", Value: "ANSI_QUOTES,TRADITIONAL"}}
	set := func(instance, value string) platform.Change {
		t.Helper()
		if err := h.run("sql", "flag", "set", instance, value, "--yes"); err != nil {
			t.Fatal(err)
		}
		return h.report().Changes[0]
	}
	sent := len(h.sqlSent())
	if c := set("db-1", "sql_mode=TRADITIONAL,ANSI_QUOTES"); c.Action != "unchanged" || c.Attrs["to"] != "ANSI_QUOTES,TRADITIONAL" || len(h.sqlSent()) != sent ||
		strings.Contains(h.stderr.String(), "connections that are open") {
		t.Errorf("the same modes in another order = %+v, sent %q\n%s", c, h.sqlSent()[sent:], h.stderr.String())
	}
	// Other members are another value: fewer, more, and one twice.
	for _, value := range []string{"TRADITIONAL", "ANSI_QUOTES,TRADITIONAL,STRICT_ALL_TABLES", "ANSI_QUOTES,TRADITIONAL,TRADITIONAL"} {
		h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "sql_mode", Value: "ANSI_QUOTES,TRADITIONAL"}}
		if err := h.runDry("sql", "flag", "set", "db-1", "sql_mode="+value); err != nil || h.report().Changes[0].Action != "would_update" {
			t.Errorf("sql_mode=%s = %v, %+v", value, err, h.report().Changes)
		}
	}
	for a, b := range map[string]string{"A,B": "B,A", "": "", "A": "A", "A,B,C": "C,A,B"} {
		if !sqlSameSet(a, b) {
			t.Errorf("%q and %q are not the same set", a, b)
		}
	}
	for _, c := range [][2]string{{"A,B", "A"}, {"A,A", "A"}, {"A", ""}, {"A,B", "A,C"}, {"a", "A"}} {
		if sqlSameSet(c[0], c[1]) {
			t.Errorf("%q and %q are the same set", c[0], c[1])
		}
	}
	// A list of PostgreSQL is no set here: its order may count.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "a,b"}}
	if c := set("db-2", "log_statement=b,a"); c.Action != "updated" || c.Attrs["to"] != "b,a" {
		t.Errorf("a text of PostgreSQL with a comma = %+v", c)
	}
}

// The whole numbers a flag takes are in JSON what the table has in words:
// a value the table sets apart from the range, the -1 before a range of
// amounts and one Cloud SQL lists by itself, is in other_values, and the
// range starts where the table has it. The rows of a change have nothing
// that bounds an amount for a value that is none.
// A text Cloud SQL lists no values of, and a decimal number, which it lists
// no range of, are held against nothing before the change: a preview that
// passes says nothing about them, which the lists, a note and the row say.
func TestSQLFlagUnchecked(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	const tail = ", and whether the server takes it shows when the change is made, not before\n"
	for _, c := range []struct {
		instance string
		sets     []string
		note     string
		rows     []string
	}{
		{"db-2", []string{"log_statement=no_such_word"}, "note: Cloud SQL lists no values for log_statement: the value is held against nothing here" + tail, []string{"true"}},
		{"db-1", []string{"long_query_time=0.5"}, "note: Cloud SQL lists no range for long_query_time: the value is held against nothing here" + tail, []string{"true"}},
		{"db-1", []string{"optimizer_switch=no_such_option=on", "long_query_time=0.5", "wait_timeout=600"},
			"note: Cloud SQL lists neither values nor a range for optimizer_switch, long_query_time: the values are held against nothing here, and whether the server takes them shows when the change is made, not before\n", []string{"true", "true", ""}},
		// Values Cloud SQL lists are held against its list here.
		{"db-1", []string{"log_output=TABLE", "wait_timeout=600"}, "", []string{"", ""}},
	} {
		if err := h.runDry(append([]string{"sql", "flag", "set", c.instance}, c.sets...)...); err != nil {
			t.Fatalf("%v: %v", c.sets, err)
		}
		if out := h.stderr.String(); c.note == "" && strings.Contains(out, "Cloud SQL lists") || !strings.Contains(out, c.note) {
			t.Errorf("%v: stderr lacks %q: %s", c.sets, c.note, out)
		}
		for i, ch := range h.report().Changes {
			if ch.Attrs["unchecked"] != c.rows[i] {
				t.Errorf("%v: unchecked of %s = %q, want %q", c.sets, ch.ID, ch.Attrs["unchecked"], c.rows[i])
			}
		}
	}
	// One that is taken off is no value to check.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "all"}}
	if err := h.runDry("sql", "flag", "remove", "db-2", "log_statement"); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Attrs["unchecked"] != "" || strings.Contains(h.stderr.String(), "Cloud SQL lists") {
		t.Errorf("removed: %v\n%s", c.Attrs, h.stderr.String())
	}
	// Nor is the one it has: nothing is sent.
	if err := h.runDry("sql", "flag", "set", "db-2", "log_statement=all"); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Attrs["unchecked"] != "" || strings.Contains(h.stderr.String(), "Cloud SQL lists") {
		t.Errorf("unchanged: %v\n%s", c.Attrs, h.stderr.String())
	}
	// The lists say it where they say what a flag takes.
	for version, takes := range map[string]map[string]string{
		"POSTGRES_17": {"log_statement": "a text (Cloud SQL lists no values)"},
		"MYSQL_8_4":   {"optimizer_switch": "a text (Cloud SQL lists no values)", "long_query_time": "a number of seconds (Cloud SQL lists no range)", "log_output": "one of FILE, TABLE, NONE"},
	} {
		defs := newSQLFlagDefs(version, sqlFlagLists[version])
		for name, want := range takes {
			if got := defs.takes(name); got != want {
				t.Errorf("%s of %s takes %q, want %q", name, version, got, want)
			}
		}
	}
}

func TestSQLFlagOtherValuesJSON(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	// Every whole-number flag of every version: the table says "<apart>,
	// or <least> to", and JSON has the same numbers.
	checked := 0
	for version, list := range sqlFlagLists {
		defs := newSQLFlagDefs(version, list)
		l := &locatedSQL{c: &client{}, inst: &sqladmin.DatabaseInstance{Name: "x", DatabaseVersion: version, Settings: &sqladmin.Settings{Tier: "db-custom-4-15360"}}}
		for _, f := range list {
			if f.Type != sqlFlagInt {
				continue
			}
			v, words := l.flagView(defs, f.Name, nil, 15), defs.takes(f.Name)
			want := ""
			for _, n := range v.OtherValues {
				want += strconv.FormatInt(n, 10) + ", "
			}
			if len(v.OtherValues) > 0 {
				want = strings.TrimSuffix(want, ", ") + ", or "
			}
			if want += strconv.FormatInt(*v.Minimum, 10); !strings.HasPrefix(words, want) {
				t.Errorf("%s of %s: JSON has minimum %d and other values %v, the table %q", f.Name, version, *v.Minimum, v.OtherValues, words)
			}
			// No value is in the range and apart from it at once.
			for _, n := range v.OtherValues {
				if n >= *v.Minimum && (v.Maximum == nil || n <= *v.Maximum) {
					t.Errorf("%s of %s: %d is in other_values and in the range from %d", f.Name, version, n, *v.Minimum)
				}
			}
			if len(v.OtherValues) > 0 {
				checked++
			}
		}
	}
	if checked < 3 {
		t.Fatalf("%d flags with a value apart from their range", checked)
	}
	row := func(instance, flag string) sqlFlagView {
		t.Helper()
		var rows []sqlFlagView
		if err := h.run("sql", "flag", "list", instance, flag); err != nil {
			t.Fatal(err)
		}
		if h.jsonOut(&rows); len(rows) == 0 || rows[0].Name != flag {
			t.Fatalf("%s of %s = %+v", flag, instance, rows)
		}
		return rows[0]
	}
	// The -1 of a flag with a unit is no amount of it: the least amount is
	// 0, which the memory bounds, and the -1 stands beside.
	if v := row("db-2", "wal_buffers"); *v.Minimum != 0 || !slices.Equal(v.OtherValues, []int64{-1}) || *v.MemoryMinimum != 0 {
		t.Errorf("wal_buffers = %+v", v)
	}
	// One Cloud SQL lists by itself, below the range.
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-ms", DatabaseVersion: "SQLSERVER_2022_WEB", Settings: &sqladmin.Settings{Tier: "db-custom-2-7680"}})
	if v := row("db-ms", "user connections"); *v.Minimum != 10 || !slices.Equal(v.OtherValues, []int64{0}) {
		t.Errorf("user connections = %+v", v)
	}
	// A flag with a plain range has none.
	if v := row("db-2", "max_connections"); v.OtherValues != nil || *v.Minimum < 1 {
		t.Errorf("max_connections = %+v", v)
	}
	// The row of a change: an amount is held against the memory, and has
	// what that is; the -1 is held against nothing, set and set again.
	attrs := func(value string) map[string]string {
		t.Helper()
		if err := h.runDry("sql", "flag", "set", "db-2", "wal_buffers="+value); err != nil {
			t.Fatal(err)
		}
		return h.report().Changes[0].Attrs
	}
	if a := attrs("2048"); a["memory_minimum"] != "0" || a["memory_maximum"] != "98304" {
		t.Errorf("wal_buffers=2048: attrs %v", a)
	}
	memory := func(a map[string]string) (keys []string) {
		for key := range a {
			if strings.HasPrefix(key, "memory_") || strings.HasSuffix(key, "_memory") {
				keys = append(keys, key)
			}
		}
		return keys
	}
	if a := attrs("-1"); a["to"] != "-1" || len(memory(a)) != 0 {
		t.Errorf("wal_buffers=-1: attrs %v", a)
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wal_buffers", Value: "-1"}}
	if a := attrs("-1"); h.report().Changes[0].Action != "unchanged" || len(memory(a)) != 0 {
		t.Errorf("wal_buffers=-1 again: %+v", h.report().Changes[0])
	}
}

func TestSQLFlagListMemoryJSON(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	row := func(instance, flag string) sqlFlagView {
		t.Helper()
		var rows []sqlFlagView
		if err := h.run("sql", "flag", "list", instance, flag); err != nil {
			t.Fatal(err)
		}
		if h.jsonOut(&rows); len(rows) == 0 || rows[0].Name != flag {
			t.Fatalf("%s of %s = %+v", flag, instance, rows)
		}
		return rows[0]
	}
	// A share without a least: the write-ahead log buffers have 5% of the
	// memory at most.
	// The whole memory is more than this flag takes at all: it bounds
	// nothing, and is left out.
	if v := row("db-2", "wal_buffers"); v.MemoryMinimum == nil || *v.MemoryMinimum != 0 || *v.MemoryMaximum != 98304 || v.MemoryBelow != nil {
		t.Errorf("wal_buffers = %+v", v)
	}
	// memory_below is all of the memory, which Cloud SQL refuses: 15GB in
	// blocks of 8KB.
	if v := row("db-2", "shared_buffers"); v.MemoryMinimum == nil || *v.MemoryMinimum != 196608 || *v.MemoryMaximum != 1179648 || v.MemoryAbout || v.MemoryTooSmall || v.Unit != "8KB" ||
		v.MemoryBelow == nil || *v.MemoryBelow != 1966080 {
		t.Errorf("shared_buffers = %+v", v)
	}
	for _, spec := range []string{"shared_buffers=1966080", "shared_buffers=1966079"} {
		if err := h.runDry("sql", "flag", "set", "db-2", spec); (exitClass(err) == "usage") != (spec == "shared_buffers=1966080") {
			t.Errorf("%s = %v", spec, err)
		}
	}
	// 1.5GB and 3.9GB in bytes, which Google gives as about.
	if v := row("db-1", "innodb_buffer_pool_size"); v.MemoryMinimum == nil || *v.MemoryMinimum != 1610612736 || *v.MemoryMaximum != 4187593113 || !v.MemoryAbout ||
		v.MemoryBelow == nil || *v.MemoryBelow != 8053063680 {
		t.Errorf("innodb_buffer_pool_size = %+v", v)
	}
	// A share that is about has slack: the list says where a value is
	// warned of, and a change of the flag warns there and nowhere else.
	about := row("db-1", "innodb_buffer_pool_size")
	if about.MemoryWarnedBelow == nil || about.MemoryWarnedAbove == nil || *about.MemoryWarnedBelow >= *about.MemoryMinimum || *about.MemoryWarnedAbove <= *about.MemoryMaximum {
		t.Fatalf("innodb_buffer_pool_size: warned %v %v", about.MemoryWarnedBelow, about.MemoryWarnedAbove)
	}
	for n, want := range map[int64][2]string{
		*about.MemoryWarnedBelow - 1: {"true", ""}, *about.MemoryWarnedBelow: {"", ""}, *about.MemoryMinimum - 1: {"", ""},
		*about.MemoryMaximum + 1: {"", ""}, *about.MemoryWarnedAbove: {"", ""}, *about.MemoryWarnedAbove + 1: {"", "true"},
	} {
		if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size="+strconv.FormatInt(n, 10)); err != nil {
			t.Fatal(err)
		}
		if a := h.report().Changes[0].Attrs; a["under_memory"] != want[0] || a["over_memory"] != want[1] {
			t.Errorf("innodb_buffer_pool_size=%d: under %q over %q, want %q", n, a["under_memory"], a["over_memory"], want)
		}
	}
	if v := row("db-2", "shared_buffers"); v.MemoryWarnedBelow != nil || v.MemoryWarnedAbove != nil {
		t.Errorf("shared_buffers: warned %v %v", v.MemoryWarnedBelow, v.MemoryWarnedAbove)
	}
	// An amount that is more than the flag takes at all bounds nothing.
	h.sqlOf("db-2").Settings.Tier = "db-custom-16-65536"
	if v := row("db-2", "wal_buffers"); v.MemoryMinimum != nil || v.MemoryMaximum != nil || v.MemoryBelow != nil || v.Maximum == nil || *v.Maximum != 262143 || strings.Contains(h.stdout.String(), "memory_") {
		t.Errorf("wal_buffers with 64GB = %+v", v)
	}
	if v := row("db-2", "shared_buffers"); v.MemoryMinimum == nil || v.MemoryMaximum == nil || v.MemoryBelow == nil {
		t.Errorf("shared_buffers with 64GB = %+v", v)
	}
	h.sqlOf("db-2").Settings.Tier = "db-custom-4-15360"
	// A flag that holds memory without a share of it is warned of from all
	// of the memory on: the last value below that, 15GB less 1KB.
	if v := row("db-2", "work_mem"); v.MemoryMinimum != nil || v.MemoryMaximum != nil || v.MemoryBelow != nil || v.MemoryAbout || v.MemoryWarnedBelow != nil ||
		v.MemoryWarnedAbove == nil || *v.MemoryWarnedAbove != 15*1024*1024-1 {
		t.Errorf("work_mem = %+v", v)
	}
	// One that holds none has nothing of it.
	if v := row("db-2", "max_connections"); strings.Contains(h.stdout.String(), "memory_") {
		t.Errorf("max_connections = %+v", v)
	}
	h.sqlOf("db-1").Settings.Tier = "db-g1-small"
	if v := row("db-1", "innodb_buffer_pool_size"); !v.MemoryTooSmall || v.MemoryMinimum != nil || v.MemoryBelow != nil || !strings.Contains(h.stdout.String(), `"memory_too_small": true`) {
		t.Errorf("a small instance = %+v", v)
	}
	// What it is too small for is a number a script reads: the memory, in
	// MB as a tier is named, an instance has to have for the flag. It is
	// the memory the table and the error name, and the first size that
	// takes the flag has it.
	if !strings.Contains(h.stdout.String(), `"instance_memory_minimum_mb": 3840`) {
		t.Errorf("a small instance: no instance_memory_minimum_mb in\n%s", h.stdout.String())
	}
	h.sqlOf("db-1").Settings.Tier = "db-custom-1-3840"
	if v := row("db-1", "innodb_buffer_pool_size"); v.MemoryTooSmall || v.InstanceMemoryMinimumMB == nil || *v.InstanceMemoryMinimumMB != 3840 || v.MemoryMinimum == nil {
		t.Errorf("the least instance that takes the flag = %+v", v)
	}
	h.sqlOf("db-1").Settings.Tier = "db-custom-1-3584"
	if v := row("db-1", "innodb_buffer_pool_size"); !v.MemoryTooSmall || *v.InstanceMemoryMinimumMB != 3840 {
		t.Errorf("256MB less than that = %+v", v)
	}
	err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=1GB")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "with "+memoryGB(3840.0/1024)+" of memory or more only") {
		t.Errorf("set on an instance that is too small = %v", err)
	}
	// No other flag has it.
	h.sqlOf("db-1").Settings.Tier = "db-custom-2-7680"
	if v := row("db-1", "tmp_table_size"); v.InstanceMemoryMinimumMB != nil {
		t.Errorf("tmp_table_size = %+v", v)
	}
}

// A value the instance has already is held against its memory as one it is
// to get: the list warns about it, and so does a change that leaves it as
// it is; a script reads both.
func TestSQLFlagMemoryOfValuesThereAre(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "5368709120"}, {Name: "wait_timeout", Value: "600"}}
	const warned = "warning: innodb_buffer_pool_size=5368709120B (5GB) is above the 3.9GB that Google documents as the most for it with the 7.5GB of memory of the instance (about 52%)"
	var rows []sqlFlagView
	if err := h.run("sql", "flag", "list", "db-1"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&rows); len(rows) != 2 || !rows[0].OverMemory || rows[0].UnderMemory || rows[1].OverMemory || !strings.Contains(h.stderr.String(), warned+"\n") {
		t.Errorf("list = %+v\n%s", rows, h.stderr.String())
	}
	for _, spec := range []string{"innodb_buffer_pool_size=5GB", "innodb_buffer_pool_size=5368709120B (5GB)"} {
		if err := h.runDry("sql", "flag", "set", "db-1", spec, "wait_timeout=600"); err != nil {
			t.Fatal(err)
		}
		c := h.report().Changes
		if c[0].Action != platform.Unchanged || c[0].Attrs["over_memory"] != "true" || c[0].Attrs["under_memory"] != "" || c[1].Attrs["over_memory"] != "" ||
			!strings.Contains(h.stderr.String(), warned+"; db-1 has that value already\n") || strings.Contains(h.stderr.String(), "may refuse") {
			t.Errorf("%s: %+v\n%s", spec, c, h.stderr.String())
		}
	}
	// Beside a flag that changes, too.
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=5GB", "wait_timeout=900"); err != nil || !strings.Contains(h.stderr.String(), warned+"; db-1 has that value already\n") {
		t.Errorf("with a change = %v\n%s", err, h.stderr.String())
	}
	// Below what Google documents, and within it.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "536870912"}}
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=512MB"); err != nil || h.report().Changes[0].Attrs["under_memory"] != "true" ||
		!strings.Contains(h.stderr.String(), "is below the 1.5GB that Google documents as the least for it with the 7.5GB of memory of the instance (about 20%); db-1 has that value already") {
		t.Errorf("below = %v, %v\n%s", err, h.report().Changes, h.stderr.String())
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "3221225472"}}
	if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=3GB"); err != nil || strings.Contains(h.stderr.String(), "warning") {
		t.Errorf("within = %v, %v\n%s", err, h.report().Changes, h.stderr.String())
	}
	// The row has what the value is held against, as the list has it, and
	// neither over_memory nor under_memory.
	if a := h.report().Changes[0].Attrs; a["over_memory"] != "" || a["under_memory"] != "" || a["memory_about"] != "true" || a["memory_minimum"] != "1610612736" || a["memory_maximum"] != "4187593113" ||
		a["memory_warned_below"] != "1369020815" || a["memory_warned_above"] != "4429185034" || a["memory_below"] != "8053063680" || a["instance_memory_minimum_mb"] != "3840" || len(a) != 10 {
		t.Errorf("within: attrs %v", a)
	}
	if err := h.run("sql", "flag", "list", "db-1"); err != nil || strings.Contains(h.stderr.String(), "warning") || strings.Contains(h.stdout.String(), "over_memory") {
		t.Errorf("list within = %v\n%s", err, h.stderr.String())
	}
}

// What the list and the question for a value say a flag takes with the
// memory of the instance can be typed as its value, and is then within the
// range: neither refused nor warned of.
func TestSQLMemoryBoundsCanBeTyped(t *testing.T) {
	for _, c := range []struct{ version, name string }{{"POSTGRES_17", "shared_buffers"}, {"POSTGRES_17", "effective_cache_size"}, {"MYSQL_8_4", "innodb_buffer_pool_size"}} {
		unit := sqlFlagUnit(c.version, c.name)
		for _, gb := range []float64{3.75, 5, 6.5, 7.5, 8, 13, 15, 16, 26, 30, 52, 104, 624} {
			least, most, about, _ := sqlMemoryShare(c.name, gb)
			b := sqlBoundsOf(least, most, gb, about)
			lo, hi, _, _ := sqlMemoryBounds(c.version, c.name, gb)
			for i, word := range strings.Split(strings.TrimPrefix(sqlMemoryRange(c.name, gb), "about "), " to ") {
				n, ok := unit.parse(word)
				if !ok {
					t.Errorf("%s with %vGB: %s is no whole number of %s", c.name, gb, word, unit.word)
					continue
				}
				a, _ := sqlMemoryAskOf(c.version, c.name, strconv.FormatInt(n, 10), gb)
				if a.over() || a.under() || a.refused() || a.doubt("the change") != "" {
					t.Errorf("%s=%s with %vGB: %s", c.name, word, gb, a.doubt("the change"))
				}
				// The report has the same ends as numbers of the unit.
				if want := []int64{lo, hi}[i]; n != want {
					t.Errorf("%s with %vGB: %s is %d, the JSON has %d", c.name, gb, word, n, want)
				}
			}
			// One unit beyond an end that is exact is outside the range,
			// and the warning tells the value from the end: both in MB, as
			// the value is no short number of GB.
			if about {
				continue
			}
			_, top := b.units(unit.size)
			a, _ := sqlMemoryAskOf(c.version, c.name, strconv.FormatInt(top+1<<20/unit.size, 10), gb)
			if out := a.outside("the memory"); !a.over() || !strings.Contains(out, fmt.Sprintf(" (%dMB) is above the %dMB ", b.hi+1, b.hi)) {
				t.Errorf("%s with %vGB, 1MB above: %q", c.name, gb, out)
			}
			// What the warning has in brackets can be typed, and is the
			// value again, or it says "about".
			for _, n := range []int64{top + 1<<20/unit.size, top + 1, top * 2, top + 1<<27/unit.size} {
				a, _ := sqlMemoryAskOf(c.version, c.name, strconv.FormatInt(n, 10), gb)
				// A block above the end may be within what the share allows.
				if !a.over() {
					continue
				}
				m := regexp.MustCompile(`\((.+?)\) is above`).FindStringSubmatch(a.outside("the memory"))
				if m == nil {
					t.Errorf("%s=%d with %vGB: %q", c.name, n, gb, a.outside("the memory"))
				} else if back, ok := unit.parse(m[1]); !strings.HasPrefix(m[1], "about ") && (!ok || back != n) {
					t.Errorf("%s=%d with %vGB: %s is %d", c.name, n, gb, m[1], back)
				}
			}
		}
	}
}

// The examples of a time and a size are values the flag takes.
func TestSQLUnitAlso(t *testing.T) {
	for _, c := range []struct {
		unit   sqlUnit
		lo, hi int64
		want   string
	}{
		{unitByte, 0, 0, ", or a size such as 512MB or 5GB"},
		{unitByte, 1024, 64 << 20, ", or a size such as 4MB or 32MB"},
		{unitByte, 16 << 20, 1 << 30, ", or a size such as 512MB or 1GB"},
		{unitKB, 64, 2147483647, ", or a size such as 512MB or 5GB"},
		{unitPage, 196608, 1179648, ", or a size such as 2GB or 5GB"},
		{unitPage, 49152, 294912, ", or a size such as 1GB or 2GB"},
		{unitMB, 1, 3, ""},
		{unitSecond, 1, 0, ", or a time such as 30s or 10m"},
		{unitSecond, 30, 30, ", or a time such as 30s"},
		{unitMilli, 10, 10000, ", or a time such as 1s or 5s"},
		{unitMilli, -1, 100, ", or a time such as 50ms or 100ms"},
		{sqlUnit{}, 0, 0, ""},
	} {
		if got := c.unit.also(c.lo, c.hi); got != c.want {
			t.Errorf("%s from %d to %d: %q, want %q", c.unit.word, c.lo, c.hi, got, c.want)
		}
	}
	// A message about a flag has examples of that flag, and the question
	// for a value those the memory of the instance holds.
	mysql, postgres := newSQLFlagDefs("MYSQL_8_4", sqlFlagLists["MYSQL_8_4"]), newSQLFlagDefs("POSTGRES_17", sqlFlagLists["POSTGRES_17"])
	for _, c := range []struct {
		defs *sqlFlagDefs
		name string
		gb   float64
		want string
	}{
		{mysql, "tmp_table_size", 0, ", or a size such as 4MB or 32MB"},
		{mysql, "wait_timeout", 0, ", or a time such as 30s or 10m"},
		{mysql, "long_query_time", 0, ", or a time such as 30s or 10m"},
		{mysql, "max_connections", 0, ""},
		{postgres, "bgwriter_delay", 0, ", or a time such as 1s or 5s"},
		{postgres, "work_mem", 0, ", or a size such as 512MB or 5GB"},
		{postgres, "work_mem", 3.75, ", or a size such as 1GB or 2GB"},
		{postgres, "shared_buffers", 3.75, ", or a size such as 1GB or 2GB"},
		{postgres, "shared_buffers", 15, ", or a size such as 2GB or 5GB"},
	} {
		if got := c.defs.also(c.name, c.gb); got != c.want {
			t.Errorf("%s with %vGB: %q, want %q", c.name, c.gb, got, c.want)
		}
	}
}

// The write-ahead log buffers of PostgreSQL have a share of the memory
// without a least: what the flag takes, and what a value of all of the
// memory is refused with, say "up to".
func TestSQLFlagShareWithoutLeast(t *testing.T) {
	table := flagHarness(t, app.Flags{Output: "table"})
	if err := table.run("sql", "flag", "list", "db-2", "wal_buffers"); err != nil ||
		!strings.Contains(table.stdout.String(), "-1, or 0 to 262143 x 8KB; Google documents up to 768MB for it") || strings.Contains(table.stdout.String(), "of memory here") {
		t.Errorf("list = %v\n%s", err, table.stdout.String())
	}
	// With 64GB of memory the 5% that Google documents, 3276MB, are more
	// than the flag takes at all, and so is the whole memory: neither is
	// named, as neither can be typed as a value, and a script has neither.
	table.sqlOf("db-2").Settings.Tier = "db-custom-16-65536"
	if err := table.run("sql", "flag", "list", "db-2", "wal_buffers"); err != nil || !strings.Contains(table.stdout.String(), "-1, or 0 to 262143 x 8KB") ||
		strings.Contains(table.stdout.String(), "Google documents") || strings.Contains(table.stdout.String(), "of memory here") {
		t.Errorf("list with 64GB = %v\n%s", err, table.stdout.String())
	}
	if err := table.runDry("sql", "flag", "set", "db-2", "wal_buffers=3276MB"); exitClass(err) != "usage" || strings.Contains(err.Error(), "Google documents") || strings.Contains(err.Error(), "of memory here") {
		t.Errorf("the 5%% of 64GB = %v", err)
	}
	if err := table.runDry("sql", "flag", "set", "db-2", "wal_buffers=2047MB"); err != nil || strings.Contains(table.stderr.String(), "warning: wal_buffers") {
		t.Errorf("the most the flag takes = %v\n%s", err, table.stderr.String())
	}
	table.sqlOf("db-2").Settings.Tier = "db-g1-small"
	err := table.runDry("sql", "flag", "set", "db-2", "wal_buffers=2047MB")
	if want := "wal_buffers=262016 x 8KB (2047MB) is more than the 1.7GB of memory of Cloud SQL instance db-2, and Cloud SQL allows this flag a share of the memory only: Google documents up to 5% of the memory, 87MB"; exitClass(err) != "usage" || !strings.Contains(err.Error(), want) {
		t.Errorf("all of the memory = %v", err)
	}
	if err := table.runDry("sql", "flag", "set", "db-2", "wal_buffers=3GB"); exitClass(err) != "usage" ||
		!strings.Contains(err.Error(), "wal_buffers=3GB: the flag takes -1, or 0 to 262143 x 8KB, or a size such as 4MB or 32MB; less than the 1.7GB of memory here; Google documents up to 87MB for it") {
		t.Errorf("a value it does not take = %v", err)
	}
}

// The flag whose name is the text comes before those that have the text in
// their names: a script takes the first row.
func TestSQLFlagListNamedFirst(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	var rows []sqlFlagView
	if err := h.run("sql", "flag", "list", "db-1", "wait_timeout"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&rows); len(rows) < 1 || rows[0].Name != "wait_timeout" {
		t.Errorf("rows = %+v", rows)
	}
	if err := h.run("sql", "flag", "list", "db-1", "timeout"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&rows); len(rows) != 2 || rows[0].Name != "interactive_timeout" || rows[1].Name != "wait_timeout" {
		t.Errorf("rows = %+v", rows)
	}
}

// A flag that holds a time as a number with a fraction takes a time too,
// and the same number written another way is no change.
func TestSQLFlagDecimalTime(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	set := func(spec string) []string {
		t.Helper()
		if err := h.run("sql", "flag", "set", "db-1", spec, "--yes"); err != nil {
			t.Fatal(err)
		}
		return rows(h.report())
	}
	const res = "sql-instance/db-1/flag/long_query_time "
	if got := set("long_query_time=1500ms"); got[0] != res+"updated default -> 1.5s" || !strings.Contains(h.sqlSent()[0], `{"name":"long_query_time","value":"1.5"}`) {
		t.Errorf("1500ms = %q, sent %q", got, h.sqlSent())
	}
	for _, same := range []string{"1.50", "1.5", "15e-1", "1500ms", "1.5s"} {
		if got := set("long_query_time=" + same); got[0] != res+"unchanged 1.5s" || len(h.sqlSent()) != 1 {
			t.Errorf("%s = %q, sent %q", same, got, h.sqlSent())
		}
	}
	if got := set("long_query_time=2m"); got[0] != res+"updated 1.5s -> 120s (2m)" {
		t.Errorf("2m = %q", got)
	}
	var list []sqlFlagView
	if err := h.run("sql", "flag", "list", "db-1", "long_query_time"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&list); len(list) != 1 || list[0].Unit != "s" || *list[0].Value != "120" {
		t.Errorf("list = %+v", list)
	}
	err := h.run("sql", "flag", "set", "db-1", "long_query_time=soon", "--yes")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "long_query_time=soon: the flag takes a number of seconds (Cloud SQL lists no range), or a time such as 30s or 10m") {
		t.Errorf("no number = %v", err)
	}
	// One without a unit takes no time.
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	if d := newSQLFlagDefs("POSTGRES_17", []*sqladmin.Flag{{Name: "checkpoint_completion_target", Type: sqlFlagFloat}}); d.takes("checkpoint_completion_target") != "a number (Cloud SQL lists no range)" {
		t.Errorf("takes = %q", d.takes("checkpoint_completion_target"))
	} else if _, err := d.setting("x", "checkpoint_completion_target", "500ms", true, 0); err == nil {
		t.Error("a time for a flag that holds none")
	}
	if got := shownFlag("MYSQL_8_4", "long_query_time", "0.25"); got != "0.25s" {
		t.Errorf("shown = %q", got)
	}
}

// One flag that is not set has its own statement; several have the one
// that shows them all, so that none is picked for the others.
func TestSQLShowFlags(t *testing.T) {
	for _, c := range []struct {
		version, text string
		unset         []string
		want          string
	}{
		{"MYSQL_8_4", "timeout", []string{"wait_timeout"}, "SHOW GLOBAL VARIABLES LIKE 'wait_timeout' shows it"},
		{"MYSQL_8_4", "wait_timeout", []string{"innodb_lock_wait_timeout", "lock_wait_timeout"}, "SHOW GLOBAL VARIABLES LIKE '%wait_timeout%' shows them"},
		{"MYSQL_8_4", "", []string{"a", "b"}, "SHOW GLOBAL VARIABLES shows them"},
		{"POSTGRES_17", "max_", []string{"max_connections"}, "SHOW max_connections shows it"},
		{"POSTGRES_17", "max_", []string{"max_connections", "max_wal_size"}, "SELECT name, setting, unit FROM pg_settings WHERE name LIKE '%max_%' shows them"},
		{"POSTGRES_17", "", []string{"a", "b"}, "SHOW ALL shows them"},
		{"SQLSERVER_2022_STANDARD", "memory", []string{"a", "b"}, "SELECT name, value_in_use FROM sys.configurations shows them"},
	} {
		if got := sqlShowFlags(c.version, c.unset, c.text); got != c.want {
			t.Errorf("%s %q %q = %q, want %q", c.version, c.text, c.unset, got, c.want)
		}
	}
}

func TestSQLFlagSetRefusals(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-ms", DatabaseVersion: "SQLSERVER_2022_WEB"})
	for _, c := range []struct {
		args        []string
		class, want string
	}{
		{[]string{"db-1", "max_connections"}, "usage", "the flag max_connections needs a value, as <name>=<value>: 1 to 100000"},
		{[]string{"db-1", "max_conections=5"}, "usage", "did you mean max_connections?"},
		{[]string{"db-1", "idle=5"}, "usage", "`polyctl gcp sql flag list <instance> <text>` finds one by a part of its name"},
		{[]string{"db-1", "max_connections=0"}, "usage", "max_connections=0: the flag takes 1 to 100000"},
		{[]string{"db-1", "max_connections=10m"}, "usage", "the flag takes 1 to 100000"},
		{[]string{"db-1", "wait_timeout=soon"}, "usage", "the flag takes 1 to 31536000s, or a time such as 30s or 10m"},
		// A time the flag cannot hold: the rounding is the caller's.
		{[]string{"db-1", "wait_timeout=500ms"}, "usage", "wait_timeout=500ms: the flag takes a whole number of seconds, which 500ms is not: 1s"},
		{[]string{"db-1", "wait_timeout=1500ms"}, "usage", "the flag takes a whole number of seconds, which 1500ms is not: 1s or 2s"},
		{[]string{"db-ms", "max server memory (mb)=1000.5MB"}, "usage", "the flag takes a whole number of MB, which 1000.5MB is not: 1000MB or 1001MB"},
		// The numbers around a value are named when the flag takes them:
		// one of the two, or what the flag takes.
		{[]string{"db-ms", "max server memory (mb)=999.5MB"}, "usage", "the flag takes a whole number of MB, which 999.5MB is not: 1000MB"},
		{[]string{"db-ms", "max server memory (mb)=1.5MB"}, "usage", "max server memory (mb)=1.5MB: the flag takes 1000 to 2147483647MB"},
		{[]string{"db-2", "work_mem=63.5KB"}, "usage", "the flag takes a whole number of KB, which 63.5KB is not: 64KB"},
		{[]string{"db-2", "work_mem=1B"}, "usage", "work_mem=1B: the flag takes 64 to 2147483647KB"},
		// A number alone is one of the unit, not of bytes.
		{[]string{"db-2", "shared_buffers=1"}, "usage", "shared_buffers=1: the flag takes 16 to 1073741823 x 8KB"},
		{[]string{"db-2", "work_mem=1.5"}, "usage", "work_mem=1.5: the flag takes 64 to 2147483647KB"},
		{[]string{"db-2", "work_mem=204800.0"}, "usage", "work_mem=204800.0: the flag takes 64 to 2147483647KB"},
		{[]string{"db-1", "bulk_insert_buffer_size=8388608.0"}, "usage", "bulk_insert_buffer_size=8388608.0: the flag takes 0 to"},
		// A size of less than a byte is none, and no 0 either; one written
		// in bytes is a whole number of them.
		{[]string{"db-1", "bulk_insert_buffer_size=0.5B"}, "usage",
			"the flag takes a whole number of bytes, which 0.5B is not: 1B; the flag takes 0 too, which as a rule is no amount but stands for off or for no limit"},
		{[]string{"db-1", "bulk_insert_buffer_size=0.0001KB"}, "usage", "the flag takes a whole number of bytes, which 0.0001KB is not: 1B; the flag takes 0 too"},
		{[]string{"db-1", "bulk_insert_buffer_size=1.5B"}, "usage", "the flag takes a whole number of bytes, which 1.5B is not: 1B or 2B"},
		{[]string{"db-1", "bulk_insert_buffer_size=0.5"}, "usage", "bulk_insert_buffer_size=0.5: the flag takes 0 to"},
		// The examples of a size are ones the instance holds, and a flag
		// with a share of the memory has what that is there.
		{[]string{"db-1", "innodb_buffer_pool_size=5XB"}, "usage", "the flag takes 5242880B or more, or a size such as 2GB; less than the 7.5GB of memory here; Google documents about 1.5GB to 3.9GB for it"},
		{[]string{"db-1", "innodb_buffer_pool_size"}, "usage", "needs a value, as <name>=<value>: 5242880B or more, or a size such as 2GB; less than the 7.5GB of memory here; Google documents about 1.5GB to 3.9GB for it"},
		{[]string{"db-2", "shared_buffers=1KB"}, "usage", "shared_buffers=1KB: the flag takes 16 to 1073741823 x 8KB, or a size such as 2GB or 5GB; less than the 15GB of memory here; Google documents 1.5GB to 9GB for it"},
		{[]string{"db-1", "thread_stack=1KB"}, "usage", "thread_stack=1KB: the flag takes 131072B or more, or a size such as 512MB or 5GB"},
		{[]string{"db-1", "innodb_buffer_pool_size=1MB"}, "usage", "the flag takes 5242880B or more"},
		// 0 is no number to round to, and is named when the flag takes it.
		{[]string{"db-2", "idle_in_transaction_session_timeout=0.5ms"}, "usage",
			"the flag takes a whole number of milliseconds, which 0.5ms is not: 1ms; the flag takes 0 too, which as a rule is no amount but stands for off or for no limit"},
		{[]string{"db-1", "general_log=maybe"}, "usage", "on or off"},
		{[]string{"db-1", "log_output=DISK"}, "usage", "one of FILE, TABLE, NONE"},
		{[]string{"db-1", "sql_mode=ANSI_QUOTES,NOPE"}, "usage", "one or more of ANSI_QUOTES"},
		{[]string{"db-1", "long_query_time=long"}, "usage", "a number"},
		{[]string{"db-1", "long_query_time=NaN"}, "usage", "long_query_time=NaN: the flag takes a number"},
		{[]string{"db-1", "long_query_time=Infinity"}, "usage", "a number"},
		{[]string{"db-1", "long_query_time=-inf"}, "usage", "a number"},
		{[]string{"db-1", "long_query_time=0x1p3"}, "usage", "a number"},
		{[]string{"db-1", "long_query_time=1e999"}, "usage", "a number"},
		{[]string{"db-1", "bare=1"}, "usage", "takes no value"},
		// No name: a comma too many, or a value alone.
		{[]string{"db-1", "--remove", "wait_timeout,"}, "usage", "--remove: one of the names is empty: a comma too many, or a variable that has no value"},
		{[]string{"db-1", "--remove", ",wait_timeout"}, "usage", "--remove: one of the names is empty"},
		{[]string{"db-1", "=500"}, "usage", `<name>=<value>: "=500" has no name before its value`},
		{[]string{"db-1", ""}, "usage", `<name>=<value>: "" has no name before its value`},
		{[]string{"db-1", "general_log=on", "general-log=off"}, "usage", "the flag general_log is given twice"},
		{[]string{"db-2", "statement_timeout=60000"}, "usage", "ALTER ROLE <user> SET statement_timeout"},
		{[]string{"db-ms", "user connections=5"}, "usage", "0, or 10 to 32767"},
		{[]string{"nope", "general_log=on"}, "notfound", "nope"},
	} {
		if err := h.run(append(append([]string{"sql", "flag", "set"}, c.args...), "--yes")...); exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q = %s %v", c.args, exitClass(err), err)
		}
	}
	if sent := h.sqlSent(); len(sent) != 0 {
		t.Errorf("sent %q", sent)
	}
	// A flag that does not take 0 does not name it.
	if err := h.runDry("sql", "flag", "set", "db-1", "wait_timeout=500ms"); err == nil || !strings.HasSuffix(err.Error(), "which 500ms is not: 1s") {
		t.Errorf("a flag that takes no 0 = %v", err)
	}
	// What is taken, and how it is sent.
	for _, c := range []struct{ instance, spec, want string }{
		{"db-ms", "User Connections=0", `{"name":"user connections","value":"0"}`},
		{"db-ms", "max server memory (mb)=4096", `{"name":"max server memory (mb)","value":"4096"}`},
		{"db-ms", "max server memory (mb)=8GB", `{"name":"max server memory (mb)","value":"8192"}`},
		{"db-1", "innodb_buffer_pool_size=5GB", `{"name":"innodb_buffer_pool_size","value":"5368709120"}`},
		{"db-ms", "1204=1", `{"name":"1204","value":"on"}`},
		{"db-2", "default_transaction_isolation=repeatable read", `{"name":"default_transaction_isolation","value":"'repeatable read'"}`},
		{"db-2", "log_min_duration_statement=-1", `{"name":"log_min_duration_statement","value":"-1"}`},
		{"db-2", "log_statement=", `{"name":"log_statement","value":""}`},
		{"db-1", "sql_mode=ansi_quotes, traditional", `{"name":"sql_mode","value":"ANSI_QUOTES,TRADITIONAL"}`},
		{"db-1", "default_time_zone=+09:00", `{"name":"default_time_zone","value":"+09:00"}`},
		{"db-1", "long_query_time=.5", `{"name":"long_query_time","value":".5"}`},
		{"db-1", "long_query_time=2.5e-1", `{"name":"long_query_time","value":"2.5e-1"}`},
	} {
		if err := h.run("sql", "flag", "set", c.instance, c.spec, "--yes"); err != nil {
			t.Errorf("%s = %v", c.spec, err)
			continue
		}
		if sent := h.sqlSent(); !strings.Contains(sent[len(sent)-1], c.want) {
			t.Errorf("%s sent %s", c.spec, sent[len(sent)-1])
		}
	}
}

func TestSQLFlagRemove(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	if err := h.runDry("sql", "flag", "remove", "db-1", "wait_timeout", "max_connections"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-1/flag/wait_timeout would_update 28800s (8h) -> default", "sql-instance/db-1/flag/max_connections unchanged default"}) {
		t.Errorf("dry run = %q", got)
	}
	if err := h.run("sql", "flag", "remove", "db-1", "", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "one of the names is empty") {
		t.Errorf("an empty name = %v", err)
	}
	if err := h.run("sql", "flag", "remove", "db-1", "nothing", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), `has no flag called "nothing"`) {
		t.Errorf("unknown = %v", err)
	}
	if err := h.run("sql", "flag", "remove", "db-1", "wait_timeout"); exitClass(err) != "usage" || len(h.sqlSent()) != 0 {
		t.Errorf("without --yes = %v, sent %q", err, h.sqlSent())
	}
	if err := h.run("sql", "flag", "remove", "db-1", "wait_timeout", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := h.run("sql", "flag", "remove", "db-1", "GENERAL_LOG", "bare", "--yes"); err != nil {
		t.Fatal(err)
	}
	// The last one leaves an empty list, which is sent.
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-1 {"settings":{"databaseFlags":[{"name":"general_log","value":"ON"},{"name":"bare"}]}}`, `PATCH instances/db-1 {"settings":{"databaseFlags":[]}}`}) {
		t.Errorf("sent %q", got)
	}
	// One the version has no flag of any more can still be taken off.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "gone_flag", Value: "7"}}
	if err := h.run("sql", "flag", "remove", "db-1", "gone_flag", "--yes"); err != nil || !strings.Contains(h.stderr.String(), "this restarts") {
		t.Errorf("gone_flag = %v\n%s", err, h.stderr.String())
	}
}

// What someone else sets while the question is open stays, unless it is a
// flag this command changes.
func TestSQLFlagSetMeanwhile(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	set := func(flags ...*sqladmin.DatabaseFlags) {
		// The second read of the instance is the one right before the patch.
		reads := 0
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-1" {
				if reads++; reads == 2 {
					h.gce.state().sqlInstances["proj/db-1"].Settings.DatabaseFlags = flags
				}
			}
			return nil
		}
	}
	set(&sqladmin.DatabaseFlags{Name: "wait_timeout", Value: "28800"}, &sqladmin.DatabaseFlags{Name: "long_query_time", Value: "2"})
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=500", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-1 {"settings":{"databaseFlags":[{"name":"wait_timeout","value":"28800"},{"name":"long_query_time","value":"2"},{"name":"max_connections","value":"500"}]}}`}) {
		t.Errorf("sent %q", got)
	}
	set(&sqladmin.DatabaseFlags{Name: "max_connections", Value: "900"})
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=600", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "Cloud SQL instance db-1 got another value of the database flag max_connections meanwhile, which is 900 now: nothing was changed; run the command again") || len(h.sqlSent()) != 1 {
		t.Errorf("meanwhile = %v, sent %q", err, h.sqlSent())
	}
	// A read replica there was not when the instance was shown: nothing
	// was said of it, and it would restart with its primary.
	reads, before := 0, len(h.sqlSent())
	h.sqlOf("db-1").Settings.DatabaseFlags = nil
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-1" {
			if reads++; reads == 2 {
				h.gce.state().sqlInstances["proj/db-1"].ReplicaNames = []string{"db-1-replica"}
			}
		}
		return nil
	}
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=600", "--yes"); exitClass(err) != "general" || len(h.sqlSent()) != before ||
		!strings.Contains(err.Error(), "Cloud SQL instance db-1 has other read replicas meanwhile, which are db-1-replica now: nothing was changed; run the command again") {
		t.Errorf("a new read replica meanwhile = %v, sent %q", err, h.sqlSent()[before:])
	}
	h.sqlOf("db-1").ReplicaNames = nil
	// One that was taken off meanwhile says so, and a time is in words.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wait_timeout", Value: "28800"}}
	set()
	if err := h.run("sql", "flag", "set", "db-1", "wait_timeout=10m", "--yes"); err == nil || !strings.Contains(err.Error(), "got another value of the database flag wait_timeout meanwhile, which is not set now") {
		t.Errorf("taken off meanwhile = %v", err)
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wait_timeout", Value: "28800"}}
	set(&sqladmin.DatabaseFlags{Name: "wait_timeout", Value: "300"})
	if err := h.run("sql", "flag", "set", "db-1", "wait_timeout=10m", "--yes"); err == nil || !strings.Contains(err.Error(), "got another value of the database flag wait_timeout meanwhile, which is 300s (5m) now") {
		t.Errorf("another time meanwhile = %v", err)
	}
	// A flag of the same command that had its value already is reported as
	// unchanged, with that value: when it got another one meanwhile, nothing
	// is changed either, as the report would say what is so no more.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wait_timeout", Value: "600"}}
	set(&sqladmin.DatabaseFlags{Name: "wait_timeout", Value: "300"})
	before = len(h.sqlSent())
	if err := h.run("sql", "flag", "set", "db-1", "wait_timeout=10m", "max_connections=700", "--yes"); exitClass(err) != "general" ||
		!strings.Contains(err.Error(), "Cloud SQL instance db-1 got another value of the database flag wait_timeout meanwhile, which is 300s (5m) now: nothing was changed; run the command again") || len(h.sqlSent()) != before {
		t.Errorf("an unchanged flag that moved meanwhile = %v, sent %q", err, h.sqlSent())
	}
	// A value that was held against the memory is not sent to an instance
	// that got another size since; one that holds none is.
	resized := func() {
		reads := 0
		h.sqlOf("db-1").Settings.Tier = "db-custom-2-7680"
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-1" {
				if reads++; reads == 2 {
					h.gce.state().sqlInstances["proj/db-1"].Settings.Tier = "db-custom-1-3840"
				}
			}
			return nil
		}
	}
	resized()
	if err := h.run("sql", "flag", "set", "db-1", "innodb_buffer_pool_size=3GB", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "Cloud SQL instance db-1 got another size meanwhile, which is db-custom-1-3840 (1 vCPU, 3.75GB) now: nothing was changed") || len(h.sqlSent()) != 1 {
		t.Errorf("another size = %v, sent %q", err, h.sqlSent())
	}
	resized()
	if err := h.run("sql", "flag", "set", "db-1", "wait_timeout=10m", "--yes"); err != nil || len(h.sqlSent()) != 2 {
		t.Errorf("another size, a flag that holds no memory = %v, sent %q", err, h.sqlSent())
	}
	h.sqlOf("db-1").Settings.Tier = "db-custom-2-7680"
	// Settings of a later version than the ones read are refused by Cloud SQL.
	h.gce.state().refuse = nil
	h.sqlOf("db-1").Settings.SettingsVersion = 7
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=700", "--yes"); err != nil {
		t.Fatal(err)
	}
	if sent := h.sqlSent(); !strings.Contains(sent[len(sent)-1], `"settingsVersion":"7"`) {
		t.Errorf("sent %q", sent)
	}
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "PATCH" {
			h.gce.state().sqlInstances["proj/db-1"].Settings.SettingsVersion = 8
		}
		return nil
	}
	if err := h.run("sql", "flag", "set", "db-1", "max_connections=800", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "got other settings meanwhile: nothing was changed") {
		t.Errorf("another version = %v", err)
	}
}

func TestSQLFlagAsks(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	ask := func(want string, args []string, answers ...any) []prompttest.Asked {
		t.Helper()
		before := len(h.sqlSent())
		p := h.interactive(answers...)
		h.rt.Stdin = strings.NewReader("y\n")
		if err := h.run(append([]string{"sql", "flag"}, args...)...); err != nil {
			t.Fatalf("%q = %v", args, err)
		}
		p.Done()
		if sent := h.sqlSent(); len(sent) != before+1 || !strings.Contains(sent[before], want) {
			t.Errorf("%q sent %q, want %s", args, sent[before:], want)
		}
		return p.Asked
	}
	asked := ask(`{"name":"max_connections","value":"500"}`, []string{"set"}, prompttest.Label("db-1"), "max_connections", "0", "500")
	if l := strings.Split(prompttest.Labels(asked[1].Options), "\n"); !strings.HasPrefix(l[0], "bare  set") || !strings.HasPrefix(l[2], "wait_timeout  28800s (8h)") ||
		!strings.HasPrefix(l[3], "max_connections  default") || !strings.Contains(strings.Join(l, "\n"), "restarts the instance") {
		t.Errorf("flags offered: %q", l)
	}
	if q := asked[2]; q.Title != "max_connections of db-1 (now default): 1 to 100000" {
		t.Errorf("asked %q", q.Title)
	}
	if !strings.Contains(h.stderr.String(), "Change the database flag max_connections of Cloud SQL instance db-1 (gcp/lab, project proj, region us-central1) from default to 500?") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	// Several flags are listed, a line each, and asked about together.
	ask(`{"name":"max_connections","value":"600"}`, []string{"set", "db-1", "max_connections=600", "interactive_timeout=15m"})
	for _, want := range []string{"database flags of Cloud SQL instance db-1 to change:\n", "  max_connections from 500 to 600\n", "  interactive_timeout from default to 900s (15m)\n",
		"Change these 2 database flags of Cloud SQL instance db-1 (gcp/lab, project proj, region us-central1)?"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	// What is no flag is in the list of PostgreSQL, and says where it is
	// set; the list comes again, for the flag that is one.
	p := h.interactive(prompttest.Label("db-2"), "statement_timeout", "log_statement", "all")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "set"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if !strings.Contains(h.stderr.String(), "Cloud SQL has no flag statement_timeout: a user or a database has it instead, set in a SQL client with ALTER ROLE <user> SET statement_timeout = '10min'") {
		t.Errorf("no flag: %s", h.stderr.String())
	}
	if sent := h.sqlSent(); len(sent) == 0 || !strings.Contains(sent[len(sent)-1], `{"name":"log_statement","value":"all"}`) {
		t.Errorf("sent %q", sent)
	}
	if l := prompttest.Labels(p.Asked[1].Options); !strings.Contains(l, "idle_session_timeout  no flag  a user or a database has it") || strings.Index(l, "statement_timeout") > strings.Index(l, "log_statement") ||
		p.Asked[2].Title != p.Asked[1].Title {
		t.Errorf("flags offered: %s, then %q", l, p.Asked[2].Title)
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	asked = ask(`{"name":"general_log","value":"off"}`, []string{"set", "db-1", "general_log"}, "off")
	if l := prompttest.Labels(asked[0].Options); !strings.Contains(l, "On  (current)") {
		t.Errorf("a switch is asked as %s", l)
	}
	ask(`{"name":"log_output","value":"TABLE"}`, []string{"set", "db-1", "log_output"}, "TABLE")
	ask(`"databaseFlags":[{"name":"wait_timeout","value":"28800"}`, []string{"remove", "db-1"}, []string{"max_connections"})
	// An instance without flags has none to take off.
	h.interactive()
	if err := h.run("sql", "flag", "remove", "db-2"); err != nil && !strings.Contains(err.Error(), "database flag set on db-2") {
		t.Errorf("remove without flags = %v", err)
	}
}

// The flags of MySQL 8.0 are those of the minor version; Cloud SQL does not
// know every name of a version, and some have a flag twice.
func TestSQLFlagVersions(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	add := func(version, installed string) {
		h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-80", DatabaseVersion: version, DatabaseInstalledVersion: installed})
		h.gce.state().flagVersions = nil
	}
	for _, c := range []struct {
		version, installed, value string
		asked                     []string
		fails                     bool
	}{
		{"MYSQL_8_0", "MYSQL_8_0_41", "TLSv1.2", []string{"MYSQL_8_0_41"}, true},
		{"MYSQL_8_0", "MYSQL_8_0_41", "TLSv1.3", []string{"MYSQL_8_0_41"}, false},
		{"MYSQL_8_0", "MYSQL_8_0_99", "TLSv1.3", []string{"MYSQL_8_0_99", "MYSQL_8_0"}, false},
		{"MYSQL_8_0_98", "", "tlsv1.3", []string{"MYSQL_8_0_98", "MYSQL_8_0"}, false},
	} {
		add(c.version, c.installed)
		err := h.runDry("sql", "flag", "set", "db-80", "tls_version="+c.value)
		if (err != nil) != c.fails || !slices.Equal(h.gce.state().flagVersions, c.asked) {
			t.Errorf("%+v = %v, asked %q", c, err, h.gce.state().flagVersions)
		}
	}
	add("MYSQL_5_1", "")
	if err := h.run("sql", "flag", "list", "db-80"); err == nil || !strings.Contains(err.Error(), "the flags of MYSQL_5_1 could not be read") {
		t.Errorf("unknown version = %v", err)
	}
}

func TestShownFlag(t *testing.T) {
	for _, c := range []struct{ version, name, value, want string }{
		{"MYSQL_8_4", "wait_timeout", "28800", "28800s (8h)"},
		{"MYSQL_8_4", "wait_timeout", "45", "45s"},
		{"MYSQL_8_4", "wait_timeout", "5400", "5400s (1h30m)"},
		{"MYSQL_8_4", "max_connections", "500", "500"},
		{"POSTGRES_17", "idle_in_transaction_session_timeout", "600", "600ms"},
		{"POSTGRES_17", "idle_in_transaction_session_timeout", "600000", "600000ms (10m)"},
		{"POSTGRES_17", "idle_in_transaction_session_timeout", "0", "0"},
		{"POSTGRES_17", "log_min_duration_statement", "-1", "-1"},
		{"POSTGRES_17", "anon.salt", "x", "(hidden)"},
		{"POSTGRES_17", "wait_timeout", "x", "x"},
		{"MYSQL_8_4", "innodb_buffer_pool_size", "5368709120", "5368709120B (5GB)"},
		// A size in words can be typed as the value and is then the same
		// number, or it says "about".
		{"MYSQL_8_4", "innodb_buffer_pool_size", "11453246464", "11453246464B (about 10.7GB)"},
		{"POSTGRES_17", "shared_buffers", "344064", "344064 x 8KB (2.625GB)"},
		{"POSTGRES_17", "shared_buffers", "192000", "192000 x 8KB (1500MB)"},
		{"POSTGRES_17", "shared_buffers", "123457", "123457 x 8KB (about 964.5MB)"},
		{"MYSQL_8_4", "sort_buffer_size", "512", "512B"},
		{"POSTGRES_17", "work_mem", "4096", "4096KB (4MB)"},
		{"POSTGRES_17", "work_mem", "64", "64KB"},
		{"POSTGRES_17", "shared_buffers", "1048576", "1048576 x 8KB (8GB)"},
		{"POSTGRES_17", "max_wal_size", "1504", "1504MB"},
		{"POSTGRES_17", "max_wal_size", "1536", "1536MB (1.5GB)"},
		{"POSTGRES_9_6", "max_wal_size", "94", "94"},
		{"MYSQL_8_4", "replica_net_timeout", "600", "600s (10m)"},
		{"MYSQL_8_4", "innodb_old_blocks_time", "1000", "1000ms (1s)"},
		{"POSTGRES_17", "tcp_keepalives_idle", "300", "300s (5m)"},
		{"POSTGRES_17", "bgwriter_delay", "200", "200ms"},
		{"POSTGRES_17", "autovacuum_vacuum_cost_delay", "-1", "-1"},
		{"POSTGRES_17", "max_slot_wal_keep_size", "102400", "102400MB (100GB)"},
		{"POSTGRES_17", "max_stack_depth", "2048", "2048KB (2MB)"},
		{"SQLSERVER_2022_WEB", "max server memory (mb)", "4096", "4096MB (4GB)"},
		{"SQLSERVER_2022_WEB", "remote query timeout (s)", "600", "600s (10m)"},
		{"SQLSERVER_2022_WEB", "user connections", "600", "600"},
		{"MYSQL_8_4", "wait_timeout", "9223372036854775807", "9223372036854775807s"},
	} {
		if got := shownFlag(c.version, c.name, c.value); got != c.want {
			t.Errorf("%s=%s: %q, want %q", c.name, c.value, got, c.want)
		}
	}
}

func TestSQLUnitParse(t *testing.T) {
	for _, c := range []struct {
		unit sqlUnit
		in   string
		want int64
		ok   bool
	}{
		{unitByte, "5GB", 5 << 30, true},
		{unitByte, "5368709120B", 5 << 30, true},
		{unitByte, "0.5 GiB", 1 << 29, true},
		// What 1.7GB has beyond whole bytes is nothing to round.
		{unitByte, "1.7GB", 1825361100, true},
		// Not so what is written in bytes, or is less than one; a number
		// alone is no size.
		{unitByte, "1.5B", 0, false},
		{unitByte, "0.5B", 0, false},
		{unitByte, "0.0001KB", 0, false},
		{unitByte, "0B", 0, true},
		{unitByte, "0.5", 0, false},
		{unitByte, "8388608.0", 0, false},
		{unitKB, "204800.0", 0, false},
		{unitKB, "1.7GB", 0, false},
		{unitKB, "64m", 64 << 10, true},
		{unitKB, "4096KB", 4096, true},
		{unitKB, "100B", 0, false},
		{unitPage, "8GB", 1 << 20, true},
		{unitPage, "4KB", 0, false},
		// A number of blocks as polyctl writes it.
		{unitPage, "301465 x 8KB", 301465, true},
		{unitPage, "2x8kb", 2, true},
		{unitKB, "2 x 8KB", 0, false},
		{unitMB, "1T", 1 << 20, true},
		{unitByte, "9999999999TB", 0, false},
		{unitByte, "GB", 0, false},
		{unitSecond, "8h", 28800, true},
		{unitSecond, "500ms", 0, false},
		{unitMilli, "5m", 300000, true},
		{unitMilli, "5GB", 0, false},
		{sqlUnit{}, "5GB", 0, false},
	} {
		if n, ok := c.unit.parse(c.in); ok != c.ok || ok && n != c.want {
			t.Errorf("%s %q = %d %v", c.unit.word, c.in, n, ok)
		}
	}
}

// What a message names as the whole numbers around a value can be typed as
// the value, and so can a number of a unit as polyctl writes it.
func TestSQLUnitWordsCanBeTyped(t *testing.T) {
	for _, c := range []struct {
		unit     sqlUnit
		in, want string
	}{
		{unitSecond, "1500ms", "1s or 2s"},
		{unitSecond, "500ms", "1s"},
		{unitMilli, "1500us", "1ms or 2ms"},
		{unitPage, "2.3GB", "301465 or 301466"},
		{unitPage, "4KB", "1"},
		{unitKB, "100B", "1KB"},
		{unitKB, "1.7GB", "1782579KB or 1782580KB"},
		{unitMB, "1.5MB", "1MB or 2MB"},
		{unitMB, "5GB", ""},
		// A number alone is one of the unit.
		{unitPage, "1", ""},
		{unitKB, "1.5", ""},
	} {
		got := c.unit.between(c.in, func(int64) bool { return true })
		if got != c.want {
			t.Errorf("%s around %s = %q, want %q", c.unit.word, c.in, got, c.want)
		}
		for i, w := range strings.Split(got, " or ") {
			if got == "" {
				break
			}
			n, err := strconv.ParseInt(w, 10, 64)
			if err != nil {
				var ok bool
				if n, ok = c.unit.parse(w); !ok {
					t.Errorf("%s around %s: %q cannot be typed", c.unit.word, c.in, w)
				}
			}
			if below, _, _ := c.unit.amount(c.in); n != below+int64(i)+int64(2-len(strings.Split(got, " or "))) {
				t.Errorf("%s around %s: %q is %d", c.unit.word, c.in, w, n)
			}
		}
	}
	// Only what the flag takes is named.
	from64 := func(n int64) bool { return n >= 64 }
	for in, want := range map[string]string{"1B": "", "63.5KB": "64KB", "64.5KB": "64KB or 65KB", "62.5KB": ""} {
		if got := unitKB.between(in, from64); got != want {
			t.Errorf("KB from 64 around %s = %q, want %q", in, got, want)
		}
	}
	for _, u := range []sqlUnit{unitSecond, unitMilli, unitByte, unitKB, unitPage, unitMB} {
		if n, ok := u.parse(u.of("600")); !ok || n != 600 {
			t.Errorf("%q = %d %v", u.of("600"), n, ok)
		}
	}
}

// The shares of the memory Google documents: exact for PostgreSQL, about
// for the buffer pool of MySQL, where the most that Google lists for a
// machine type is not called too much.
// The range a list gives for a flag with a share of the memory is the
// range that is not warned about: the first number outside either end is.
// A share that is no whole MB, the 10% of 32GB, is rounded into the range.
func TestSQLMemoryBoundsAreWhatWarns(t *testing.T) {
	for _, name := range []string{"shared_buffers", "effective_cache_size", "wal_buffers"} {
		for _, gb := range []float64{1.7, 3.75, 8, 15, 32, 52, 104} {
			lo, hi, about, ok := sqlMemoryBounds("POSTGRES_17", name, gb)
			if !ok || about {
				t.Fatalf("%s with %vGB: ok %v, about %v", name, gb, ok, about)
			}
			ask := func(n int64) sqlMemoryAsk {
				a, _ := sqlMemoryAskOf("POSTGRES_17", name, strconv.FormatInt(n, 10), gb)
				return a
			}
			if ask(lo).under() || lo > 0 && !ask(lo-1).under() || ask(hi).over() || !ask(hi+1).over() {
				t.Errorf("%s with %vGB, %d to %d: under %v and %v below it, over %v and %v above it", name, gb, lo, hi, ask(lo).under(), ask(lo-1).under(), ask(hi).over(), ask(hi+1).over())
			}
		}
	}
	if lo, hi, _, _ := sqlMemoryBounds("POSTGRES_17", "shared_buffers", 32); lo != 419456 || hi != 2516480 {
		t.Errorf("shared_buffers with 32GB = %d to %d, want 3277MB to 19660MB", lo, hi)
	}
}

func TestSQLMemoryAsk(t *testing.T) {
	for _, c := range []struct {
		version, name, value string
		gb                   float64
		over, under, refused bool
	}{
		{"MYSQL_8_4", "innodb_buffer_pool_size", "1476395008", 3.75, false, false, false}, // 1.375GB, Google's most for db-custom-1-3840
		{"MYSQL_8_4", "innodb_buffer_pool_size", "4294967296", 7.5, false, false, false},  // 4GB of db-custom-2-7680
		{"MYSQL_8_4", "innodb_buffer_pool_size", "11274289152", 15, false, false, false},  // 10.5GB of db-custom-4-15360
		{"MYSQL_8_4", "innodb_buffer_pool_size", "23622320128", 30, false, false, false},  // 22GB of db-custom-8-30720
		{"MYSQL_8_4", "innodb_buffer_pool_size", "5368709120", 7.5, true, false, false},   // 5GB of 7.5GB
		{"MYSQL_8_4", "innodb_buffer_pool_size", "1073741824", 7.5, false, true, false},   // 1GB of 7.5GB
		{"MYSQL_8_4", "innodb_buffer_pool_size", "8053063680", 7.5, true, false, true},    // 7.5GB of 7.5GB
		{"MYSQL_8_4", "innodb_buffer_pool_size", "536870912", 1.7, false, false, true},    // no flag of a small instance
		{"POSTGRES_17", "shared_buffers", "1179648", 15, false, false, false},             // 9GB, the 60%
		{"POSTGRES_17", "shared_buffers", "1179649", 15, true, false, false},
		{"POSTGRES_17", "shared_buffers", "196607", 15, false, true, false}, // just below the 10%
		{"POSTGRES_17", "work_mem", "15728640", 15, true, false, false},     // 15GB: all of it, which no share refuses
		{"POSTGRES_17", "work_mem", "15728639", 15, false, false, false},
		{"POSTGRES_17", "work_mem", "15728641", 15, true, false, false},
		{"POSTGRES_17", "wal_buffers", "98304", 15, false, false, false}, // 768MB, the 5% with no least
		{"POSTGRES_17", "wal_buffers", "98305", 15, true, false, false},
		{"POSTGRES_17", "wal_buffers", "16", 15, false, false, false},
		{"POSTGRES_17", "wal_buffers", "222823", 1.7, true, false, true}, // more than the 1.7GB there are
	} {
		a, ok := sqlMemoryAskOf(c.version, c.name, c.value, c.gb)
		if !ok || a.over() != c.over || a.under() != c.under || a.refused() != c.refused {
			t.Errorf("%s=%s with %vGB: ok %v, over %v, under %v, refused %v", c.name, c.value, c.gb, ok, a.over(), a.under(), a.refused())
		}
	}
	// No memory to hold a value against, no number, no flag of memory.
	for _, c := range [][3]string{{"POSTGRES_17", "shared_buffers", "x"}, {"POSTGRES_17", "max_connections", "500"}, {"MYSQL_8_4", "wait_timeout", "600"}} {
		if _, ok := sqlMemoryAskOf(c[0], c[1], c[2], 15); ok {
			t.Errorf("%s=%s is held against the memory", c[1], c[2])
		}
	}
	if _, ok := sqlMemoryAskOf("POSTGRES_17", "shared_buffers", "1179648", 0); ok {
		t.Error("a memory that is not known is held against")
	}
}

// A value copied whole from a list or a report, the number with its amount
// in words in brackets, is taken as that number; brackets that say another
// amount than the number are not.
func TestSQLShownValueCanBeTyped(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	defs := newSQLFlagDefs("POSTGRES_17", sqlFlagLists["POSTGRES_17"])
	for name, values := range map[string][]string{
		"shared_buffers":                      {"196608", "123457", "192000", "344064"},
		"work_mem":                            {"4096", "65", "15728640"},
		"idle_in_transaction_session_timeout": {"600000", "1500", "0"},
	} {
		for _, value := range values {
			shown := shownFlag("POSTGRES_17", name, value)
			f, err := defs.setting("x", name, shown, true, 0)
			if err != nil || f.Value != value {
				t.Errorf("%s=%q = %+v, %v; want %s", name, shown, f, err, value)
			}
		}
	}
	if f, err := defs.setting("x", "shared_buffers", " 196608 X 8kb  (1.5gb) ", true, 0); err != nil || f.Value != "196608" {
		t.Errorf("other case and spaces = %+v, %v", f, err)
	}
	// As a command has it.
	if err := h.runDry("sql", "flag", "set", "db-2", "shared_buffers=196608 x 8KB (1.5GB)"); err != nil || h.report().Changes[0].Attrs["to"] != "196608" {
		t.Errorf("a whole value of a report = %v", err)
	}
	// A warning has the amount in the unit of what it is held against, or
	// rounded after "about": the brackets say the same amount then, and
	// the value is the number before them.
	for shown, want := range map[string]string{
		"196608 x 8KB (1536MB)": "196608", "192000 x 8KB (1500MB)": "192000", "98305 x 8KB (about 768.01MB)": "98305", "98305 x 8KB (About 768MB)": "98305",
		"123457 x 8KB (about 964.5MB)": "123457", "196608 (1.5GB)": "196608", "196608 x 8KB (1610612736B)": "196608",
	} {
		if f, err := defs.setting("x", "shared_buffers", shown, true, 0); err != nil || f.Value != want {
			t.Errorf("shared_buffers=%q = %+v, %v; want %s", shown, f, err, want)
		}
	}
	for shown, want := range map[string]string{"600000ms (600s)": "600000", "600000 (10m)": "600000", "1500ms (1.5s)": "1500"} {
		if f, err := defs.setting("x", "idle_in_transaction_session_timeout", shown, true, 0); err != nil || f.Value != want {
			t.Errorf("idle_in_transaction_session_timeout=%q = %+v, %v; want %s", shown, f, err, want)
		}
	}
	// Brackets that say another amount are none of it, with "about" too:
	// the amount beside the one before them, a number without a unit.
	for _, shown := range []string{"196608 x 8KB (1537MB)", "98305 x 8KB (768.01MB)", "98305 x 8KB (about 768.02MB)", "98305 x 8KB (about 769MB)", "196608 x 8KB (about 3GB)",
		"196608 x 8KB (1536)", "196608 x 8KB (about)", "196608 x 8KB (about 25m)"} {
		_, err := defs.setting("x", "shared_buffers", shown, true, 0)
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), "the flag takes one amount, the one before the brackets or the one in them") {
			t.Errorf("shared_buffers=%q = %v", shown, err)
		}
	}
	for _, shown := range []string{"600000ms (601s)", "600000ms (about 10m)", "600000ms (10)"} {
		_, err := defs.setting("x", "idle_in_transaction_session_timeout", shown, true, 0)
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), "the flag takes one amount") {
			t.Errorf("idle_in_transaction_session_timeout=%q = %v", shown, err)
		}
	}
	// A flag that counts its seconds in decimal numbers takes the time in
	// its brackets the same way.
	mysql := newSQLFlagDefs("MYSQL_8_4", sqlFlagLists["MYSQL_8_4"])
	for shown, want := range map[string]string{"1.5s (1500ms)": "1.5", "1.5 (1500ms)": "1.5", "0.0005s (500us)": "0.0005", "90s (90000ms)": "90", "90s (1m30s)": "90", "2.50s (2500ms)": "2.5"} {
		if f, err := mysql.setting("x", "long_query_time", shown, true, 0); err != nil || f.Value != want {
			t.Errorf("long_query_time=%q = %+v, %v; want %s", shown, f, err, want)
		}
	}
	// A decimal number is shown with the unit after it, however it was
	// written, with an exponent too: typed back so, it is that number,
	// one of less than a nanosecond as well.
	for _, value := range []string{"1.5", "0.25", "2.5e-1", "2.5E-1", "1e1", "1e-10", "0.0000000001", "10", "1.50", ".5", "5.", "1e3"} {
		shown := shownFlag("MYSQL_8_4", "long_query_time", value)
		f, err := mysql.setting("x", "long_query_time", shown, true, 0)
		if err != nil {
			t.Errorf("long_query_time=%s, shown as %q = %v", value, shown, err)
			continue
		}
		want, _ := sqlFloat(value)
		if got, ok := sqlFloat(f.Value); !ok || got != want || !strings.HasSuffix(shown, "s") {
			t.Errorf("long_query_time=%s, shown as %q, is %q typed back", value, shown, f.Value)
		}
	}
	if err := h.runDry("sql", "flag", "set", "db-1", "long_query_time=2.5e-1s"); err != nil || h.report().Changes[0].Attrs["to"] != "2.5e-1" || h.report().Changes[0].Detail != "default -> 2.5e-1s" {
		t.Errorf("a number with an exponent and the unit = %v %+v", err, h.report().Changes)
	}
	// Another unit after such a number is none it is written with.
	for _, shown := range []string{"2.5e-1ms", "2.5e-1m", "2.5e-1 s", "e1s", "1e1ss"} {
		if _, err := mysql.setting("x", "long_query_time", shown, true, 0); exitClass(err) != "usage" {
			t.Errorf("long_query_time=%q = %v", shown, err)
		}
	}
	for _, shown := range []string{"1.5s (2s)", "1.5s (about 1500ms)", "1.5s (1500)", "1.5s (1.5GB)"} {
		_, err := mysql.setting("x", "long_query_time", shown, true, 0)
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), "the flag takes one amount") {
			t.Errorf("long_query_time=%q = %v", shown, err)
		}
	}
	err := h.runDry("sql", "flag", "set", "db-2", "shared_buffers=196608 x 8KB (2GB)")
	if want := "shared_buffers=196608 x 8KB (2GB): the flag takes one amount, the one before the brackets or the one in them"; exitClass(err) != "usage" || !strings.Contains(err.Error(), want) {
		t.Errorf("two amounts = %v", err)
	}
	// So is the value of a read replica with what its primary has after it.
	ofReplica := newSQLFlagDefs("POSTGRES_17", sqlFlagLists["POSTGRES_17"])
	ofReplica.replica = true
	for shown, want := range map[string]string{"1100 (its primary has 1200)": "1100", " 700  ( Its primary has 1050 ) ": "700"} {
		if f, err := ofReplica.setting("x", "max_connections", shown, true, 0); err != nil || f.Value != want {
			t.Errorf("max_connections=%q = %+v, %v; want %s", shown, f, err, want)
		}
	}
	// No other list has that: on a primary, and for a flag a replica does
	// not get from its primary, it is no part of a value.
	for _, c := range []struct {
		defs        *sqlFlagDefs
		name, shown string
	}{{defs, "max_connections", "1100 (its primary has 1200)"}, {ofReplica, "work_mem", "4096 (its primary has 8192)"},
		{newSQLFlagDefs("MYSQL_8_4", sqlFlagLists["MYSQL_8_4"]), "wait_timeout", "600s (its primary has 1200)"}} {
		_, err := c.defs.setting("x", c.name, c.shown, true, 0)
		if want := "which " + c.name + " is not here: give the value alone, " + strings.Fields(c.shown)[0]; exitClass(err) != "usage" || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s=%q = %v", c.name, c.shown, err)
		}
	}
	// "default", which the lists have for a flag that is not set, is no
	// value: taking the flag off gives the default.
	for _, shown := range []string{"default", "default (its primary has 1200)"} {
		_, err := ofReplica.setting("x", "max_connections", shown, true, 0)
		if want := "\"default\" is no value of the flag, which takes 14 to 262143; a flag has its default when it is not set, and `polyctl gcp sql flag remove` takes one off"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("max_connections=%q = %v", shown, err)
		}
	}
	// Brackets after what is no value of the flag change nothing about it.
	if err := h.runDry("sql", "flag", "set", "db-2", "shared_buffers=1KB (1.5GB)"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "the flag takes 16 to 1073741823 x 8KB") {
		t.Errorf("no value before the brackets = %v", err)
	}
}

// What a size is in words can be typed as the value of the flag, and is
// then the same number; a size that is no short number says "about".
func TestSQLSizeWordsCanBeTyped(t *testing.T) {
	for _, unit := range []sqlUnit{unitByte, unitKB, unitPage, unitMB} {
		for _, n := range []int64{1, 2, 127, 128, 129, 1000, 1023, 1024, 1025, 1500, 4096, 65536, 123457, 192000, 344064, 1048576, 1048577, 1310720, 1572864000, 5368709120, 11453246464} {
			words := unit.words(n)
			if strings.HasPrefix(words, "about ") {
				continue
			}
			if back, ok := unit.parse(words); !ok || back != n {
				t.Errorf("%s: %q is %d, %v", unit.of(strconv.FormatInt(n, 10)), words, back, ok)
			}
		}
	}
	for _, c := range []struct {
		bytes int64
		want  string
		exact bool
	}{
		{0, "0B", true}, {1023, "1023B", true}, {1024, "1KB", true}, {1536, "1.5KB", true}, {2818572288, "2.625GB", true}, {1572864000, "1500MB", true},
		{5 << 30, "5GB", true}, {1 << 40, "1TB", true}, {1011359744, "964.5MB", false}, {11453246464, "10.7GB", false}, {1025, "1025B", true}, {126419969, "120.6MB", false},
	} {
		if got, _, exact := sizeWords(c.bytes); got != c.want || exact != c.exact {
			t.Errorf("%d bytes = %q, exact %v; want %q, %v", c.bytes, got, exact, c.want, c.exact)
		}
	}
	// A warning writes the amount as the report of the change does, unless
	// it then reads like the end of the range it is held against.
	for _, c := range []struct {
		version, name, value string
		gb                   float64
		want                 string
	}{
		{"POSTGRES_17", "shared_buffers", "123457", 15, "shared_buffers=123457 x 8KB (about 964.5MB) is below the 1.5GB "},
		{"POSTGRES_17", "shared_buffers", "131072", 15, "shared_buffers=131072 x 8KB (1GB) is below the 1.5GB "},
		{"POSTGRES_17", "shared_buffers", "196607", 15, "shared_buffers=196607 x 8KB (about 1.49999GB) is below the 1.5GB "},
		{"MYSQL_8_4", "innodb_buffer_pool_size", "1048576000", 7.5, "innodb_buffer_pool_size=1048576000B (1000MB) is below the 1.5GB "},
		{"MYSQL_8_4", "innodb_buffer_pool_size", "5242880", 7.5, "innodb_buffer_pool_size=5242880B (5MB) is below the 1.5GB "},
	} {
		a, _ := sqlMemoryAskOf(c.version, c.name, c.value, c.gb)
		if got := a.outside("the memory"); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s=%s with %vGB: %q, want %q", c.name, c.value, c.gb, got, c.want)
		}
	}
}

// What a read replica takes is held against the flags of its primary: one
// of them that got another value since the replica was shown is not sent.
func TestSQLFlagReplicaMeanwhile(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2"})
	// The second read of the primary is the one right before the patch.
	primary := func(then string) {
		reads := 0
		h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}}
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-2" {
				if reads++; reads == 2 {
					h.gce.state().sqlInstances["proj/db-2"].Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: then}, {Name: "log_statement", Value: "ddl"}}
				}
			}
			return nil
		}
	}
	set := func(spec string) error { return h.run("sql", "flag", "set", "db-2-replica", spec, "--yes") }
	sent := len(h.sqlSent())
	primary("600")
	if err := set("max_connections=550"); exitClass(err) != "general" || len(h.sqlSent()) != sent ||
		!strings.Contains(err.Error(), "db-2, the primary of the read replica db-2-replica, got another value of the database flag max_connections meanwhile, which is 600 now: nothing was changed; run the command again") {
		t.Errorf("the primary got another value = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// Run again, the value is held against what the primary has by now.
	h.gce.state().refuse = nil
	if err := set("max_connections=550"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "max_connections=550 is below the 600 of db-2") {
		t.Errorf("run again = %v", err)
	}
	// Another flag of the primary is none the value was held against.
	primary("500")
	if err := set("max_connections=550"); err != nil || len(h.sqlSent()) != sent+1 {
		t.Errorf("another flag of the primary = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// A flag the replica does not get from its primary is sent whatever
	// that has.
	primary("900")
	if err := set("idle_in_transaction_session_timeout=5m"); err != nil || len(h.sqlSent()) != sent+2 {
		t.Errorf("a flag of its own = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// A primary that cannot be read again leaves the replica as it is.
	reads := 0
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}}
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2" {
			if reads++; reads == 2 {
				return &fakeErr{code: 503, message: "try again"}
			}
		}
		return nil
	}
	if err := set("max_connections=700"); err == nil || len(h.sqlSent()) != sent+2 || !strings.Contains(err.Error(), "db-2, the primary of the read replica db-2-replica, could not be read again, and nothing was changed") {
		t.Errorf("a primary that cannot be read again = %v, sent %q", err, h.sqlSent()[sent:])
	}
}

// A flag a read replica keeps as it is while its primary has the default
// is not taken off either; the list to tick says so, and a primary that
// loses such a flag names the replicas that have a value of their own.
func TestSQLFlagReplicaKeeps(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica", "db-2-other", "db-2-gone"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{DatabaseFlags: []*sqladmin.DatabaseFlags{{Name: "max_parallel_workers", Value: "9"}, {Name: "log_statement", Value: "ddl"}}}})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-other", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2"})
	const first = "max_parallel_workers is not set on db-2, the primary of the read replica db-2-replica, and Cloud SQL then leaves the one of the replica as it is: set it on the primary first, with `polyctl gcp sql flag set db-2 max_parallel_workers=<value>`"
	sent := len(h.sqlSent())
	for _, args := range [][]string{{"remove", "db-2-replica", "max_parallel_workers"}, {"set", "db-2-replica", "log_statement=all", "--remove", "max_parallel_workers"}, {"set", "db-2-replica", "max_parallel_workers=12"}} {
		args = append([]string{"sql", "flag"}, args...)
		for how, err := range map[string]error{"--yes": h.run(append(slices.Clone(args), "--yes")...), "--dry-run": h.runDry(args...)} {
			if exitClass(err) != "usage" || !strings.Contains(err.Error(), first) {
				t.Errorf("%v %s = %v", args, how, err)
			}
		}
	}
	if got := h.sqlSent(); len(got) != sent {
		t.Errorf("sent %q", got[sent:])
	}
	// Ticked all the same, it says why, and the list comes again.
	p := h.interactive([]string{"max_parallel_workers", "log_statement"}, []string{"log_statement"})
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "flag", "remove", "db-2-replica"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); len(p.Asked) != 2 || !strings.Contains(l, "max_parallel_workers  9  set on its primary first") ||
		!strings.Contains("\n"+h.stderr.String(), "\n"+first) {
		t.Errorf("the list to tick: asked %d times, %s\n%s", len(p.Asked), l, h.stderr.String())
	}
	if got := h.sqlSent(); !strings.HasSuffix(got[len(got)-1], `{"settings":{"databaseFlags":[{"name":"max_parallel_workers","value":"9"}]}}`) {
		t.Errorf("sent %q", got[sent:])
	}
	// The primary has a value: the replica takes one, and gives it up.
	h.gce.state().sqlInstances["proj/db-2-replica"].Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_parallel_workers", Value: "9"}}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_parallel_workers", Value: "8"}, {Name: "max_connections", Value: "500"}}
	if err := h.runDry("sql", "flag", "remove", "db-2-replica", "max_parallel_workers"); err != nil {
		t.Errorf("with a value on the primary = %v", err)
	}
	// Taken off the primary, the flag stays as it is on the replica that
	// has a value of its own, and can be changed there no more: a note
	// names it and what to do first, and the report has its name, as one
	// that keeps its value and as one that is locked. The replica without
	// one, and the one that cannot be read, are not named; nor is any for a
	// flag replicas do not keep.
	if err := h.runDry("sql", "flag", "remove", "db-2", "max_parallel_workers", "max_connections"); err != nil {
		t.Fatal(err)
	}
	const note = "note: its read replica db-2-replica has max_parallel_workers=9 of its own, and Cloud SQL leaves that as it is while db-2 has no value of the flag: to change it, do that before this change, " +
		"with `polyctl gcp sql flag set db-2-replica max_parallel_workers=<value>` or `polyctl gcp sql flag remove db-2-replica max_parallel_workers`\n"
	if c := h.report().Changes; c[0].Attrs["replicas_own_value"] != "db-2-replica" || c[1].Attrs["replicas_own_value"] != "" ||
		c[0].Attrs["replicas_locked"] != "db-2-replica" || c[1].Attrs["replicas_locked"] != "" || strings.Count(h.stderr.String(), "of its own") != 1 || !strings.Contains(h.stderr.String(), note) {
		t.Errorf("taken off the primary = %+v\n%s", c, h.stderr.String())
	}
	// A replica that has not set such a flag itself follows its primary
	// to the default, as it follows it to a value: a note and the report
	// say so.
	// The report names them, and the one that could not be read, which
	// gets the rule instead.
	if c := h.report().Changes; c[0].Attrs["replicas_follow"] != "db-2-other" || c[1].Attrs["replicas_follow"] != "db-2-replica,db-2-other" ||
		c[0].Attrs["replicas_unread"] != "db-2-gone" || c[1].Attrs["replicas_unread"] != "db-2-gone" {
		t.Errorf("taken off the primary = %+v", c)
	}
	for _, want := range []string{"note: its read replica db-2-other has not set max_parallel_workers, and has the default again too\n",
		"note: its read replicas db-2-replica, db-2-other have not set max_connections, and have the default again too\n",
		"note: its read replica db-2-gone could not be read: a read replica that has not set max_connections itself has the default again too\n"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
		}
	}
	// A flag the replicas do not take over says nothing of the kind.
	h.sqlOf("db-2").Settings.DatabaseFlags = append(h.sqlOf("db-2").Settings.DatabaseFlags, &sqladmin.DatabaseFlags{Name: "log_statement", Value: "ddl"})
	if err := h.runDry("sql", "flag", "remove", "db-2", "log_statement"); err != nil || h.report().Changes[0].Attrs["replicas_follow"] != "" || strings.Contains(h.stderr.String(), "has the default again too") {
		t.Errorf("a flag of its own taken off = %v %v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
	// Set to another value, the primary has one still: a replica whose
	// own value is not lower keeps it, the others get that of the primary.
	if err := h.runDry("sql", "flag", "set", "db-2", "max_parallel_workers=4"); err != nil || strings.Contains(h.stderr.String(), "of its own, and") {
		t.Errorf("another value on the primary = %v\n%s", err, h.stderr.String())
	}
	if a := h.report().Changes[0].Attrs; a["replicas_own_value"] != "db-2-replica" || a["replicas_values"] != "db-2-replica:9" || a["replicas_follow"] != "db-2-other" || a["replicas_unread"] != "db-2-gone" || a["replicas_locked"] != "" ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-other gets max_parallel_workers=4 from it too: it has not set the flag\n") ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-replica keeps max_parallel_workers=9 of its own, which is not lower\n") ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-gone could not be read: a read replica takes max_parallel_workers over from its primary when its own value is lower or not set\n") {
		t.Errorf("a lower value on the primary = %v\n%s", a, h.stderr.String())
	}
	if err := h.runDry("sql", "flag", "set", "db-2", "max_parallel_workers=12"); err != nil {
		t.Fatal(err)
	}
	// A replica whose own value is lower takes the change over too: the
	// note and the report have the value the change takes the place of,
	// as a set value of a replica is not overridden unseen.
	if a := h.report().Changes[0].Attrs; a["replicas_own_value"] != "" || a["replicas_values"] != "db-2-replica:9" || a["replicas_follow"] != "db-2-replica,db-2-other" ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-other gets max_parallel_workers=12 from it too: it has not set the flag\n") ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-replica gets max_parallel_workers=12 from it too: its own value of 9 is lower\n") {
		t.Errorf("a higher value on the primary = %v\n%s", a, h.stderr.String())
	}
	// Two that have not set it are named in one sentence.
	if err := h.runDry("sql", "flag", "set", "db-2", "max_connections=900"); err != nil ||
		!strings.Contains(h.stderr.String(), "note: its read replicas db-2-replica, db-2-other get max_connections=900 from it too: they have not set the flag\n") || h.report().Changes[0].Attrs["replicas_values"] != "" {
		t.Errorf("two replicas without a value = %v %v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
	// A value of its own of another such flag stays when the primary has
	// the default again, unless that is higher.
	h.gce.state().sqlInstances["proj/db-2-other"].Settings = &sqladmin.Settings{DatabaseFlags: []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "700"}}}
	if err := h.runDry("sql", "flag", "remove", "db-2", "max_connections"); err != nil {
		t.Fatal(err)
	}
	// What the replica has then is not known here: the report has it apart
	// from those that keep their value whatever the primary has.
	if a := h.report().Changes[0].Attrs; a["replicas_own_or_default"] != "db-2-other" || a["replicas_values"] != "db-2-other:700" || a["replicas_own_value"] != "" || a["replicas_follow"] != "db-2-replica" || a["replicas_locked"] != "" ||
		!strings.Contains(h.stderr.String(), "note: its read replica db-2-other keeps max_connections=700 of its own, unless the default db-2 has then is higher, which the replica takes over\n") {
		t.Errorf("a value of its own of max_connections = %v\n%s", a, h.stderr.String())
	}
	// What was said of the replicas was said of the values they had: they
	// are read again before the change is sent.
	sent = len(h.sqlSent())
	reads := 0
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2-other" {
			if reads++; reads == 2 {
				h.gce.state().sqlInstances["proj/db-2-other"].Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}}
			}
		}
		return nil
	}
	if err := h.run("sql", "flag", "set", "db-2", "max_connections=600", "--yes"); exitClass(err) != "general" || len(h.sqlSent()) != sent ||
		!strings.Contains(err.Error(), "db-2-other, a read replica of db-2, got another value of the database flag max_connections meanwhile, which is 450 now: nothing was changed; run the command again") {
		t.Errorf("a replica got another value = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// Another flag of the replica is none anything was said of.
	reads = 0
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2-other" {
			if reads++; reads == 2 {
				s := h.gce.state().sqlInstances["proj/db-2-other"].Settings
				s.DatabaseFlags = append(s.DatabaseFlags, &sqladmin.DatabaseFlags{Name: "log_statement", Value: "all"})
			}
		}
		return nil
	}
	if err := h.run("sql", "flag", "set", "db-2", "max_connections=600", "--yes"); err != nil || len(h.sqlSent()) != sent+1 {
		t.Errorf("another flag of a replica = %v, sent %q", err, h.sqlSent()[sent:])
	}
}

// A stopped instance restarts for no flag: the list to choose from does
// not say that it does.
func TestSQLFlagAsksStopped(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	offered := func() string {
		t.Helper()
		p := h.interactive("max_connections", "300")
		h.rt.Stdin = strings.NewReader("y\n")
		if err := h.run("sql", "flag", "set", "db-2"); err != nil {
			t.Fatal(err)
		}
		p.Done()
		h.sqlOf("db-2").Settings.DatabaseFlags = nil
		return prompttest.Labels(p.Asked[0].Options)
	}
	if l := offered(); !strings.Contains(l, "max_connections  default  restarts the instance") {
		t.Errorf("a running instance: %s", l)
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	if l := offered(); strings.Contains(l, "restarts the instance") || !strings.Contains(l, "max_connections  default") {
		t.Errorf("a stopped instance: %s", l)
	}
}

// TestSQLFlagBuffersOfTheManuals: a buffer that the manual of the database
// server counts in bytes takes a size, and is held against the memory of
// the instance as the ones people set most are.
func TestSQLFlagBuffersOfTheManuals(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	for _, c := range []struct{ instance, spec, to, warned string }{
		{"db-1", "bulk_insert_buffer_size=32MB", "33554432", ""},
		{"db-1", "thread_stack=1MB", "1048576", ""},
		{"db-1", "thread_stack=8GB", "8589934592", "warning: thread_stack=8589934592B (8GB) is more than the 7.5GB of memory of the instance"},
		{"db-1", "query_prealloc_size=10GB", "10737418240", "warning: query_prealloc_size=10737418240B (10GB) is more than the 7.5GB of memory of the instance"},
		{"db-1", "max_allowed_packet=1GB", "1073741824", ""},
		{"db-2", "wal_decode_buffer_size=512KB", "524288", ""},
	} {
		if err := h.runDry("sql", "flag", "set", c.instance, c.spec); err != nil {
			t.Fatalf("%s = %v", c.spec, err)
		}
		a := h.report().Changes[0].Attrs
		if out := h.stderr.String(); a["to"] != c.to || a["unit"] != "B" || (a["over_memory"] == "true") != (c.warned != "") || !strings.Contains(out, c.warned) ||
			c.warned == "" && strings.Contains(out, "of memory of the instance") {
			t.Errorf("%s: attrs %v\n%s", c.spec, a, out)
		}
	}
	// Each flag that is held against the memory counts in a size, but for
	// the two that count connections.
	for _, name := range sqlMemoryFlags {
		sized := false
		for _, version := range []string{"MYSQL_8_4", "POSTGRES_17", "SQLSERVER_2022_WEB"} {
			sized = sized || sqlFlagUnit(version, name).size != 0
		}
		if counts := name == "max_connections" || name == "user connections"; sized == counts {
			t.Errorf("%s: a size %v", name, sized)
		}
	}
}

// TestSQLSizeFlagsAreClassified: every flag that counts in a size is held
// against the memory of the instance, or has the reason why it is not. A
// new flag with a size as its unit gets one of the two here.
func TestSQLSizeFlagsAreClassified(t *testing.T) {
	const (
		disk      = "room on the disk"
		limit     = "a limit that stands for none when it is more than the memory"
		length    = "the most one value, one packet or one text may be long"
		threshold = "a size from which the server does something"
		small     = "its most is less than the least memory an instance has"
	)
	notMemory := map[string]string{
		// MySQL
		"innodb_autoextend_increment": disk, "innodb_log_file_size": disk, "innodb_redo_log_capacity": disk, "innodb_max_undo_log_size": disk,
		"innodb_online_alter_log_max_size": disk, "max_binlog_size": disk, "myisam_max_sort_file_size": disk, "temptable_max_mmap": disk,
		"connection_memory_limit": limit, "connection_memory_status_limit": limit, "global_connection_memory_limit": limit,
		"global_connection_memory_status_limit": limit, "max_binlog_cache_size": limit, "max_binlog_stmt_cache_size": limit,
		"myisam_mmap_size": limit, "parser_max_mem_size": limit,
		"max_allowed_packet": length, "group_concat_max_len": length,
		"connection_memory_chunk_size": small, "innodb_ft_cache_size": small, "innodb_sort_buffer_size": small, "innodb_log_write_ahead_size": small,
		"key_cache_block_size": small, "max_digest_length": small, "max_length_for_sort_data": small, "max_sort_length": small,
		"myisam_data_pointer_size": small, "net_buffer_length": small, "performance_schema_max_digest_length": small,
		"performance_schema_max_sql_text_length": small, "performance_schema_session_connect_attrs_size": small,
		"transaction_alloc_block_size": small, "transaction_prealloc_size": small,
		// PostgreSQL
		"max_wal_size": disk, "min_wal_size": disk, "max_slot_wal_keep_size": disk, "temp_file_limit": disk, "gin_pending_list_limit": disk,
		"plv8.memory_limit":        limit,
		"log_parameter_max_length": length, "log_parameter_max_length_on_error": length,
		"log_temp_files": threshold, "min_parallel_index_scan_size": threshold, "min_parallel_table_scan_size": threshold,
		"backend_flush_after": threshold, "bgwriter_flush_after": threshold, "checkpoint_flush_after": threshold, "wal_writer_flush_after": threshold,
		"max_stack_depth": small, "track_activity_query_size": small,
	}
	sized := map[string]bool{}
	for engine, units := range sqlFlagUnits {
		for name, unit := range units {
			if unit.size == 0 {
				continue
			}
			sized[name] = true
			held, reason := slices.Contains(sqlMemoryFlags, name), notMemory[name]
			if held == (reason != "") {
				t.Errorf("%s of %s counts in %s: held against the memory %v, left out because %q", name, engine, unit.word, held, reason)
			}
		}
	}
	for name := range notMemory {
		if !sized[name] {
			t.Errorf("%s has a reason and no size as its unit", name)
		}
	}
}

// What the brackets of a value pasted from the list of a read replica say
// of its primary is held against what the primary has now: a list that is
// out of date changes nothing, in a preview either.
func TestSQLFlagReplicaSaid(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "700"}}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2"})
	patched := func() bool {
		return slices.ContainsFunc(h.sqlSent(), func(s string) bool { return strings.HasPrefix(s, "PATCH") })
	}
	const stale = "max_connections=700 (its primary has 999): db-2, the primary of the read replica db-2-replica, has max_connections=700 now, not the 999 the brackets say: the value is from a list that is out of date; give it alone, 700, when it is still the one meant"
	for _, run := range []func(...string) error{h.runDry, func(args ...string) error { return h.run(append(args, "--yes")...) }} {
		err := run("sql", "flag", "set", "db-2-replica", "max_connections=700 (its primary has 999)")
		if exitClass(err) != "usage" || !strings.HasSuffix(err.Error(), stale) || patched() {
			t.Errorf("out of date = %v, patched %v", err, patched())
		}
	}
	// What the brackets say is so: the value is the one before them, however
	// the brackets are written.
	for _, spec := range []string{"max_connections=800 (its primary has 700)", "max_connections=800  ( Its primary has 700 ) "} {
		if err := h.runDry("sql", "flag", "set", "db-2-replica", spec); err != nil {
			t.Errorf("%s = %v", spec, err)
		} else if c := h.report().Changes; len(c) != 1 || c[0].Detail != "default (its primary has 700) -> 800; restarts the instance" {
			t.Errorf("%s: %+v", spec, c)
		}
	}
	// A value that is there already is no way around it: the list it is
	// from is as much out of date.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}}
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=450 (its primary has 500)"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "has max_connections=700 now, not the 500 the brackets say") {
		t.Errorf("unchanged and out of date = %v", err)
	}
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=450 (its primary has 700)"); err != nil || h.report().Changes[0].Action != platform.Unchanged {
		t.Errorf("unchanged = %v", err)
	}
	// On a terminal the value is asked again, and the next one is taken.
	p := h.interactive("max_connections", "800 (its primary has 999)", "800 (its primary has 700)")
	if err := h.run("sql", "flag", "set", "db-2-replica", "--yes"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if sent := h.sqlSent(); !strings.Contains(sent[len(sent)-1], `{"name":"max_connections","value":"800"}`) {
		t.Errorf("sent %q", sent)
	}
	// The primary has its default now: the brackets name a value it has
	// no longer.
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=900 (its primary has 700)")
	if exitClass(err) != "usage" || !strings.Contains(err.Error(), "db-2, the primary of the read replica db-2-replica, has its default of max_connections now, not the 700 the brackets say") {
		t.Errorf("default on the primary = %v", err)
	}
	// A primary that cannot be read leaves it to Cloud SQL, as it leaves
	// the least value.
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2" {
			return &fakeErr{code: 403, message: "forbidden"}
		}
		return nil
	}
	if err := h.runDry("sql", "flag", "set", "db-2-replica", "max_connections=900 (its primary has 700)"); err != nil {
		t.Errorf("unread primary = %v", err)
	}
}

// The row of a change has what the value of a flag that holds memory is
// held against, under the names the list has: over_memory and under_memory
// are true on the far side of those numbers and on no other.
func TestSQLFlagSetMemoryRange(t *testing.T) {
	h := flagHarness(t, app.Flags{})
	attrs := func(inst, spec string) (map[string]string, string) {
		t.Helper()
		if err := h.runDry("sql", "flag", "set", inst, spec); err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		return h.report().Changes[0].Attrs, h.stderr.String()
	}
	list := func(inst, name string) sqlFlagView {
		t.Helper()
		var rows []sqlFlagView
		if err := h.run("sql", "flag", "list", inst, name); err != nil {
			t.Fatal(err)
		}
		h.jsonOut(&rows)
		for _, v := range rows {
			if v.Name == name {
				return v
			}
		}
		t.Fatalf("no %s in the list of %s", name, inst)
		return sqlFlagView{}
	}
	num := func(n *int64) string {
		if n == nil {
			return ""
		}
		return strconv.FormatInt(*n, 10)
	}
	for _, c := range []struct{ inst, name string }{
		{"db-1", "innodb_buffer_pool_size"}, {"db-2", "shared_buffers"}, {"db-2", "effective_cache_size"}, {"db-2", "wal_buffers"},
		{"db-2", "work_mem"}, {"db-1", "query_prealloc_size"},
	} {
		v := list(c.inst, c.name)
		// The last value that is not warned of, and the first.
		last, first := v.MemoryWarnedAbove, v.MemoryWarnedBelow
		if last == nil {
			last = v.MemoryMaximum
		}
		if first == nil {
			first = v.MemoryMinimum
		}
		if last == nil {
			t.Errorf("%s: the list has no last value: %+v", c.name, v)
			continue
		}
		a, out := attrs(c.inst, c.name+"="+num(last))
		for key, want := range map[string]string{"memory_minimum": num(v.MemoryMinimum), "memory_maximum": num(v.MemoryMaximum), "memory_warned_below": num(v.MemoryWarnedBelow),
			"memory_warned_above": num(v.MemoryWarnedAbove), "memory_below": num(v.MemoryBelow)} {
			if a[key] != want {
				t.Errorf("%s: %s = %q, the list has %q", c.name, key, a[key], want)
			}
		}
		if a["over_memory"] != "" || strings.Contains(out, "warning: "+c.name) {
			t.Errorf("%s=%s, the last one: attrs %v\n%s", c.name, num(last), a, out)
		}
		// One more is warned of, where Cloud SQL takes it at all.
		if next := *last + 1; v.MemoryBelow == nil || next < *v.MemoryBelow {
			if a, out := attrs(c.inst, c.name+"="+strconv.FormatInt(next, 10)); a["over_memory"] != "true" || !strings.Contains(out, "warning: "+c.name) {
				t.Errorf("%s=%d, one more: attrs %v\n%s", c.name, next, a, out)
			}
		}
		if first == nil || *first == 0 {
			continue
		}
		if a, out := attrs(c.inst, c.name+"="+num(first)); a["under_memory"] != "" || strings.Contains(out, "warning: "+c.name) {
			t.Errorf("%s=%s, the first one: attrs %v\n%s", c.name, num(first), a, out)
		}
		if a, out := attrs(c.inst, c.name+"="+strconv.FormatInt(*first-1, 10)); a["under_memory"] != "true" || !strings.Contains(out, "warning: "+c.name) {
			t.Errorf("%s=%d, one less: attrs %v\n%s", c.name, *first-1, a, out)
		}
	}
	// A flag that holds no memory has none of it in its row.
	if a, _ := attrs("db-2", "max_connections=300"); a["memory_warned_above"] != "" || a["memory_below"] != "" {
		t.Errorf("max_connections: attrs %v", a)
	}
}

// A time and a size are reckoned exactly: what is too small for the unit is
// no 0, which stands for off or for no limit, and a number is not the one
// beside it. A time is taken as PostgreSQL writes one, too.
func TestSQLFlagAmountsExactly(t *testing.T) {
	pg := newSQLFlagDefs("POSTGRES_17", sqlFlagLists["POSTGRES_17"])
	mysql := newSQLFlagDefs("MYSQL_8_4", sqlFlagLists["MYSQL_8_4"])
	// Less than a nanosecond is not lost, at the start or after a whole
	// amount: the message names the numbers around the time.
	for value, want := range map[string]string{
		"0.1ns":            "the flag takes a whole number of milliseconds, which 0.1ns is not: 1ms; the flag takes 0 too, which as a rule is no amount but stands for off or for no limit",
		"0.0000000001s":    "which 0.0000000001s is not: 1ms; the flag takes 0 too",
		"1ns":              "which 1ns is not: 1ms; the flag takes 0 too",
		"1.0000000000001s": "which 1.0000000000001s is not: 1000ms or 1001ms",
	} {
		_, err := pg.setting("x", "idle_in_transaction_session_timeout", value, true, 0)
		if exitClass(err) != "usage" || !strings.Contains(err.Error(), want) {
			t.Errorf("idle_in_transaction_session_timeout=%s = %v; want %q", value, err, want)
		}
	}
	// So it is for a flag that counts in decimal numbers, with a unit that
	// is not its own. In its own unit the number is the value as written,
	// and nothing of it is lost.
	for _, value := range []string{"0.1ns", "0.0001us", "0.0000001ms"} {
		if f, err := mysql.setting("x", "long_query_time", value, true, 0); exitClass(err) != "usage" {
			t.Errorf("long_query_time=%s = %+v, %v", value, f, err)
		}
	}
	if f, err := mysql.setting("x", "long_query_time", "0.0000000001s", true, 0); err != nil || f.Value != "0.0000000001" {
		t.Errorf("long_query_time=0.0000000001s = %+v, %v", f, err)
	}
	// Minutes and days as PostgreSQL writes them, alone and with others.
	for value, want := range map[string]string{"5min": "300000", "2d": "172800000", "1h30min": "5400000", "1.5min": "90000", "1d12h": "129600000", "5m": "300000", ".5s": "500", "1.s": "1000", "250us": ""} {
		f, err := pg.setting("x", "idle_in_transaction_session_timeout", value, true, 0)
		if want == "" {
			if exitClass(err) != "usage" {
				t.Errorf("idle_in_transaction_session_timeout=%s = %+v, %v", value, f, err)
			}
			continue
		}
		if err != nil || f.Value != want {
			t.Errorf("idle_in_transaction_session_timeout=%s = %+v, %v; want %s", value, f, err, want)
		}
	}
	if f, err := mysql.setting("x", "wait_timeout", "1d", true, 0); err != nil || f.Value != "86400" {
		t.Errorf("wait_timeout=1d = %+v, %v", f, err)
	}
	if f, err := mysql.setting("x", "long_query_time", "1.5min", true, 0); err != nil || f.Value != "90" {
		t.Errorf("long_query_time=1.5min = %+v, %v", f, err)
	}
	// What the brackets of a value say may be written that way as well.
	if f, err := pg.setting("x", "idle_in_transaction_session_timeout", "300000ms (5min)", true, 0); err != nil || f.Value != "300000" {
		t.Errorf("brackets with min = %+v, %v", f, err)
	}
	// No time: a unit in another case, a number between two units, none.
	for _, value := range []string{"5MIN", "5 min", "min", "5mins", "1h 30m", "5m30", "1e3ms"} {
		if f, err := pg.setting("x", "idle_in_transaction_session_timeout", value, true, 0); exitClass(err) != "usage" {
			t.Errorf("idle_in_transaction_session_timeout=%q = %+v, %v", value, f, err)
		}
	}
	// A number of bytes beyond what a float holds is itself.
	for value, want := range map[string]string{"9007199254740993B": "9007199254740993", "9007199254740993": "9007199254740993", "8191.9999999999999KB": "8388607", "1.7GB": "1825361100"} {
		if f, err := mysql.setting("x", "query_prealloc_size", value, true, 0); err != nil || f.Value != want {
			t.Errorf("query_prealloc_size=%s = %+v, %v; want %s", value, f, err, want)
		}
	}
	// Less than a byte is none, however little.
	for _, value := range []string{"0.5B", "0.00000000000000000001GB"} {
		if f, err := mysql.setting("x", "query_prealloc_size", value, true, 0); exitClass(err) != "usage" {
			t.Errorf("query_prealloc_size=%s = %+v, %v", value, f, err)
		}
	}
}
