package gcp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
)

const newPassword = "correct horse battery"

// userHarness is sqlHarness with users: root of db-1 (MySQL), app of it for
// two hosts, one with an IAM account, and postgres of db-2.
func userHarness(t *testing.T, flags app.Flags) (*gcpHarness, string) {
	t.Helper()
	h := sqlHarness(t, flags)
	m := h.gce.state()
	m.sqlUsers["proj/db-1"] = []*sqladmin.User{{Name: "root", Host: "%"}, {Name: "app", Host: "%"}, {Name: "app", Host: "10.0.0.%"}, {Name: "alice", Host: "%", Type: "CLOUD_IAM_USER"}}
	m.sqlUsers["proj/db-2"] = []*sqladmin.User{{Name: "postgres", Type: "BUILT_IN"}}
	file := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(file, []byte(newPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, file
}

// userPasswords are the users of an instance with the password each got.
func (h *gcpHarness) userPasswords(instance string) (out []string) {
	for _, u := range h.gce.state().sqlUsers["proj/"+instance] {
		if u.Password != "" {
			out = append(out, sqlUserLabel(u.Name, u.Host)+"="+u.Password)
		}
	}
	return out
}

// quiet checks that neither the password nor a user nobody named shows.
func (h *gcpHarness) quiet(what string) {
	h.t.Helper()
	for _, out := range []string{h.stdout.String(), h.stderr.String()} {
		if strings.Contains(out, "horse") || strings.Contains(out, "alice") {
			h.t.Errorf("%s shows what it must not: %s", what, out)
		}
	}
}

func TestSQLUserCreate(t *testing.T) {
	h, file := userHarness(t, app.Flags{})
	for _, c := range []struct {
		args        []string
		class, want string
	}{
		{[]string{"db-1", "app"}, "usage", "db-1 (gcp/lab, project proj, region us-central1) has a user app@% already; `polyctl gcp sql user set-password db-1 app`"},
		{[]string{"db-1", "shop@10.0.0.%"}, "usage", "pass the user as shop and the host with --host '10.0.0.%'"},
		{[]string{"db-1", strings.Repeat("a", 33)}, "usage", "at most 32 characters"},
		{[]string{"db-2", "shop", "--host", "%"}, "usage", "--host goes with a MySQL user only"},
	} {
		if err := h.run(append([]string{"sql", "user", "create", "--password-file", file, "--yes"}, c.args...)...); exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q = %v", c.args, err)
		}
	}
	if err := h.run("sql", "user", "create", "db-1", "shop", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "pass --password-file <path>") {
		t.Errorf("without a password = %v", err)
	}
	if err := h.run("sql", "user", "create", "db-1", "shop", "--password-file", file); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without --yes = %v", err)
	}
	// A dry run needs no password.
	if err := h.runDry("sql", "user", "create", "db-1", "shop"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-user/db-1/shop@% would_create with a password"}) || len(h.sqlSent()) != 0 {
		t.Errorf("dry run = %q, sent %q", got, h.sqlSent())
	}
	if err := h.run("sql", "user", "create", "db-1", "shop", "--password-file", file, "--yes"); err != nil {
		t.Fatal(err)
	}
	h.quiet("create")
	h.rt.Stdin = strings.NewReader(newPassword + "\n")
	if err := h.run("sql", "user", "create", "db-2", "shop", "--password-stdin", "--yes"); err != nil {
		t.Fatal(err)
	}
	h.quiet("create from stdin")
	if got := h.sqlSent(); !slices.Equal(got, []string{
		`POST instances/db-1/users {"host":"%","name":"shop","password":"` + newPassword + `"}`,
		`POST instances/db-2/users {"name":"shop","password":"` + newPassword + `"}`,
	}) {
		t.Errorf("sent = %q", got)
	}
	// The same name for another host is another user.
	if err := h.run("sql", "user", "create", "db-1", "app", "--host", "10.0.1.%", "--password-file", file, "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "has a user app for another host already: app@10.0.1.% is a user of its own") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

func TestSQLUserSetPassword(t *testing.T) {
	h, file := userHarness(t, app.Flags{})
	set := func(args ...string) error {
		return h.run(append([]string{"sql", "user", "set-password", "--password-file", file, "--yes"}, args...)...)
	}
	// The API would create the user.
	if err := set("db-1", "shop"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), "`polyctl gcp sql user create db-1 shop` creates it") {
		t.Errorf("unknown = %v", err)
	}
	if err := set("db-1", "app"); exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "pass --host <host>") {
		t.Errorf("two hosts = %v (%s)", err, exitClass(err))
	}
	if err := set("db-1", "app", "--host", "localhost"); exitClass(err) != "notfound" {
		t.Errorf("unknown host = %v", err)
	}
	if err := set("db-1", "alice"); exitClass(err) != "general" || !strings.Contains(err.Error(), "has no password: it is of the type CLOUD_IAM_USER") {
		t.Errorf("IAM = %v", err)
	}
	if len(h.sqlSent()) != 0 {
		t.Fatalf("sent = %q", h.sqlSent())
	}
	for _, args := range [][]string{{"db-1", "root"}, {"db-1", "app", "--host", "10.0.0.%"}, {"db-2", "postgres"}} {
		if err := set(args...); err != nil {
			t.Fatalf("%q = %v", args, err)
		}
		h.quiet("set-password")
	}
	if got := append(h.userPasswords("db-1"), h.userPasswords("db-2")...); !slices.Equal(got, []string{"root@%=" + newPassword, "app@10.0.0.%=" + newPassword, "postgres=" + newPassword}) {
		t.Errorf("passwords = %q", got)
	}
	if n := len(h.gce.state().sqlUsers["proj/db-1"]); n != 4 {
		t.Errorf("db-1 has %d users", n)
	}
	h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
	if err := set("db-1", "root"); err == nil || !strings.Contains(err.Error(), "polyctl gcp sql instance start db-1") {
		t.Errorf("stopped = %v", err)
	}
}

// The password stays out of the messages when Google Cloud quotes the
// request it refuses or the operation it failed, and out of the log of its
// client library, which an environment variable switches on.
func TestSQLPasswordStaysOut(t *testing.T) {
	t.Setenv("GOOGLE_SDK_GO_LOGGING_LEVEL", "debug")
	log, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	old := os.Stderr
	os.Stderr = log
	defer func() { os.Stderr = old }()

	h, file := createHarness(t, app.Flags{})
	m := h.gce.state()
	m.sqlUsers["proj/db-1"] = []*sqladmin.User{{Name: "root", Host: "%"}}
	commands := [][]string{
		{"sql", "user", "create", "db-1", "shop", "--password-file", file, "--yes"},
		{"sql", "user", "set-password", "db-1", "root", "--password-file", file, "--yes"},
		{"sql", "instance", "create", "db-3", "--database-version", "MYSQL_8_4", "--tier", "2H8G", "--region", "us-central1", "--root-password-file", file, "--yes"},
	}
	for _, args := range commands {
		m.refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" {
				return nil
			}
			return &fakeErr{403, "forbidden", "refused: " + r.body}
		}
		err := h.run(args...)
		if exitClass(err) != "auth" || !strings.Contains(err.Error(), `assword":"********"`) || strings.Contains(err.Error(), "horse") {
			t.Errorf("%q refused = %s %v", args[1:3], exitClass(err), err)
		}
		h.quiet(args[2] + " refused")
		m.refuse, m.opError = nil, "the password "+newPassword+" is too weak"
		if err := h.run(args...); err == nil || !strings.Contains(err.Error(), "the password ******** is too weak") {
			t.Errorf("%q failed = %v", args[1:3], err)
		}
		h.quiet(args[2] + " failed")
	}
	if data, err := os.ReadFile(log.Name()); err != nil || len(data) != 0 {
		t.Errorf("the client library logs: %.300s (%v)", data, err)
	}
}

// On a terminal the name is asked for (users are not listed), the password
// is typed twice, and the change confirmed.
func TestSQLUserAsks(t *testing.T) {
	h, _ := userHarness(t, app.Flags{})
	p := h.interactive("shop")
	h.rt.Stdin = strings.NewReader(newPassword + "\n" + newPassword + "\ny\n")
	if err := h.run("sql", "user", "create", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	h.quiet("a terminal")
	if out := h.stderr.String(); !strings.Contains(out, "Password of the user again") || !strings.Contains(out, "Create user shop@% in Cloud SQL instance db-1 (") {
		t.Errorf("stderr: %s", out)
	}
	if got := h.userPasswords("db-1"); !slices.Equal(got, []string{"shop@%=" + newPassword}) {
		t.Errorf("passwords = %q", got)
	}
}
