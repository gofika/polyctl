package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// A query about something that is not there prints an empty answer in the
// shape of a full one, says so in a note, and exits 0.
func TestQueriesThatFindNothing(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	for _, tc := range []struct {
		args       []string
		json, note string
	}{
		{[]string{"dns", "list", "nothere.org"}, "{\n  \"target\": null,\n  \"cached\": false,\n  \"records\": []\n}\n", `"nothere.org"`},
		{[]string{"domain", "which", "nothere.org"}, "[]\n", `"nothere.org"`},
		{[]string{"domain", "info", "nothere.org"}, "null\n", `"nothere.org"`},
		{[]string{"domain", "ns", "get", "nothere.org"}, "null\n", `"nothere.org"`},
		{[]string{"cert", "get", "nothere.org"}, "null\n", "no certificate of nothere.org"},
	} {
		code, stdout, stderr := mainRun(cfgPath, append(tc.args, "-o", "json")...)
		if code != ExitOK || stdout != tc.json || !strings.Contains(stderr, tc.note) || strings.Contains(stderr, "error:") {
			t.Errorf("%v -o json: exit %d, stdout %q, stderr %q", tc.args, code, stdout, stderr)
		}
		code, stdout, stderr = mainRun(cfgPath, tc.args...)
		if code != ExitOK || stdout != "" || !strings.Contains(stderr, tc.note) || strings.Contains(stderr, "error:") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, stdout, stderr)
		}
	}
}

// What is wrong with the query itself, and an account nobody could look
// into, are errors, and so is a write to something that is not there.
func TestQueriesThatFail(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	for _, args := range [][]string{
		{"dns", "list", "example.com", "--profile", "nope"},
		{"domain", "which", "example.com", "--profile", "nope"},
		{"domain", "info", "example.com", "--profile", "nope"},
		{"find", "192.0.2.1", "--profile", "nope"},
		{"dns", "list", "example.com", "--platform", "aws"},    // no account there
		{"cert", "get", "nothere.org", "--print", "fullchain"}, // the answer goes to another program
		{"dns", "delete", "nothere.org", "www", "--yes"},
		{"dns", "add", "nothere.org", "www", "A", "192.0.2.1"},
		{"domain", "ns", "set", "nothere.org", "ns1.example.net", "ns2.example.net"},
	} {
		code, stdout, stderr := mainRun(cfgPath, args...)
		if code != ExitNotFound || stdout != "" || !strings.Contains(stderr, "error: ") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	// No account is selected.
	if code, _, stderr := mainRun(cfgPath, "find", "192.0.2.1", "--platform", "godaddy"); code != ExitNotFound || !strings.Contains(stderr, "error: not found: no account selected by --profile / --platform can hold what find searches: instances, ") {
		t.Errorf("find without an account: exit %d, %q", code, stderr)
	}
	// An account that cannot be asked may hold the domain.
	refused := errors.New("connection refused")
	client("a").syncErrs = map[platform.ResourceType]error{platform.ResZone: refused, platform.ResDomain: refused}
	for _, args := range [][]string{{"dns", "list", "nothere.org", "--refresh"}, {"domain", "which", "nothere.org", "--refresh"}, {"domain", "info", "nothere.org", "--refresh"}} {
		if code, stdout, stderr := mainRun(cfgPath, args...); code != ExitError || stdout != "" || !strings.Contains(stderr, "error: ") {
			t.Errorf("%v while a cannot be asked: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	// Never synced: nobody has looked yet.
	_, cfgPath = setup(t, true)
	for _, args := range [][]string{{"dns", "list", "example.com", "--offline"}, {"domain", "which", "example.com", "--offline"}} {
		if code, _, stderr := mainRun(cfgPath, args...); code != ExitNotFound || !strings.Contains(stderr, "error: ") {
			t.Errorf("never synced, %v: exit %d, %q", args, code, stderr)
		}
	}
}

// The queries whose output is a bare value for another program exist, and
// keep their not found an error.
func TestRawQueries(t *testing.T) {
	cmds := visibleCommands(NewRoot(app.New(app.Flags{}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})))
	for path := range rawQueries {
		c := cmds[path]
		if c == nil || c.RunE == nil {
			t.Errorf("rawQueries names %q, which is no command", path)
		} else if _, ok := queryVerbs[c.Name()]; !ok {
			t.Errorf("rawQueries names %q, whose verb is not one of queryVerbs", path)
		} else if !strings.Contains(c.Long, "exit code 4") {
			t.Errorf("the help of %q does not say that nothing found is exit code 4", path)
		}
	}
	verbs := map[string]bool{}
	for _, c := range cmds {
		verbs[c.Name()] = true
	}
	for verb := range queryVerbs {
		if !verbs[verb] {
			t.Errorf("queryVerbs names %q, which no command has", verb)
		}
	}
}

func TestNoneExitCode(t *testing.T) {
	err := &app.None{Err: platform.ErrNotFound}
	if ExitCodeFor(err) != ExitOK || !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("None: exit %d, %v", ExitCodeFor(err), err)
	}
	// One of several failures does not turn the others into an answer.
	if code := ExitCodeFor(platform.Unanswered(platform.ErrNotFound)); code != ExitNotFound {
		t.Errorf("unanswered: exit %d", code)
	}
}
