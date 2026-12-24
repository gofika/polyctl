package godaddy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/cli"
)

// Every message of the commands names the login with its account, once, and
// json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	e := newDeleteEnv(t)
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"1 domain via %", []string{"domain", "list"}},
		{"domain example.com via % (local inventory)", []string{"domain", "get", "example.com"}},
		{"nameservers of example.com set to ns1.example.net, ns2.example.net via %", []string{"domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net"}},
		{"transfer lock of example.com set to true via %", []string{"domain", "lock", "example.com"}},
		{"automatic renewal of example.com is off via %: it expires on 2030-01-02 unless you renew it", []string{"domain", "autorenew", "example.com", "off"}},
		{"zone example.com via %", []string{"dns", "list", "example.com"}},
		{"added new.example.com A -> 192.0.2.1 via %", []string{"dns", "add", "example.com", "new", "A", "192.0.2.1"}},
		{"set new.example.com A to 192.0.2.2, 192.0.2.3 via %", []string{"dns", "upsert", "example.com", "new", "A", "192.0.2.2", "192.0.2.3"}},
		{"dry run: would update record/new.example.com/A (set to 192.0.2.4) via %", []string{"dns", "upsert", "example.com", "new", "A", "192.0.2.4", "--dry-run"}},
		{"deleted www.example.com TXT hello via %", []string{"dns", "delete", "example.com", "www", "TXT"}},
	} {
		code, stdout, stderr := e.run(nil, "", append(append([]string{"godaddy"}, tc.args...), "-o", "json")...)
		line := strings.Replace(tc.line, "%", "godaddy/gd, account "+account(t, stdout), 1)
		if code != cli.ExitOK || !strings.Contains("\n"+stderr, "\n"+line+"\n") || strings.Count(stderr, "godaddy/gd") != 1 {
			t.Errorf("%v: exit %d, stderr %q, want the line %q", tc.args, code, stderr, line)
		}
	}
}

// account is the account of a result, of its target, or of its rows.
func account(t *testing.T, stdout string) string {
	t.Helper()
	type held struct {
		Account string
		Target  struct{ Account string }
	}
	var rows []held
	if !strings.HasPrefix(stdout, "[") {
		stdout = "[" + stdout + "]"
	}
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil || len(rows) == 0 {
		t.Fatalf("%v: %s", err, stdout)
	}
	a := rows[0].Account + rows[0].Target.Account
	if !strings.HasPrefix(a, "token ") {
		t.Errorf("no account in %s", stdout)
	}
	return a
}
