package namecom_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/cli"
	"github.com/gofika/polyctl/internal/providers/namecom"
)

// Every message of the commands names the login with its account, once, and
// json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	// The login of the test environment.
	const account = namecom.TestUser + "-test"
	const where = "via namecom/nc, account " + account
	e := newRecordEnv(t)
	id := e.f.Add("example.com", "www", "A", "192.0.2.1")
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"1 domain " + where, []string{"domain", "list"}},
		{"domain example.com " + where + " (local inventory, synced just now)", []string{"domain", "get", "example.com"}},
		{"domain example.com " + where + " (local inventory, synced just now)", []string{"domain", "ns", "get", "example.com"}},
		{"nameservers of example.com set to ns1.example.net " + where, []string{"domain", "ns", "set", "example.com", "ns1.example.net"}},
		{"transfer lock of example.com set to false " + where, []string{"domain", "unlock", "example.com"}},
		{"automatic renewal of example.com is off " + where + ": it expires on 2030-01-02 unless you renew it", []string{"domain", "autorenew", "example.com", "off"}},
		{"zone example.com " + where, []string{"dns", "list", "example.com"}},
		{"dry run: would update 1 " + where, []string{"dns", "update", "example.com", "www", "--value", "192.0.2.2", "--dry-run"}},
		{"updated www.example.com A (id " + id + "): value 192.0.2.1 -> 192.0.2.2, ttl 300 -> 600 " + where, []string{"dns", "update", "example.com", "www", "--value", "192.0.2.2", "--ttl", "600"}},
		{"deleted www.example.com A 192.0.2.2 " + where, []string{"dns", "delete", "example.com", "www"}},
	} {
		code, stdout, stderr := e.run(nil, append(append([]string{"namecom"}, tc.args...), "-o", "json")...)
		if code != cli.ExitOK || !strings.Contains("\n"+stderr, "\n"+tc.line+"\n") || strings.Count(stderr, "namecom/nc") != 1 {
			t.Errorf("%v: exit %d, stderr %q, want the line %q", tc.args, code, stderr, tc.line)
		}
		type held struct {
			Account string
			Target  struct{ Account string }
		}
		rows := []held{{}}
		var err error
		if strings.HasPrefix(stdout, "[") {
			err = json.Unmarshal([]byte(stdout), &rows)
		} else {
			err = json.Unmarshal([]byte(stdout), &rows[0])
		}
		if err != nil || len(rows) != 1 || rows[0].Account+rows[0].Target.Account != account {
			t.Errorf("%v: no account in %s (%v)", tc.args, stdout, err)
		}
	}
	if code, _, stderr := e.run(nil, "namecom", "domain", "get", "other.example", "--offline"); code != cli.ExitOK || strings.Contains(stderr, "error:") || !strings.Contains(stderr, "inventory of namecom/nc, account "+account) {
		t.Errorf("a domain not stored: exit %d, %s", code, stderr)
	}
}

// A domain whose nameservers were pointed elsewhere has no zone to route to
// any more: dns list says so, and which command still reads its records.
func TestDNSListOfADomainServedElsewhere(t *testing.T) {
	e := newRecordEnv(t)
	if code, _, stderr := e.run(nil, "domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net"); code != cli.ExitOK {
		t.Fatalf("ns set: exit %d, %s", code, stderr)
	}
	_, _, stderr := e.run(nil, "dns", "list", "example.com")
	for _, want := range []string{"example.com is registered at namecom/nc", "`polyctl domain ns get example.com` shows who serves it",
		"`polyctl namecom dns list example.com` shows the records namecom keeps of it, which are not in use"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q lacks %q", stderr, want)
		}
	}
}
