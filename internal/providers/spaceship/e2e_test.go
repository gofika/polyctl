package spaceship_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/cli"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
	"github.com/gofika/polyctl/internal/providers/spaceship"
)

type env struct {
	t   *testing.T
	dir string
	f   *spaceship.Fake
}

// newEnv logs a profile in to a fake Spaceship API that holds example.com.
func newEnv(t *testing.T) *env {
	t.Helper()
	dir := inventorytest.TempDir(t)
	t.Setenv(config.EnvConfigDir, dir)
	t.Setenv("POLYCTL_CREDENTIAL_STORE", "file")
	t.Setenv("POLYCTL_INVENTORY_DB", "")
	t.Setenv("POLYCTL_OUTPUT", "")
	t.Setenv(app.EnvNonInteractive, "")
	e := &env{t: t, dir: dir, f: spaceship.NewFake(t, "example.com")}
	code, _, stderr := e.run(nil, spaceship.TestSecret+"\n", "auth", "login", "spaceship", "--profile", "sp", "--set", "api_key="+spaceship.TestKey, "--set", "api_secret=-", "--set", "base_url="+e.f.URL)
	if code != cli.ExitOK {
		t.Fatalf("login: exit %d, %s", code, stderr)
	}
	if strings.Contains(stderr, spaceship.TestSecret) || strings.Contains(stderr, spaceship.TestKey) {
		t.Errorf("the login shows the credentials: %s", stderr)
	}
	e.f.Forget()
	return e
}

// run executes the command line. A picker makes the run interactive (as a
// terminal would); the confirmation reads its answer from stdin.
func (e *env) run(p *prompttest.Picker, stdin string, args ...string) (int, string, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	rt := app.New(app.Flags{}, strings.NewReader(stdin), &out, &errb)
	if p != nil {
		rt.Picker = p
	}
	root := cli.NewRoot(rt)
	root.SetArgs(append([]string{"--config-dir", e.dir}, args...))
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	_ = rt.Close()
	return cli.Report(&errb, err), out.String(), errb.String()
}

// ok runs a command line that has to succeed and returns its output.
func (e *env) ok(args ...string) (stdout, stderr string) {
	e.t.Helper()
	code, stdout, stderr := e.run(nil, "", args...)
	if code != cli.ExitOK {
		e.t.Fatalf("%v: exit %d, %s", args, code, stderr)
	}
	return stdout, stderr
}

// Records as the API gives them. The last one belongs to a URL redirect,
// which only the website changes.
const (
	www1     = `{"type":"A","name":"www","address":"203.0.113.1","ttl":600}`
	www2     = `{"type":"A","name":"www","address":"203.0.113.2","ttl":600}`
	text     = `{"type":"TXT","name":"www","value":"hello","ttl":600}`
	redirect = `{"type":"A","name":"go","address":"198.51.100.1","ttl":1800,"group":{"type":"product"}}`

	isRedirect   = "A go address=198.51.100.1 1800"
	redirectID   = "example.com|A|go|198.51.100.1|group=product"
	productMatch = "go.example.com A 198.51.100.1 is a record of a Spaceship product (such as a URL redirect)"
)

// Every message of the commands names the login with its account, once, and
// json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	e := newEnv(t)
	e.f.SetRecords("example.com", text)
	for _, tc := range []struct {
		line string
		args string
	}{
		{"1 domain via %", "domain list"},
		{"domain example.com via % (local inventory, synced just now)", "domain get example.com"},
		{"nameservers of example.com changed from launch1.spaceship.net, launch2.spaceship.net to ns1.example.net, ns2.example.net via %", "domain ns set example.com ns1.example.net ns2.example.net"},
		{"transfer lock of example.com set to false via %", "domain unlock example.com"},
		{"automatic renewal of example.com is on via %: it is renewed before it expires on 2030-01-02, and the account is charged", "domain autorenew example.com on"},
		{"zone example.com via %", "dns list example.com"},
		{"added new.example.com A -> 192.0.2.1 via %", "dns add example.com new A 192.0.2.1"},
		{"set new.example.com A to 192.0.2.2, 192.0.2.3 via %", "dns upsert example.com new A 192.0.2.2 192.0.2.3"},
		{"dry run: would update 1 via %", "dns upsert example.com new A 192.0.2.4 --dry-run"},
		{"deleted www.example.com TXT hello via %", "dns delete example.com www TXT"},
	} {
		stdout, stderr := e.ok(append(append([]string{"spaceship"}, strings.Fields(tc.args)...), "-o", "json")...)
		line := strings.Replace(tc.line, "%", "spaceship/sp, account key abc123", 1)
		if !strings.Contains("\n"+stderr, "\n"+line+"\n") || strings.Count(stderr, "spaceship/sp") != 1 {
			t.Errorf("%s: stderr %q, want the line %q", tc.args, stderr, line)
		}
		if !strings.Contains(stdout, `"account": "key abc123"`) {
			t.Errorf("%s: no account in %s", tc.args, stdout)
		}
	}
}

// Every type Spaceship writes reaches its API, in the fields it has there;
// every other type, and a value or a name Spaceship does not take, is refused
// before any request.
func TestDNSAddEveryType(t *testing.T) {
	e := newEnv(t)
	names := map[string]string{"SRV": "_sip._tcp.www", "TLSA": "_443._tcp.www"}
	types := platform.WritableRecordTypes(platform.Spaceship)
	for _, typ := range platform.KnownRecordTypes {
		info, _ := platform.RecordType(typ)
		name := "www"
		if n := names[typ]; n != "" {
			name = n
		}
		e.f.SetRecords("example.com")
		e.f.Forget()
		code, _, stderr := e.run(nil, "", "spaceship", "dns", "add", "example.com", name, typ, info.Example)
		if !slices.Contains(types, typ) {
			if code != cli.ExitNotSupported || !strings.Contains(stderr, "spaceship cannot write "+typ+" records (it writes A AAAA CNAME ALIAS MX NS TXT SRV CAA PTR HTTPS SVCB TLSA)") || e.f.Calls() != 0 {
				t.Errorf("%s: exit %d, %s, %d requests", typ, code, stderr, e.f.Calls())
			}
			continue
		}
		if code != cli.ExitOK || !strings.HasPrefix(e.f.Records("example.com"), typ+" www ") || !strings.HasSuffix(e.f.Records("example.com"), " 3600") {
			t.Errorf("%s %q: exit %d, %s, records %q", typ, info.Example, code, stderr, e.f.Records("example.com"))
			continue
		}
		// It is listed as it was given, and found by its value.
		stdout, _ := e.ok("spaceship", "dns", "list", "example.com", "-o", "json")
		var list struct{ Records []platform.Record }
		if err := json.Unmarshal([]byte(stdout), &list); err != nil || len(list.Records) != 1 || list.Records[0].Name != name+".example.com" {
			t.Errorf("%s: listed as %s", typ, stdout)
			continue
		}
		e.ok("spaceship", "dns", "delete", "example.com", name, typ, info.Example)
		if got := e.f.Records("example.com"); got != "" {
			t.Errorf("%s: left %s", typ, got)
		}
	}
	e.f.Forget()
	for _, args := range []string{
		"add example.com www MX mail.example.com",
		"add example.com www SRV|10 5 5060 sip.example.com",
		"add example.com _sip._tcp SRV|10 5 0 sip.example.com",
		"add example.com _x._tcp TLSA|3 1 1 aa",
		"add example.com @ NS ns1.example.net",
		"add example.com @ ALIAS target.example.net",
		"add example.com www CAA|0 contactemail \"a@example.com\"",
		"add example.com www AAAA ::ffff:203.0.113.1",
		"add example.com www A 203.0.113.1 --ttl 30",
		"upsert example.com www A 203.0.113.1 --ttl 86400",
		"upsert example.com www A 203.0.113.1 nope",
	} {
		head, value, _ := strings.Cut(args, "|")
		line := append([]string{"spaceship", "dns"}, strings.Fields(head)...)
		if value != "" {
			line = append(line, value)
		}
		if code, _, stderr := e.run(nil, "", line...); code != cli.ExitUsage || len(e.f.Writes()) != 0 {
			t.Errorf("%s: exit %d, %s, sent %v", args, code, stderr, e.f.Writes())
		}
	}
}

// The messages show an MX record with its priority, as the tables do.
func TestMXMessagesShowThePriority(t *testing.T) {
	e := newEnv(t)
	for _, tree := range [][]string{{"dns"}, {"spaceship", "dns"}} {
		word := map[int]string{1: "created", 2: "added"}[len(tree)]
		if _, stderr := e.ok(append(tree, "add", "example.com", "@", "MX", "10 mail.example.com")...); !strings.Contains(stderr, word+" example.com MX -> 10 mail.example.com ") {
			t.Errorf("%v add: %s", tree, stderr)
		}
		if _, stderr := e.ok(append(tree, "delete", "example.com", "@", "MX", "--yes")...); !strings.Contains(stderr, "deleted example.com MX 10 mail.example.com ") {
			t.Errorf("%v delete: %s", tree, stderr)
		}
	}
}

// dns upsert makes the records of a name and type the values given: what is
// there already stays, with its TTL.
func TestDNSUpsert(t *testing.T) {
	e := newEnv(t)
	e.f.SetRecords("example.com", www1, www2, text, redirect)
	stdout, stderr := e.ok("spaceship", "dns", "upsert", "example.com", "www", "A", "203.0.113.2", "203.0.113.3")
	if got := e.f.Records("example.com"); got != isRedirect+"\nA www address=203.0.113.2 600\nA www address=203.0.113.3 3600\nTXT www value=hello 600" {
		t.Errorf("records:\n%s", got)
	}
	if !strings.Contains(stdout, "203.0.113.2") || !strings.Contains(stdout, "600") || !strings.Contains(stdout, "3600") {
		t.Errorf("stdout:\n%s", stdout)
	}
	// The command that sets the former values again. One upsert gives the
	// set one TTL, so for values that had two there is none; nor is there
	// for a set it creates.
	if !strings.Contains(stderr, "to go back: polyctl spaceship dns upsert example.com www A 203.0.113.1 203.0.113.2 --ttl 600 --profile ") {
		t.Errorf("the way back: %s", stderr)
	}
	// The inventory is up to date.
	if stdout, _ := e.ok("spaceship", "dns", "list", "example.com", "--offline"); strings.Contains(stdout, "203.0.113.1 ") || !strings.Contains(stdout, "203.0.113.3") {
		t.Errorf("inventory:\n%s", stdout)
	}
	for _, args := range [][]string{{"www", "A", "203.0.113.4"}, {"note", "TXT", "two words"}} {
		if _, stderr := e.ok(append([]string{"spaceship", "dns", "upsert", "example.com"}, args...)...); strings.Contains(stderr, "to go back") {
			t.Errorf("%v: %s", args, stderr)
		}
	}
	e.f.Forget()
	code, _, stderr := e.run(nil, "", "spaceship", "dns", "upsert", "example.com", "go", "A", "203.0.113.9")
	if code != cli.ExitNotSupported || !strings.Contains(stderr, productMatch+", which the DNS API does not change: change or remove it on spaceship.com where it was set up") || len(e.f.Writes()) != 0 {
		t.Errorf("a record of a product: exit %d, %s, sent %v", code, stderr, e.f.Writes())
	}
}

// dns delete confirms several records, takes one by its id in any spelling,
// and refuses a record of a product before it promises or asks anything.
func TestDNSDelete(t *testing.T) {
	e := newEnv(t)
	reset := func() {
		e.f.SetRecords("example.com", www1, www2, text, redirect)
		e.f.Forget()
	}
	reset()
	if code, _, stderr := e.run(nil, "", "spaceship", "dns", "delete", "example.com", "www", "A"); code != cli.ExitUsage || !strings.Contains(stderr, "pass --yes to proceed (would delete 2 records in zone example.com)") || len(e.f.Writes()) != 0 {
		t.Errorf("two records in a script: exit %d, %s", code, stderr)
	}
	if code, _, stderr := e.run(prompttest.New(t), "n\n", "spaceship", "dns", "delete", "example.com", "www", "A"); code != cli.ExitOK || !strings.Contains(stderr, "delete 2 records in zone example.com (y/N)") || len(e.f.Writes()) != 0 {
		t.Errorf("no: exit %d, %s", code, stderr)
	}
	e.ok("spaceship", "dns", "delete", "example.com", "www", "A", "--yes")
	if got := e.f.Records("example.com"); got != isRedirect+"\nTXT www value=hello 600" {
		t.Errorf("records:\n%s", got)
	}

	reset()
	e.ok("spaceship", "dns", "delete", "example.com", "--id", "EXAMPLE.COM|a|www|203.0.113.1")
	if got := e.f.Records("example.com"); strings.Contains(got, "203.0.113.1 ") || !strings.Contains(got, "203.0.113.2 ") {
		t.Errorf("--id left\n%s", got)
	}

	// A record of a product is refused in every way to name it, in a dry run
	// as well, and beside others.
	const refusal = "not supported by this platform: " + productMatch + ", which cannot be deleted through the DNS API: remove it on spaceship where it was set up"
	e.f.SetRecords("example.com", www1, redirect, `{"type":"A","name":"go","address":"203.0.113.5","ttl":600}`)
	e.f.Forget()
	for _, args := range [][]string{
		{"spaceship", "dns", "delete", "example.com", "--id", redirectID},
		{"spaceship", "dns", "delete", "example.com", "go", "A", "198.51.100.1"},
		{"spaceship", "dns", "delete", "example.com", "go", "--dry-run"},
		{"spaceship", "dns", "delete", "example.com", "go", "--yes"},
		{"dns", "delete", "example.com", "go", "A", "--yes", "--refresh"},
		{"dns", "delete", "example.com", "--id", redirectID, "--dry-run"},
	} {
		code, stdout, stderr := e.run(nil, "", args...)
		if code != cli.ExitNotSupported || !strings.Contains(stderr, refusal) || !strings.Contains(stderr, "(nothing was deleted)") || strings.Contains(stdout+stderr, "would delete") || len(e.f.Writes()) != 0 {
			t.Errorf("%v: exit %d, %s%s, sent %v", args, code, stdout, stderr, e.f.Writes())
		}
	}
	// Your record of that name can be deleted alone, and the message above
	// says how.
	if _, _, stderr := e.run(nil, "", "spaceship", "dns", "delete", "example.com", "go", "--yes"); !strings.Contains(stderr, "to delete one of the others, give its <value> after the <type>, or its id with --id <id>") {
		t.Errorf("no hint for the others: %s", stderr)
	}
	e.ok("spaceship", "dns", "delete", "example.com", "go", "A", "203.0.113.5")

	// A list to tick does not offer it.
	p := prompttest.New(t, []string{"example.com|A|www|203.0.113.1"})
	if code, _, stderr := e.run(p, "", "spaceship", "dns", "delete", "example.com"); code != cli.ExitOK || e.f.Records("example.com") != isRedirect {
		t.Errorf("ticked: exit %d, %s, records\n%s", code, stderr, e.f.Records("example.com"))
	}
	p.Done()
	if a := p.Find("Delete which records of example.com?"); a == nil || len(a.Options) != 1 {
		t.Errorf("offered %+v", a)
	}
}

// The neutral commands find the domain at Spaceship and work there.
func TestNeutralDNS(t *testing.T) {
	e := newEnv(t)
	e.f.SetRecords("example.com", www1, redirect)
	e.ok("dns", "add", "example.com", "www", "A", "203.0.113.2")
	e.ok("dns", "ensure", "example.com", "api", "A", "203.0.113.7", "--ttl", "300")
	e.ok("dns", "ensure", "example.com", "api", "A", "203.0.113.8")
	want := "A api address=203.0.113.8 300\n" + isRedirect + "\nA www address=203.0.113.1 600\nA www address=203.0.113.2 3600"
	if got := e.f.Records("example.com"); got != want {
		t.Errorf("records:\n%s\nwant\n%s", got, want)
	}
	// What is as it should be is written no more.
	e.f.Forget()
	if stdout, _ := e.ok("dns", "ensure", "example.com", "api", "A", "203.0.113.8"); len(e.f.Writes()) != 0 || !strings.Contains(stdout, "unchanged") {
		t.Errorf("ensure again: %s, sent %v", stdout, e.f.Writes())
	}
	// A record of a product is left alone, whether it would change, be
	// replaced or be removed.
	for _, args := range [][]string{
		{"dns", "ensure", "example.com", "go", "A", "203.0.113.9"},
		{"dns", "ensure", "example.com", "go", "CNAME", "target.example.net", "--yes"},
		{"dns", "ensure", "example.com", "go", "TXT", "hello", "--yes"},
	} {
		for _, dry := range []bool{false, true} {
			if dry {
				args = append(args, "--dry-run")
			}
			code, _, stderr := e.run(nil, "", args...)
			if code != cli.ExitError || !strings.Contains(stderr, "a record of a Spaceship product (such as a URL redirect)") || !strings.Contains(stderr, "(nothing was written)") || len(e.f.Writes()) != 0 {
				t.Errorf("%v: exit %d, %s, sent %v", args, code, stderr, e.f.Writes())
			}
		}
	}
	// So does a delete of the whole zone.
	if stdout, _ := e.ok("dns", "delete", "example.com", "--all", "--yes"); e.f.Records("example.com") != isRedirect || !strings.Contains(stdout, "record of a Spaceship product") {
		t.Errorf("--all left\n%s\n%s", e.f.Records("example.com"), stdout)
	}
	// A TTL Spaceship does not take is refused by the dry run as by the run.
	e.f.Forget()
	for _, args := range []string{"dns ensure example.com www A 203.0.113.1 --ttl 30", "dns add example.com www A 203.0.113.1 --ttl 7200",
		"spaceship dns add example.com www A 203.0.113.1 --ttl 7200", "spaceship dns upsert example.com www A 203.0.113.1 --ttl 30"} {
		for _, flags := range []string{"", " --dry-run"} {
			if code, _, stderr := e.run(nil, "", strings.Fields(args+flags)...); code != cli.ExitUsage || !strings.Contains(stderr, "takes 60 to 3600 seconds") || len(e.f.Writes()) != 0 {
				t.Errorf("%s%s: exit %d, %s", args, flags, code, stderr)
			}
		}
	}
}

// What is set for a domain shows in the output and in the inventory, also
// while Spaceship still answers with the former value.
func TestDomainSettings(t *testing.T) {
	for _, stale := range []bool{false, true} {
		e := newEnv(t)
		if stale {
			e.f.Stale()
		}
		for _, tc := range []struct {
			args, sent, field string
		}{
			{"spaceship domain autorenew example.com on", `PUT /v1/domains/example.com/autorenew {"isEnabled":true}`, `"auto_renew": true`},
			{"spaceship domain unlock example.com", `PUT /v1/domains/example.com/transfer/lock {"isLocked":false}`, `"locked": false`},
			{"spaceship domain lock example.com", `PUT /v1/domains/example.com/transfer/lock {"isLocked":true}`, `"locked": true`},
			{"spaceship domain ns set example.com ns1.example.net,ns2.example.net", `PUT /v1/domains/example.com/nameservers {"provider":"custom","hosts":["ns1.example.net","ns2.example.net"]}`, `"ns1.example.net"`},
			{"domain ns set example.com launch1.spaceship.net launch2.spaceship.net --yes", `PUT /v1/domains/example.com/nameservers {"provider":"basic"}`, `"launch1.spaceship.net"`},
		} {
			e.f.Forget()
			stdout, _ := e.ok(append(strings.Fields(tc.args), "-o", "json")...)
			if w := e.f.Writes(); len(w) != 1 || w[0] != tc.sent {
				t.Errorf("stale %v, %s: sent %v, want %s", stale, tc.args, w, tc.sent)
			}
			if !strings.Contains(stdout, tc.field) && !strings.HasPrefix(tc.args, "domain ") {
				t.Errorf("stale %v, %s: no %s in %s", stale, tc.args, tc.field, stdout)
			}
			if stdout, _ := e.ok("spaceship", "domain", "get", "example.com", "--offline", "-o", "json"); !strings.Contains(stdout, tc.field) {
				t.Errorf("stale %v, %s: no %s in the inventory: %s", stale, tc.args, tc.field, stdout)
			}
		}
	}
}

// How many nameservers Spaceship takes is checked before any request.
func TestNameserverCount(t *testing.T) {
	e := newEnv(t)
	var many []string
	for i := range 13 {
		many = append(many, fmt.Sprintf("ns%d.example.net", i))
	}
	for _, ns := range [][]string{{"ns1.example.net"}, many} {
		for _, cmd := range [][]string{{"spaceship", "domain", "ns", "set"}, {"domain", "ns", "set"}} {
			for _, flag := range []string{"--yes", "--dry-run"} {
				args := append(append(slices.Clone(cmd), "example.com"), append(slices.Clone(ns), flag)...)
				code, _, stderr := e.run(nil, "", args...)
				if want := fmt.Sprintf("Spaceship takes 2 to 12 nameservers for a domain, not %d", len(ns)); code != cli.ExitUsage || !strings.Contains(stderr, want) || len(e.f.Writes()) != 0 {
					t.Errorf("%v with %d: exit %d, %s", cmd, len(ns), code, stderr)
				}
			}
		}
	}
}

// Typed on a terminal, too few nameservers are asked again in place: the
// answers so far are kept.
func TestNameserverCountIsAskedAgain(t *testing.T) {
	for _, cmd := range [][]string{{"spaceship", "domain", "ns", "set"}, {"domain", "ns", "set"}} {
		e := newEnv(t)
		p := prompttest.New(t, prompttest.Label("Enter nameservers"), "ns1.example.net", "ns1.example.net ns2.example.net")
		code, _, stderr := e.run(p, "", append(cmd, "example.com")...)
		if code != cli.ExitOK || len(e.f.Writes()) != 1 || !strings.Contains(stderr, "to ns1.example.net, ns2.example.net") {
			t.Errorf("%v: exit %d, %q, writes %v", cmd, code, stderr, e.f.Writes())
		}
		p.Done()
	}
}

// Moving the nameservers of a domain away from Spaceship drops its zone from
// the inventory, so that neutral dns commands go there no more; moving them
// back brings it again.
func TestNameserversElsewhereForgetTheZone(t *testing.T) {
	e := newEnv(t)
	e.f.SetRecords("example.com", www1)
	e.ok("dns", "list", "example.com")
	e.ok("spaceship", "domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net")
	if code, _, stderr := e.run(nil, "", "dns", "list", "example.com", "--offline"); code != cli.ExitOK || !strings.Contains(stderr, "domain not found in local index") {
		t.Errorf("the zone is still known: exit %d, %s", code, stderr)
	}
	e.ok("spaceship", "domain", "ns", "set", "example.com", "launch1.spaceship.net", "launch2.spaceship.net")
	e.ok("dns", "list", "example.com", "--offline")
}

// domain check says what can be registered and what it costs.
func TestDomainCheck(t *testing.T) {
	e := newEnv(t)
	stdout, _ := e.ok("spaceship", "domain", "check", "free.com", "taken.com", "rare.io", "shop.example")
	want := []string{
		"DOMAIN AVAILABLE PREMIUM PRICE RENEWAL REASON",
		"free.com true 5.98 USD for 1 year (regular 10.98) 10.98 USD for 1 year",
		"taken.com false taken",
		"rare.io true yes 999.99 USD for 1 year 999.99 USD for 1 year",
		"shop.example false Spaceship does not sell this TLD",
	}
	var got []string
	for line := range strings.Lines(stdout) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	stdout, _ = e.ok("spaceship", "domain", "check", "free.com", "-o", "json")
	var list []spaceship.Availability
	if err := json.Unmarshal([]byte(stdout), &list); err != nil || len(list) != 1 || !list[0].Available || list[0].Result != "available" || list[0].Register == nil || *list[0].Register != (spaceship.Price{Price: "5.98", RegularPrice: "10.98", Currency: "USD", Period: "1 year"}) {
		t.Errorf("json: %+v, %v", list, err)
	}
}

// A domain is shown from the list of all while Spaceship answers no more
// requests for it.
func TestDomainGetBeyondTheRateLimit(t *testing.T) {
	e := newEnv(t)
	e.f.Limit("GET /v1/domains/example.com")
	if stdout, _ := e.ok("spaceship", "domain", "get", "example.com", "--refresh"); !strings.Contains(stdout, "launch1.spaceship.net") || !strings.Contains(stdout, "clientTransferProhibited") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

// A key without a scope says which one is missing: exit code 3.
func TestMissingScope(t *testing.T) {
	e := newEnv(t)
	e.f.SetRecords("example.com", www1)
	e.f.Scopes("domains:read", "dnsrecords:read")
	e.ok("spaceship", "dns", "list", "example.com", "--refresh")
	for args, scope := range map[string]string{
		"spaceship dns add example.com new A 192.0.2.1": "dnsrecords:write",
		"spaceship domain autorenew example.com on":     "domains:write",
		"spaceship domain lock example.com":             "domains:transfer",
	} {
		if code, _, stderr := e.run(nil, "", strings.Fields(args)...); code != cli.ExitAuth || !strings.Contains(stderr, "the API key needs the scope "+scope) {
			t.Errorf("%s: exit %d, %s", args, code, stderr)
		}
	}
}

// The lists of domains: the statuses of Spaceship filter them, and the
// details of one show what the list leaves out.
func TestDomainListAndGet(t *testing.T) {
	e := newEnv(t)
	e.f.AddDomain("elsewhere.example", "ns1.example.net", "ns2.example.net")
	stdout, _ := e.ok("spaceship", "domain", "list", "--refresh")
	for _, want := range []string{"elsewhere.example", "example.com", "registered", "2030-01-02", "launch1.spaceship.net,launch2.spaceship.net"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("domain list lacks %q:\n%s", want, stdout)
		}
	}
	if stdout, _ := e.ok("spaceship", "domain", "list", "--status", "grace1,grace2"); strings.Contains(stdout, "example.com") {
		t.Errorf("--status:\n%s", stdout)
	}
	// Only the domain Spaceship serves is a zone.
	if stdout, _ := e.ok("domain", "list"); !strings.Contains(stdout, "elsewhere.example") || !strings.Contains(stdout, "spaceship") {
		t.Errorf("neutral domain list:\n%s", stdout)
	}
	if code, _, stderr := e.run(nil, "", "dns", "list", "elsewhere.example"); code != cli.ExitOK || !strings.Contains(stderr, "is not a zone") {
		t.Errorf("dns list of a domain served elsewhere: exit %d, %s", code, stderr)
	}
	if stdout, _ := e.ok("spaceship", "domain", "get", "example.com", "--offline"); !strings.Contains(stdout, "EPP STATUSES") || !strings.Contains(stdout, "clientTransferProhibited") || strings.Contains(stdout, "[clientTransferProhibited]") {
		t.Errorf("domain get from the inventory:\n%s", stdout)
	}
}

// A domain the account does not have is not found, whatever is asked about
// it, and the message names the account. To a command that only reads, that
// is an answer.
func TestUnknownDomainNamesTheAccount(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		args  []string
		what  string
		reads bool
	}{
		{[]string{"domain", "get", "gone.example"}, "domain", true},
		{[]string{"domain", "ns", "get", "gone.example"}, "domain", true},
		{[]string{"domain", "ns", "set", "gone.example", "ns1.example.net", "ns2.example.net"}, "domain", false},
		{[]string{"domain", "lock", "gone.example"}, "domain", false},
		{[]string{"domain", "autorenew", "gone.example", "on"}, "domain", false},
		{[]string{"dns", "list", "gone.example"}, "zone", true},
		{[]string{"dns", "add", "gone.example", "www", "A", "203.0.113.1"}, "zone", false},
		{[]string{"dns", "upsert", "gone.example", "www", "A", "203.0.113.1"}, "zone", false},
		{[]string{"dns", "delete", "gone.example", "www", "--yes"}, "zone", false},
	} {
		code, stdout, stderr := e.run(nil, "", append([]string{"spaceship"}, tc.args...)...)
		want, exit := "not found: "+tc.what+" gone.example is not in spaceship/sp, account key abc123\n", cli.ExitOK
		if !tc.reads {
			want, exit = "error: "+want, cli.ExitNotFound
		}
		if code != exit || stdout != "" || stderr != want {
			t.Errorf("%v: exit %d, %q (stdout %q), want %q", tc.args, code, stderr, stdout, want)
		}
	}
}

// The credentials are never part of an output.
func TestWhoami(t *testing.T) {
	e := newEnv(t)
	stdout, stderr := e.ok("spaceship", "whoami", "-o", "json")
	if !strings.Contains(stdout, "API key abc123...") || strings.Contains(stdout+stderr, spaceship.TestKey) || strings.Contains(stdout+stderr, spaceship.TestSecret) {
		t.Errorf("whoami: %s%s", stdout, stderr)
	}
	if stdout, _ := e.ok("auth", "list"); !strings.Contains(stdout, "key=abc123") {
		t.Errorf("auth list does not tell the login apart:\n%s", stdout)
	}
}

// A secret that Spaceship refuses can be typed again on a terminal, without
// choosing the platform anew; a No ends with the refusal (exit code 3). One
// from --set is refused at once.
func TestLoginAsksAgainWhenRefused(t *testing.T) {
	e := newEnv(t)
	login := []string{"auth", "login", "spaceship", "--profile", "second", "--no-browser", "--set", "base_url=" + e.f.URL}
	typed := "wrong-key\nwrong-secret\n"
	p := prompttest.New(t, true)
	code, _, stderr := e.run(p, typed+spaceship.TestKey+"\n"+spaceship.TestSecret+"\n", login...)
	p.Done()
	if code != cli.ExitOK || !strings.Contains(stderr, `logged in to Spaceship in profile "second"`) || strings.Count(stderr, "HTTP 401: Unauthorized") != 1 {
		t.Errorf("second try: exit %d, %s", code, stderr)
	}
	if a := p.Asked[0]; a.Title != "The login was refused. Enter the credentials again?" || a.Default != "true" {
		t.Errorf("asked %+v", a)
	}
	login[4] = "third"
	p = prompttest.New(t, false)
	if code, _, stderr := e.run(p, typed, login...); code != cli.ExitAuth || !strings.Contains(stderr, "error: ") || strings.Contains(stderr, "logged in") {
		t.Errorf("no: exit %d, %s", code, stderr)
	}
	p.Done()
	given := append(login, "--set", "api_key="+spaceship.TestKey, "--set", "api_secret=wrong-secret")
	if code, _, stderr := e.run(prompttest.New(t), "", given...); code != cli.ExitAuth {
		t.Errorf("from --set: exit %d, %s", code, stderr)
	}
}
