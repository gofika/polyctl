package cloudflare_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/gofika/polyctl/internal/cli"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// places checks that the messages of a command name the place once, as the
// end of want.
func places(t *testing.T, what, stderr, want string) {
	t.Helper()
	if !strings.Contains(stderr, want) {
		t.Errorf("%s: lacks %q:\n%s", what, want, stderr)
	}
	if n := strings.Count(stderr, "cloudflare/"); n != 1 {
		t.Errorf("%s: the place is named %d times:\n%s", what, n, stderr)
	}
}

// heldIn checks the account in the json and the yaml of a result.
func heldIn(t *testing.T, what, stdout, format, id, name string) {
	t.Helper()
	var m map[string]any
	var err error
	if format == "json" {
		err = json.Unmarshal([]byte(stdout), &m)
	} else {
		err = yaml.Unmarshal([]byte(stdout), &m)
	}
	if err != nil {
		t.Fatalf("%s: %v in %s", what, err, stdout)
	}
	if target, ok := m["target"].(map[string]any); ok {
		m = target
	} else if zone, ok := m["zone"].(map[string]any); ok && zone["account"] != nil {
		m = zone
	}
	if m["profile"] != "both" || m["account"] != id || m["account_name"] != name {
		t.Errorf("%s: the %s does not say the account: %s", what, format, stdout)
	}
}

// Every zone command says which account of the login it worked in, once,
// in its messages and in its json and yaml.
func TestZoneCommandsNameTheAccount(t *testing.T) {
	const at = "via cloudflare/both, account Account acc2"
	rules := "rules:\n- description: r1\n  action: set_cache_settings\n  expression: \"true\"\n  action_parameters: {cache: true}\n"
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"setting set", []string{"zone", "setting", "set", "example.net", "min_tls_version", "1.2"}, "min_tls_version of zone example.net set: 1.0 -> 1.2 " + at},
		{"setting set, dry run", []string{"zone", "setting", "set", "example.net", "min_tls_version", "1.2", "--dry-run"},
			"dry run: would update zone/example.net/setting/min_tls_version (1.0 -> 1.2) " + at},
		{"setting unchanged", []string{"zone", "setting", "set", "example.net", "ssl", "full"}, "unchanged 1 " + at},
		{"setting list", []string{"zone", "setting", "list", "example.net"}, " settings of zone example.net " + at},
		{"setting get", []string{"zone", "setting", "get", "example.net", "ssl"}, "zone example.net " + at},
		{"rule set", []string{"cache", "rule", "set", "example.net", "--file", "FILE"}, "zone example.net now has 1 cache rule"},
		{"no rules", []string{"cache", "rule", "list", "example.net"}, "zone example.net has no cache rules " + at},
		{"zone delete", []string{"zone", "delete", "example.net", "--yes"}, "active, 0 DNS records) " + at},
		{"zone ensure", []string{"zone", "ensure", "example.net"}, "unchanged 1 " + at},
		{"zone create", []string{"zone", "create", "new.example", "--account", "acc2"}, "created 1, skipped 1 " + at},
		{"zone get", []string{"zone", "get", "example.net"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, format := range []string{"", "json", "yaml"} {
				e := newZoneEnv(t)
				e.f.addZone("example.com", "acc1", "free", "active")
				e.f.addZone("example.net", "acc2", "free", "active")
				e.loginBoth("acc1")
				args := append([]string{"cloudflare"}, c.args...)
				for i := range args {
					if args[i] == "FILE" {
						args[i] = e.file(rules)
					}
				}
				args = append(args, "--profile", "both")
				if format != "" {
					args = append(args, "-o", format)
				}
				code, stdout, stderr := e.run(args...)
				if code != cli.ExitOK {
					t.Fatalf("exit %d, %s%s", code, stdout, stderr)
				}
				switch {
				case format == "" && c.want != "":
					places(t, c.name, stderr, c.want)
				case format != "" && !strings.HasPrefix(stdout, "[") && !strings.HasPrefix(stdout, "- "):
					heldIn(t, c.name, stdout, format, "acc2", "Account acc2")
				}
			}
		})
	}
}

// The record, cache and setting commands that work from the inventory say
// the account of the zone too. An update says what it changed.
func TestDNSCommandsNameTheAccount(t *testing.T) {
	const at = "via cloudflare/both, account Beta"
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"list", []string{"dns", "list", "example.net"}, "zone example.net " + at},
		{"create", []string{"dns", "create", "example.net", "new", "A", "192.0.2.9"}, "created new.example.net A -> 192.0.2.9 in zone example.net " + at},
		{"create, dry run", []string{"dns", "create", "example.net", "new", "A", "192.0.2.9", "--dry-run"}, "dry run: would create record/new.example.net/A (192.0.2.9) " + at},
		{"update", []string{"dns", "update", "example.net", "www", "--value", "192.0.2.2", "--proxied"},
			"updated www.example.net A in zone example.net: value 192.0.2.1 -> 192.0.2.2, proxied false -> true " + at},
		{"delete", []string{"dns", "delete", "example.net", "www"}, "deleted www.example.net A 192.0.2.1 " + at},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, format := range []string{"", "json", "yaml"} {
				e := newR2Env(t)
				e.f.records["zone-beta"] = []map[string]any{{"id": "rec1", "name": "www.example.net", "type": "A", "content": "192.0.2.1", "ttl": 1, "proxied": false}}
				e.loginBoth("acc1")
				args := append([]string{"cloudflare"}, append(c.args, "--profile", "both")...)
				if format != "" {
					args = append(args, "-o", format)
				}
				code, stdout, stderr := e.run(args...)
				if code != cli.ExitOK {
					t.Fatalf("exit %d, %s%s", code, stdout, stderr)
				}
				if format == "" {
					places(t, c.name, stderr, c.want)
				} else {
					heldIn(t, c.name, stdout, format, "acc2", "Beta")
				}
			}
		})
	}
}

// Two accounts of one name: the id tells them apart. An account that has
// no name is named by its id.
func TestPlaceOfAccountsWithoutATellingName(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"Acme", "zone example.net via cloudflare/both, account Acme (acc2)"},
		{"", "zone example.net via cloudflare/both, account acc2\n"},
	} {
		e := newR2Env(t)
		e.f.accounts["acc2"].name = c.name
		e.loginBoth("acc1")
		if code, _, stderr := e.run("cloudflare", "dns", "list", "example.net", "--profile", "both"); code != cli.ExitOK || !strings.Contains(stderr, c.want) {
			t.Errorf("accounts Acme and %q: exit %d, %s", c.name, code, stderr)
		}
		// The zones of two accounts of one name are not of one account.
		_, stdout, _ := e.run("cloudflare", "zone", "list", "--profile", "both")
		if c.name != "" && (!strings.Contains(stdout, "Acme (acc1)") || !strings.Contains(stdout, "Acme (acc2)")) {
			t.Errorf("zone list:\n%s", stdout)
		}
	}
}

// The R2 domain commands name the account of the bucket in the line that
// says where the bucket is, and not again in what they did.
func TestR2CommandsNameTheAccount(t *testing.T) {
	const bucket = "bucket media via cloudflare/both, account Beta"
	for _, c := range []struct {
		name  string
		bound bool
		args  []string
		want  string
	}{
		{"attach", false, []string{"attach", "media", "cdn.example.net"}, "bound cdn.example.net to bucket media (enabled=true zone=example.net)\n"},
		{"attach, dry run", false, []string{"attach", "media", "cdn.example.net", "--dry-run"}, "dry run: would create r2/media/domain/cdn.example.net (enabled=true zone=example.net)\n"},
		{"update", true, []string{"update", "media", "cdn.example.net", "--min-tls", "1.2"}, "updated custom domain cdn.example.net of bucket media: min_tls - -> 1.2\n"},
		{"ensure", true, []string{"ensure", "media", "cdn.example.net"}, bucket},
		{"detach", true, []string{"detach", "media", "cdn.example.net", "--yes"}, "unbound cdn.example.net from bucket media\n"},
		{"get", true, []string{"get", "media", "cdn.example.net"}, bucket},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, format := range []string{"", "json", "yaml"} {
				e := newR2Env(t)
				e.f.accounts["acc2"].buckets = []string{"media"}
				if c.bound {
					e.f.bind("acc2", "media", "cdn.example.net", "zone-beta", true, "")
				}
				e.loginBoth("acc1")
				args := append([]string{"cloudflare", "r2", "domain"}, append(c.args, "--profile", "both")...)
				if format != "" {
					args = append(args, "-o", format)
				}
				code, stdout, stderr := e.run(args...)
				if code != cli.ExitOK {
					t.Fatalf("exit %d, %s%s", code, stdout, stderr)
				}
				if format != "" {
					heldIn(t, c.name, stdout, format, "acc2", "Beta")
					continue
				}
				places(t, c.name, stderr, bucket)
				if !strings.Contains(stderr, c.want) {
					t.Errorf("lacks %q:\n%s", c.want, stderr)
				}
			}
		})
	}
}

// listRows decodes the json rows of a list.
func listRows(t *testing.T, stdout string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("%v in %s", err, stdout)
	}
	return rows
}

// Each row of zone list has the account of the zone, as zone get does.
func TestZoneListRowsHaveTheAccount(t *testing.T) {
	e := newR2Env(t)
	e.loginBoth("acc1")
	code, stdout, stderr := e.run("cloudflare", "zone", "list", "--profile", "both", "-o", "json")
	if code != cli.ExitOK {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	want := map[string]string{"example.com": "acc1 Acme", "example.net": "acc2 Beta"}
	for _, r := range listRows(t, stdout) {
		name, _ := r["name"].(string)
		if w, ok := want[name]; ok {
			if got := fmt.Sprint(r["account"], " ", r["account_name"]); got != w || r["profile"] != "both" || r["extra"] == nil {
				t.Errorf("%s: account %q, want %q: %v", name, got, w, r)
			}
			delete(want, name)
		}
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
}

// An account renamed at Cloudflare has its new name in every command after
// a sync, also when the login stored the old one.
func TestRenamedAccountAfterASync(t *testing.T) {
	e := newR2Env(t)
	e.f.accounts["acc1"].buckets = []string{"media"}
	cfg, err := config.Load(filepath.Join(e.dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.Account("acme", platform.Cloudflare)
	if err != nil {
		t.Fatal(err)
	}
	a.Metadata["account_id"], a.Metadata["account_name"] = "acc1", "Acme"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	e.f.accounts["acc1"].name = "Renamed"
	if code, _, stderr := e.run("sync", "--profile", "acme", "--platform", "cloudflare"); code != cli.ExitOK {
		t.Fatalf("sync: exit %d, %s", code, stderr)
	}
	code, stdout, stderr := e.run("cloudflare", "r2", "bucket", "list", "--profile", "acme", "-o", "json")
	if code != cli.ExitOK {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	if rows := listRows(t, stdout); len(rows) != 1 || rows[0]["account_name"] != "Renamed" {
		t.Errorf("buckets: %s", stdout)
	}
	if code, _, stderr = e.run("dns", "list", "example.com", "--profile", "acme"); code != cli.ExitOK || !strings.Contains(stderr, "via cloudflare/acme, account Renamed") {
		t.Errorf("dns list: exit %d, %s", code, stderr)
	}
	// The old name is no account of the login any more.
	if code, _, stderr = e.run("cloudflare", "zone", "list", "--profile", "acme", "--account", "Acme", "--offline"); code != cli.ExitOffline {
		t.Errorf("--account with the old name: exit %d, %s", code, stderr)
	}
}

// Without a domain, zone create offers the registered domains, each with
// the account that holds it.
func TestZoneCreatePickNamesTheAccountOfTheRegistrar(t *testing.T) {
	e := newZoneEnv(t)
	cfg, err := config.Load(filepath.Join(e.dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profiles["ops"] = &config.Profile{Platforms: map[platform.ID]*config.Account{platform.AWS: {Metadata: map[string]string{"method": "profile"}}}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	db, err := inventory.Open(filepath.Join(e.dir, "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	err = db.Replace(context.Background(), inventory.Set{Platform: platform.AWS, Profile: "ops", Type: platform.ResDomain}, []platform.Resource{
		{Type: platform.ResDomain, ID: "new.example", Name: "new.example", Domain: "new.example", ParentID: "123456789012", Data: platform.Domain{Name: "new.example"}},
	}, time.Hour)
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	p := prompttest.New(t, prompttest.Abort{})
	e.runPick(p, "cloudflare", "zone", "create", "--profile", "acme")
	a := p.Find("Domain of the new zone")
	if a == nil || !strings.Contains(prompttest.Labels(a.Options), "new.example  registered at aws/ops, account 123456789012") {
		t.Errorf("asked %+v", a)
	}
}

// Two accounts of one name are told apart in the pick of a zone.
func TestZonePickTellsAccountsOfOneNameApart(t *testing.T) {
	e := newR2Env(t)
	e.f.accounts["acc2"].name = "Acme"
	e.loginBoth("acc1")
	p := prompttest.New(t, prompttest.Abort{})
	e.runPick(p, "cloudflare", "zone", "get", "--profile", "both")
	a := p.Find("Zone")
	if a == nil {
		t.Fatal("no zone was asked for")
	}
	if l := prompttest.Labels(a.Options); !strings.Contains(l, "account Acme (acc1)") || !strings.Contains(l, "account Acme (acc2)") {
		t.Errorf("zones offered:\n%s", l)
	}
}
