package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// placeZone is the zone example.com of profile a in the account acct-z,
// which is not the account of the login (acct-a), with mixedRecords.
func placeZone(t *testing.T, account string) (cfgPath string) {
	t.Helper()
	dir, cfgPath, _ := ensureZone(t, mixedRecords()...)
	db := openInventory(t, dir)
	defer db.Close()
	zones := app.ZoneResources([]platform.Zone{{ID: "z1", Name: "example.com"}})
	zones[0].ParentID = account
	if err := db.Replace(context.Background(), inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResZone}, zones, time.Hour); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

// Every dns command names the account that holds the zone, not the one of
// the login, and names it once.
func TestDNSMessagesNameTheAccountOfTheZone(t *testing.T) {
	const where = "via cloudflare/a, account acct-z"
	for _, tc := range []struct {
		args []string
		line string
	}{
		{[]string{"dns", "list", "example.com", "--offline"}, "zone example.com " + where + " (local inventory)"},
		{[]string{"dns", "add", "example.com", "new", "A", "1.1.1.1"}, "created new.example.com A -> 1.1.1.1 " + where},
		{[]string{"dns", "add", "example.com", "new", "A", "1.1.1.1", "--dry-run"}, "dry run: would create record/new.example.com/A (1.1.1.1) " + where},
		{[]string{"dns", "delete", "example.com", "one"}, "deleted one.example.com CNAME target.example.net " + where},
		{[]string{"dns", "delete", "example.com", "www"}, "2 records " + where},
		{[]string{"dns", "delete", "example.com", "www", "--yes"}, "deleting 2 records of zone example.com " + where + ":\ndeleted www.example.com A 192.0.2.1\ndeleted www.example.com A 192.0.2.2"},
		{[]string{"dns", "delete", "example.com", "www", "--dry-run"}, "dry run: 2 changes " + where + ":"},
		{[]string{"dns", "delete", "example.com", "--all", "--yes"}, "zone example.com " + where},
		{[]string{"dns", "delete", "example.com", "--all", "--dry-run"}, "zone example.com " + where},
		{[]string{"dns", "ensure", "example.com", "one", "CNAME", "target.example.net"}, "zone example.com " + where},
		{[]string{"dns", "ensure", "example.com", "one", "A", "1.1.1.1"}, "zone example.com " + where},
	} {
		_, _, stderr := mainRun(placeZone(t, "acct-z"), tc.args...)
		if !strings.Contains("\n"+stderr, "\n"+tc.line+"\n") || strings.Count(stderr, "cloudflare/a") != 1 || strings.Contains(stderr, "acct-a") {
			t.Errorf("%v: stderr = %q, want the line %q, and the place once", tc.args, stderr, tc.line)
		}
	}
}

// The target of a write and of a routed read carries the account in json;
// a row that names none falls back to the account of the login.
func TestDNSTargetCarriesTheAccount(t *testing.T) {
	for _, tc := range []struct{ parent, want string }{{"acct-z", "acct-z"}, {"", "acct-a"}} {
		cfgPath := placeZone(t, tc.parent)
		for _, args := range [][]string{
			{"dns", "list", "example.com", "--offline"},
			{"dns", "add", "example.com", "new", "A", "1.1.1.1"},
			{"dns", "add", "example.com", "new2", "A", "1.1.1.1", "--dry-run"},
			{"dns", "ensure", "example.com", "new", "A", "1.1.1.1"},
			{"dns", "delete", "example.com", "one"},
		} {
			code, stdout, stderr := mainRun(cfgPath, append(args, "-o", "json")...)
			var res struct {
				Target struct{ Platform, Profile, Account string }
			}
			if err := json.Unmarshal([]byte(stdout), &res); code != ExitOK || err != nil || res.Target.Account != tc.want || res.Target.Profile != "a" {
				t.Errorf("%v with parent %q: exit %d, target %+v, %v (%s)", args, tc.parent, code, res.Target, err, stderr)
			}
		}
	}
}

// domain info and ns get say which account holds the zone and the
// registration.
func TestDomainInfoNamesTheAccounts(t *testing.T) {
	_, stdout, stderr := mainRun(placeZone(t, "acct-z"), "domain", "info", "example.com", "--offline")
	if !strings.Contains(stdout, "example.com via cloudflare/a, account acct-z (id z1)") {
		t.Errorf("domain info = %q (%s)", stdout, stderr)
	}
}
