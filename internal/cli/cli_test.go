package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
)

// setup prepares an isolated config dir. With profiles=true it writes a
// config with profile "a" on the fake platform and its credentials.
func setup(t *testing.T, profiles bool) (dir, cfgPath string) {
	t.Helper()
	registerFake()
	resetFake()
	dir = inventorytest.TempDir(t)
	t.Setenv(config.EnvConfigDir, dir)
	t.Setenv("POLYCTL_CREDENTIAL_STORE", "file")
	t.Setenv("POLYCTL_INVENTORY_DB", "")
	t.Setenv("POLYCTL_OUTPUT", "")
	t.Setenv(app.EnvNonInteractive, "") // not the developer's setting
	cfgPath = filepath.Join(dir, "config.yaml")
	if !profiles {
		return dir, cfgPath
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CredentialStore = "file"
	cfg.Profiles["a"] = &config.Profile{Platforms: map[platform.ID]*config.Account{
		fakePlatform: {CredentialBackend: "file", Metadata: map[string]string{"account": "acct-a"}},
	}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := creds.NewFile(dir).Set(creds.Key("a", string(fakePlatform)), map[string]string{"token": "secret"}); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

func openInventory(t *testing.T, dir string) *inventory.DB {
	t.Helper()
	db, err := inventory.Open(filepath.Join(dir, "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// seed writes zones (and their records) for profile a into the inventory,
// as a completed sync would.
func seed(t *testing.T, dir string, zones []platform.Zone, records map[string][]platform.Record) {
	t.Helper()
	db := openInventory(t, dir)
	defer db.Close()
	ctx := context.Background()
	if err := db.Replace(ctx, inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResZone}, app.ZoneResources(zones), time.Hour); err != nil {
		t.Fatal(err)
	}
	var recs []platform.Resource
	for _, z := range zones {
		recs = append(recs, app.RecordResources(z.ID, z.Name, records[z.ID])...)
	}
	if err := db.Replace(ctx, inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResDNSRecord}, recs, time.Hour); err != nil {
		t.Fatal(err)
	}
}

// run executes the command tree the way Main does, with captured streams.
func run(t *testing.T, cfgPath string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errb bytes.Buffer
	rt := app.New(app.Flags{}, strings.NewReader(""), &out, &errb)
	root := NewRoot(rt)
	root.SetArgs(append([]string{"--config-dir", filepath.Dir(cfgPath)}, args...))
	root.SetIn(strings.NewReader(""))
	root.SetOut(&out)
	root.SetErr(&errb)
	err = root.ExecuteContext(context.Background())
	_ = rt.Close()
	return out.String(), errb.String(), err
}

func TestAuthListNoConfig(t *testing.T) {
	_, cfgPath := setup(t, false)
	var out, errb bytes.Buffer
	code := Main([]string{"--config-dir", filepath.Dir(cfgPath), "auth", "list"}, strings.NewReader(""), &out, &errb)
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if !strings.Contains(out.String(), "no accounts configured") || !strings.Contains(out.String(), "auth login") {
		t.Errorf("table stdout = %q", out.String())
	}

	out.Reset()
	errb.Reset()
	code = Main([]string{"--config-dir", filepath.Dir(cfgPath), "auth", "list", "-o", "json"}, strings.NewReader(""), &out, &errb)
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatalf("json stdout %q: %v", out.String(), err)
	}
	if len(rows) != 0 {
		t.Errorf("json rows = %v, want none", rows)
	}
	if errb.Len() != 0 {
		t.Errorf("unexpected stderr %q", errb.String())
	}
}

func TestAuthListWithProfiles(t *testing.T) {
	_, cfgPath := setup(t, true)
	stdout, _, err := run(t, cfgPath, "auth", "list")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "PROFILE") {
		t.Fatalf("table = %q", stdout)
	}
	if !strings.Contains(lines[1], "a") || !strings.Contains(lines[1], string(fakePlatform)) || !strings.Contains(lines[1], "account=acct-a") {
		t.Errorf("row = %q", lines[1])
	}

	stdout, _, err = run(t, cfgPath, "auth", "list", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []profileRow
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("json %q: %v", stdout, err)
	}
	if len(rows) != 1 || rows[0].Name != "a" || rows[0].Platform != fakePlatform || rows[0].Backend != "file" || strings.Contains(stdout, "current") {
		t.Errorf("rows = %+v", rows)
	}
}

// auth use is gone with current_profile.
func TestAuthLogout(t *testing.T) {
	dir, cfgPath := setup(t, true)
	if _, _, err := run(t, cfgPath, "auth", "use", "a"); err == nil {
		t.Fatal("auth use still runs")
	}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	if _, _, err := run(t, cfgPath, "auth", "logout"); ExitCodeFor(err) != ExitUsage {
		t.Fatalf("logout without --profile = %v", err)
	}
	if _, _, err := run(t, cfgPath, "auth", "logout", "--profile", "a"); err != nil {
		t.Fatalf("logout: %v", err)
	}
	cfg, _ := config.Load(cfgPath)
	if len(cfg.Profiles) != 0 {
		t.Errorf("config after logout = %+v", cfg)
	}
	if _, err := creds.NewFile(dir).Get(creds.Key("a", string(fakePlatform))); !errors.Is(err, creds.ErrNotFound) {
		t.Errorf("credentials survived logout: %v", err)
	}
	db := openInventory(t, dir)
	defer db.Close()
	if rows, _ := db.List(context.Background(), inventory.Query{Profile: "a"}); len(rows) != 0 {
		t.Errorf("inventory survived logout: %+v", rows)
	}
}

func TestDNSListOfflineFromInventory(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{
		"z1": {
			{ID: "r1", Name: "www.example.com", Type: "A", Value: "1.2.3.4", TTL: 300},
			{ID: "r2", Name: "example.com", Type: "MX", Value: "mx.example.com", TTL: 3600, Priority: intp(10)},
		},
	})

	stdout, stderr, err := run(t, cfgPath, "dns", "list", "www.example.com", "--offline")
	if err != nil {
		t.Fatalf("dns list: %v (stderr %q)", err, stderr)
	}
	if !strings.Contains(stdout, "www.example.com") || !strings.Contains(stdout, "1.2.3.4") || !strings.Contains(stdout, "10 mx.example.com") {
		t.Errorf("table = %q", stdout)
	}
	if !strings.Contains(stderr, "zone example.com via cf/a, account acct-a (local inventory, synced just now)") {
		t.Errorf("stderr = %q", stderr)
	}
	if client("a").count("Open") != 0 {
		t.Error("--offline must not open the platform client")
	}

	stdout, _, err = run(t, cfgPath, "dns", "list", "www.example.com", "--offline", "-o", "json", "--name", "www", "--type", "a")
	if err != nil {
		t.Fatal(err)
	}
	var res dnsResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("json %q: %v", stdout, err)
	}
	if !res.Cached || res.Target == nil || res.Target.Profile != "a" || res.Target.Platform != fakePlatform || res.Target.ResourceID != "z1" {
		t.Errorf("result = %+v", res)
	}
	if len(res.Records) != 1 || res.Records[0].ID != "r1" {
		t.Errorf("filtered records = %+v", res.Records)
	}

	// Every account is indexed: the index answers for a domain none holds.
	_, _, err = run(t, cfgPath, "dns", "list", "nothere.org", "--offline")
	if !errors.Is(err, app.ErrDomainUnknown) || !foundNothing(err) {
		t.Errorf("unknown offline = %v (exit %d)", err, ExitCodeFor(err))
	}
}

func intp(i int) *int { return &i }

// foundNothing reports whether err is the outcome of a query that found
// nothing: a note, and exit code 0.
func foundNothing(err error) bool {
	var none *app.None
	return errors.As(err, &none) && ExitCodeFor(err) == ExitOK
}

// dns add reads the zone before it writes: a zone that cannot be read fails
// the command, and its --dry-run, without a create.
func TestDNSAddFailsWhenZoneUnreadable(t *testing.T) {
	for _, extra := range [][]string{nil, {"--dry-run"}} {
		dir, cfgPath := setup(t, true)
		seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
		fc := client("a")
		fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
		fc.failListRecords = errors.New("zone unreadable")

		args := append([]string{"dns", "add", "example.com", "www", "A", "1.2.3.4"}, extra...)
		stdout, _, err := run(t, cfgPath, args...)
		if err == nil || !strings.Contains(err.Error(), "zone unreadable") {
			t.Errorf("%v: err = %v, want the read error", args, err)
		}
		if fc.count("ListRecords:z1") != 1 || fc.count("CreateRecord") != 0 {
			t.Errorf("%v: calls = %v", args, fc.calls)
		}
		if stdout != "" {
			t.Errorf("%v: stdout = %q", args, stdout)
		}
	}
}

func TestDNSAddCreatesRecord(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}

	stdout, stderr, err := run(t, cfgPath, "dns", "add", "example.com", "--type", "A", "--name", "www", "--value", "1.2.3.4")
	if err != nil {
		t.Fatalf("dns add: %v (stderr %q)", err, stderr)
	}
	if fc.count("ListRecords:z1") != 1 || fc.count("CreateRecord:www.example.com:A") != 1 || fc.count("UpdateRecord") != 0 {
		t.Errorf("calls = %v", fc.calls)
	}
	if got := fc.records["z1"]; len(got) != 1 || got[0].Value != "1.2.3.4" || got[0].Name != "www.example.com" {
		t.Errorf("platform records = %+v", got)
	}
	if !strings.Contains(stderr, "created www.example.com A -> 1.2.3.4 via cf/a") {
		t.Errorf("stderr = %q", stderr)
	}
	if !strings.Contains(stdout, "www.example.com") || !strings.Contains(stdout, "1.2.3.4") {
		t.Errorf("stdout = %q", stdout)
	}

	db := openInventory(t, dir)
	defer db.Close()
	rows, err := db.List(context.Background(), inventory.Query{Type: platform.ResDNSRecord, Name: "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("inventory rows = %+v, want the created record", rows)
	}
	r := rows[0]
	if r.Platform != fakePlatform || r.Profile != "a" || r.ParentID != "z1" || r.Domain != "example.com" || r.ID != "r1" {
		t.Errorf("row = %+v", r)
	}
	var rec platform.Record
	if err := r.Decode(&rec); err != nil || rec.Value != "1.2.3.4" || rec.Type != "A" || rec.ZoneID != "z1" {
		t.Errorf("decoded = %+v, %v", rec, err)
	}
	// Records never enter the domain index.
	if entries, _ := db.IndexEntries(context.Background()); len(entries) != 1 || entries[0].Type != platform.ResZone {
		t.Errorf("index = %+v", entries)
	}
}

func TestDNSEnsureUpdatesExistingRecord(t *testing.T) {
	dir, cfgPath := setup(t, true)
	existing := platform.Record{ID: "r7", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "9.9.9.9", TTL: 600}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{"z1": {existing}})
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.records["z1"] = []platform.Record{existing}

	stdout, stderr, err := run(t, cfgPath, "dns", "ensure", "example.com", "www", "a", "1.2.3.4")
	if err != nil {
		t.Fatalf("dns ensure: %v (stderr %q)", err, stderr)
	}
	if fc.count("UpdateRecord:r7") != 1 || fc.count("CreateRecord") != 0 {
		t.Errorf("calls = %v", fc.calls)
	}
	got := fc.records["z1"][0]
	if got.Value != "1.2.3.4" || got.TTL != 600 || got.Type != "A" {
		t.Errorf("updated record = %+v (TTL must be kept)", got)
	}
	if !strings.Contains(stdout, "updated") || !strings.Contains(stdout, "9.9.9.9 -> 1.2.3.4") {
		t.Errorf("stdout = %q", stdout)
	}
	db := openInventory(t, dir)
	defer db.Close()
	r, err := db.Get(context.Background(), inventory.Set{Platform: fakePlatform, Profile: "a"}, platform.ResDNSRecord, "r7")
	if err != nil {
		t.Fatal(err)
	}
	var rec platform.Record
	if err := r.Decode(&rec); err != nil || rec.Value != "1.2.3.4" {
		t.Errorf("inventory record = %+v, %v", rec, err)
	}

	// Several records, none with the desired value, refuse to guess;
	// `dns add` creates one more record.
	fc.records["z1"] = append(fc.records["z1"], platform.Record{ID: "r8", Name: "www.example.com", Type: "A", Value: "8.8.8.8"})
	_, _, err = run(t, cfgPath, "dns", "ensure", "example.com", "www", "A", "1.1.1.1")
	if ExitCodeFor(err) != ExitAmbiguous || !strings.Contains(err.Error(), "--prune-duplicates") || fc.count("CreateRecord") != 0 || fc.count("UpdateRecord") != 1 {
		t.Errorf("multiple matches = %v calls=%v", err, fc.calls)
	}
	_, _, err = run(t, cfgPath, "dns", "add", "example.com", "--type", "A", "--name", "www", "--value", "1.1.1.1")
	if err != nil || fc.count("CreateRecord") != 1 || fc.count("UpdateRecord") != 1 {
		t.Errorf("dns add: %v calls=%v", err, fc.calls)
	}
	// The old spellings are gone, not aliased.
	for _, args := range [][]string{
		{"dns", "update", "example.com", "--type", "A", "--value", "1.1.1.1"},
		{"dns", "set", "example.com", "www", "A", "1.1.1.1"},
		{"dns", "add", "example.com", "--type", "A", "--value", "1.1.1.1", "--add"},
	} {
		if _, _, err := run(t, cfgPath, args...); ExitCodeFor(err) != ExitUsage {
			t.Errorf("%v = %v (exit %d), want a usage error", args, err, ExitCodeFor(err))
		}
	}
	if fc.count("CreateRecord") != 1 || fc.count("UpdateRecord") != 1 {
		t.Errorf("a removed spelling reached the platform: %v", fc.calls)
	}
}

// `dns set` was removed in favour of `dns ensure`: it is an unknown command
// (exit code 2, not zero), and nothing is read or written. With a flag the
// dns group does not have (--ttl, the former --name) the first such flag is
// named instead, as for any unknown command of a group; the exit code is the
// same.
func TestDNSSetIsAnUnknownCommand(t *testing.T) {
	_, cfgPath, fc := ensureZone(t, platform.Record{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "203.0.113.10"})
	const unknown = "error: usage error: unknown command \"set\" for \"polyctl dns\" (did you mean ensure?); see `polyctl dns --help`\n"
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"dns", "set"}, unknown},
		{[]string{"dns", "set", "example.com", "www", "A", "203.0.113.11"}, unknown},
		{[]string{"dns", "set", "example.com", "www", "A", "203.0.113.11", "--dry-run", "-o", "json"}, unknown},
		{[]string{"dns", "set", "example.com", "www", "A", "203.0.113.11", "--ttl", "300"},
			"error: usage error: unknown flag: --ttl for \"polyctl dns\", which takes a subcommand; see `polyctl dns --help`\n"},
		{[]string{"dns", "set", "example.com", "--name", "www", "--type", "A", "--value", "203.0.113.11"},
			"error: usage error: unknown flag: --name for \"polyctl dns\", which takes a subcommand; see `polyctl dns --help`\n"},
	} {
		code, stdout, stderr := mainRun(cfgPath, c.args...)
		if code != ExitUsage || code == ExitOK || stderr != c.want || stdout != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit %d with %q", c.args, code, stdout, stderr, ExitUsage, c.want)
		}
	}
	if len(fc.calls) != 0 {
		t.Errorf("the removed command reached the platform: %v", fc.calls)
	}
	// The help of the group no longer lists it.
	if code, stdout, _ := mainRun(cfgPath, "dns", "--help"); code != ExitOK || strings.Contains(stdout, "\n  set ") || !strings.Contains(stdout, "\n  ensure ") {
		t.Errorf("dns --help: exit %d\n%s", code, stdout)
	}
	rt := app.New(app.Flags{}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	if c, _, err := NewRoot(rt).Find([]string{"dns", "set"}); err != nil || c.Name() != "dns" {
		t.Errorf("dns set resolves to %q (%v), want the dns group itself", c.CommandPath(), err)
	}
}

func TestDNSAddUsageAndOffline(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)

	_, _, err := run(t, cfgPath, "dns", "add", "example.com", "--name", "www")
	if ExitCodeFor(err) != ExitUsage {
		t.Errorf("missing --type/--value = %v (exit %d)", err, ExitCodeFor(err))
	}
	_, _, err = run(t, cfgPath, "dns", "add", "example.com", "--type", "A", "--value", "1.2.3.4", "--offline")
	if !errors.Is(err, app.ErrOffline) || ExitCodeFor(err) != ExitOffline {
		t.Errorf("--offline mutation = %v (exit %d)", err, ExitCodeFor(err))
	}
	_, _, err = run(t, cfgPath, "dns", "delete", "example.com", "--type", "A", "--name", "www", "--offline")
	if !errors.Is(err, app.ErrOffline) {
		t.Errorf("--offline delete = %v", err)
	}
	if client("a").count("Open") != 0 {
		t.Error("platform client opened despite --offline")
	}
}

func TestDNSDeleteRecord(t *testing.T) {
	dir, cfgPath := setup(t, true)
	rec := platform.Record{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "1.2.3.4"}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{"z1": {rec}})
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.records["z1"] = []platform.Record{rec}

	_, _, err := run(t, cfgPath, "dns", "delete", "example.com", "--type", "A", "--name", "nope")
	if !errors.Is(err, platform.ErrNotFound) || ExitCodeFor(err) != ExitNotFound {
		t.Errorf("no match = %v", err)
	}
	_, stderr, err := run(t, cfgPath, "dns", "delete", "example.com", "--type", "A", "--name", "www")
	if err != nil {
		t.Fatalf("dns delete: %v (%q)", err, stderr)
	}
	if fc.count("DeleteRecord:r1") != 1 || len(fc.records["z1"]) != 0 {
		t.Errorf("calls = %v records = %+v", fc.calls, fc.records["z1"])
	}
	db := openInventory(t, dir)
	defer db.Close()
	if rows, _ := db.List(context.Background(), inventory.Query{Type: platform.ResDNSRecord}); len(rows) != 0 {
		t.Errorf("inventory still holds the deleted record: %+v", rows)
	}
}

// --name of dns add/delete/list is read as dns ensure reads it: a name
// outside the zone is a usage error, not a name put inside the zone; an
// absolute name in the zone is accepted.
func TestDNSNameOutsideZoneIsUsageError(t *testing.T) {
	dir, cfgPath := setup(t, true)
	rec := platform.Record{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "1.2.3.4"}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{"z1": {rec}})
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.records["z1"] = []platform.Record{rec}

	for _, args := range [][]string{
		{"dns", "add", "example.com", "--type", "A", "--name", "www.other.org", "--value", "1.1.1.1"},
		{"dns", "add", "example.com", "--type", "A", "--name", "www.other.org.", "--value", "1.1.1.1"},
		{"dns", "delete", "example.com", "--type", "A", "--name", "www.other.org."},
		{"dns", "list", "example.com", "--name", "www.other.org"},
	} {
		_, _, err := run(t, cfgPath, args...)
		if ExitCodeFor(err) != ExitUsage || !strings.Contains(fmt.Sprint(err), "--name") {
			t.Errorf("%v = %v (exit %d), want a usage error naming --name", args, err, ExitCodeFor(err))
		}
	}
	if fc.count("CreateRecord") != 0 || fc.count("UpdateRecord") != 0 || fc.count("DeleteRecord") != 0 {
		t.Errorf("a refused name reached the platform: %v", fc.calls)
	}
	if _, stderr, err := run(t, cfgPath, "dns", "delete", "example.com", "--type", "A", "--name", "www.example.com."); err != nil || fc.count("DeleteRecord:r1") != 1 {
		t.Errorf("absolute name in the zone = %v (%q), calls %v", err, stderr, fc.calls)
	}
}

// A record that fails to delete does not stop the others: the command goes
// on and fails at the end with a partial error (exit code 1), as unbind
// failures and `dns delete --all` do.
func TestDNSDeleteRecordsGoesOnAfterAFailure(t *testing.T) {
	dir, cfgPath := setup(t, true)
	recs := []platform.Record{
		{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "1.2.3.4"},
		{ID: "r2", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "1.2.3.5"},
		{ID: "r3", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "1.2.3.6"},
	}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{"z1": recs})
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.records["z1"] = append([]platform.Record(nil), recs...)
	fc.failDelete = "r2"

	_, _, err := run(t, cfgPath, "dns", "delete", "example.com", "--type", "A", "--name", "www", "--yes")
	var pe *platform.PartialError
	if !errors.As(err, &pe) || pe.Failed != 1 || pe.Total != 3 || ExitCodeFor(err) != ExitError {
		t.Fatalf("err = %v", err)
	}
	if fc.count("DeleteRecord:r3") != 1 || len(fc.records["z1"]) != 1 || fc.records["z1"][0].ID != "r2" {
		t.Errorf("calls = %v records = %+v", fc.calls, fc.records["z1"])
	}
}

func TestExitCodeFor(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, ExitOK},
		{"nothing to do", nothingToDo("no %s configured", "accounts"), ExitOK},
		{"nothing to do wrapped", fmt.Errorf("ctx: %w", nothingToDo("x")), ExitOK},
		{"plain", errors.New("boom"), ExitError},
		{"usage", usageErr("bad flag"), ExitUsage},
		{"usage wrapped", fmt.Errorf("ctx: %w", usageErr("bad")), ExitUsage},
		{"unauthorized", platform.ErrUnauthorized, ExitAuth},
		{"unauthorized wrapped", fmt.Errorf("open: %w", platform.ErrUnauthorized), ExitAuth},
		{"not found", platform.ErrNotFound, ExitNotFound},
		{"domain unknown", fmt.Errorf("%w: x", app.ErrDomainUnknown), ExitNotFound},
		{"never synced", inventory.ErrNeverSynced, ExitNotFound},
		{"offline", app.ErrOffline, ExitOffline},
		{"not supported", fmt.Errorf("dns %w", platform.ErrNotSupported), ExitNotSupported},
		{"ambiguous", &app.AmbiguousError{What: "x", Candidates: []string{"a", "b"}}, ExitAmbiguous},
		{"ambiguous wrapped", fmt.Errorf("resolve: %w", &app.AmbiguousError{What: "x"}), ExitAmbiguous},
		{"context", context.Canceled, ExitError},
		// A batch whose first failure was declined still failed.
		{"partial after a decline", &platform.PartialError{Failed: 2, Total: 3, First: platform.ErrNothingToDo}, ExitError},
		{"partial after a decline wrapped", fmt.Errorf("deploy: %w", &platform.PartialError{Failed: 2, Total: 3, First: nothingToDo("no")}), ExitError},
	}
	for _, c := range cases {
		if got := ExitCodeFor(c.err); got != c.want {
			t.Errorf("%s: ExitCodeFor(%v) = %d, want %d", c.name, c.err, got, c.want)
		}
	}
}

func TestRefreshAndOfflineAreExclusive(t *testing.T) {
	_, cfgPath := setup(t, false)
	var out, errb bytes.Buffer
	code := Main([]string{"--config-dir", filepath.Dir(cfgPath), "--refresh", "--offline", "auth", "list"}, strings.NewReader(""), &out, &errb)
	if code != ExitUsage {
		t.Fatalf("exit %d, want %d (stderr %q)", code, ExitUsage, errb.String())
	}
	if !strings.Contains(errb.String(), "mutually exclusive") || !strings.HasPrefix(errb.String(), "error:") {
		t.Errorf("stderr = %q", errb.String())
	}
	if out.Len() != 0 {
		t.Errorf("stdout must stay empty on usage errors: %q", out.String())
	}
	// A bad output format is a usage error as well.
	errb.Reset()
	if code := Main([]string{"--config-dir", filepath.Dir(cfgPath), "-o", "xml", "auth", "list"}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Errorf("-o xml exit %d, want %d (%q)", code, ExitUsage, errb.String())
	}
}

func TestDomainWhichAndListOffline(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)

	// One owner: its kind, platform, profile and account are the answer,
	// and stay in the table on stdout; the heading has the title only.
	stdout, stderr, err := run(t, cfgPath, "domain", "which", "www.example.com", "--offline")
	if err != nil {
		t.Fatalf("domain which: %v", err)
	}
	if stderr != "1 owner of www.example.com\n" {
		t.Errorf("which heading = %q", stderr)
	}
	if lines := strings.Split(stdout, "\n"); len(lines) != 3 || strings.Join(strings.Fields(lines[0]), "|") != "DOMAIN|KIND|PROFILE|PLATFORM|ACCOUNT|RESOURCE|ID|INDEXED" ||
		strings.Join(strings.Fields(lines[1])[:6], "|") != "example.com|zone|a|cf|acct-a|z1" {
		t.Errorf("which = %q", stdout)
	}
	_, _, err = run(t, cfgPath, "domain", "which", "nothere.org", "--offline")
	if !errors.Is(err, app.ErrDomainUnknown) {
		t.Errorf("which unknown = %v", err)
	}
	// json keeps every field; the heading has the title only.
	stdout, stderr, err = run(t, cfgPath, "domain", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []inventory.IndexEntry
	if err := json.Unmarshal([]byte(stdout), &entries); err != nil || len(entries) != 1 || entries[0].Domain != "example.com" ||
		entries[0].Type != platform.ResZone || entries[0].Platform != platform.Cloudflare || entries[0].Profile != "a" || entries[0].Account != "acct-a" ||
		!strings.Contains(stdout, `"account": "acct-a"`) || !strings.Contains(stdout, `"resource_type": "zone"`) {
		t.Errorf("domain list = %+v, %v\n%s", entries, err, stdout)
	}
	if stderr != "1 entry in the domain index\n" {
		t.Errorf("domain list -o json heading = %q", stderr)
	}
	stdout, stderr, err = run(t, cfgPath, "domain", "list")
	// Where the domain is stays in the table, whatever the rows share; the
	// kind, the same on every row, leaves without a word.
	if err != nil || stdout != "DOMAIN       PROFILE  PLATFORM  ACCOUNT\nexample.com  a        cf        acct-a\n" ||
		stderr != "1 entry in the domain index\n" {
		t.Errorf("domain list = %q, %q, %v", stdout, stderr, err)
	}
	if _, _, err := run(t, cfgPath, "domain", "index", "--offline"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("domain index --offline = %v", err)
	}
	if _, _, err := run(t, cfgPath, "sync", "--offline"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("sync --offline = %v", err)
	}
}

func TestSyncCommand(t *testing.T) {
	dir, cfgPath := setup(t, true)
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.domains = []platform.Domain{{Name: "example.com"}}

	stdout, _, err := run(t, cfgPath, "sync", "-o", "json")
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	var reports []app.SyncReport
	if err := json.Unmarshal([]byte(stdout), &reports); err != nil || len(reports) != 3 {
		t.Fatalf("reports = %+v, %v (%q)", reports, err, stdout)
	}
	db := openInventory(t, dir)
	defer db.Close()
	stats, _ := db.Stats(context.Background())
	if len(stats) != 3 {
		t.Errorf("stats = %+v", stats)
	}
	if _, _, err := run(t, cfgPath, "sync", "--platform", "nope"); ExitCodeFor(err) != ExitUsage {
		t.Errorf("sync --platform nope = %v", err)
	}
	// A platform nobody is logged in to: nothing to do, which is not an error.
	if _, _, err := run(t, cfgPath, "sync", "--platform", "aws"); !errors.Is(err, errNothingToDo) || ExitCodeFor(err) != ExitOK {
		t.Errorf("sync with no matching account = %v (exit %d)", err, ExitCodeFor(err))
	}
	// One account: it is named in the heading, not on every row.
	stdout, stderr, err := run(t, cfgPath, "inventory", "stats")
	if err != nil || !strings.HasPrefix(stdout, "TYPE ") || strings.Contains(stdout, "cf") ||
		stderr != "3 resource sets in the inventory, via cf/a\n" {
		t.Errorf("inventory stats = %q, %q, %v", stdout, stderr, err)
	}
}

func TestDNSEnsureDropsOldInventoryRowWhenIDChanges(t *testing.T) {
	dir, cfgPath := setup(t, true)
	existing := platform.Record{ID: "r7", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "9.9.9.9", TTL: 600}
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{"z1": {existing}})
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.records["z1"] = []platform.Record{existing}
	fc.nextID = 7
	fc.newIDOnUpdate = true

	_, stderr, err := run(t, cfgPath, "dns", "ensure", "example.com", "www", "A", "1.2.3.4")
	if err != nil {
		t.Fatalf("dns ensure: %v (stderr %q)", err, stderr)
	}
	if fc.count("UpdateRecord:r7") != 1 || fc.records["z1"][0].ID != "r8" {
		t.Fatalf("calls = %v records = %+v", fc.calls, fc.records["z1"])
	}
	db := openInventory(t, dir)
	defer db.Close()
	rows, err := db.List(context.Background(), inventory.Query{Type: platform.ResDNSRecord})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "r8" {
		t.Fatalf("inventory rows = %+v, want only the record under its new id", rows)
	}
	// The cached listing (zone state is fresh) must not show the old row.
	stdout, _, err := run(t, cfgPath, "dns", "list", "example.com", "--offline", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var res dnsResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || len(res.Records) != 1 || res.Records[0].ID != "r8" || res.Records[0].Value != "1.2.3.4" {
		t.Errorf("cached list = %+v, %v", res.Records, err)
	}
}

func TestCobraErrorsAreUsageErrors(t *testing.T) {
	_, cfgPath := setup(t, true)
	cases := [][]string{
		{"dns", "list"},                        // missing argument
		{"dns", "list", "a.com", "b.com"},      // too many arguments
		{"auth", "rename"},                     // missing argument
		{"auth", "list", "--bogus"},            // unknown flag
		{"nosuchcmd"},                          // unknown command
		{"dns", "nosuchcmd"},                   // unknown command of a group
		{"aws", "ec2", "list"},                 // a group takes no arguments
		{"dns", "--bogus"},                     // unknown flag of a group
		{"dns", "list", "a.com", "--no-input"}, // removed flag
		{"auth", "list", "--no-browser"},       // not a global flag any more
		{"--config", "x", "auth", "list"},      // removed flag
		{"auth", "login", "cf", "-x"},          // unknown shorthand
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		code := Main(append([]string{"--config-dir", filepath.Dir(cfgPath)}, args...), strings.NewReader(""), &out, &errb)
		if code != ExitUsage {
			t.Errorf("%v: exit %d, want %d (stderr %q)", args, code, ExitUsage, errb.String())
		}
		if !strings.HasPrefix(errb.String(), "error: usage error:") {
			t.Errorf("%v: stderr = %q", args, errb.String())
		}
	}
	// Platform-specific trees get the same treatment.
	// The Cloudflare tree answers to its platform id and to the former one.
	for _, tree := range []string{"cf", "cloudflare"} {
		_, _, err := run(t, cfgPath, tree, "dns", "list")
		if ExitCodeFor(err) != ExitUsage || !strings.Contains(err.Error(), "<zone> is required: usage: polyctl cf dns list <zone>") {
			t.Errorf("%s dns list without zone = %v (exit %d)", tree, err, ExitCodeFor(err))
		}
	}
	// A group without a subcommand still prints its help.
	if stdout, _, err := run(t, cfgPath, "dns"); err != nil || !strings.Contains(stdout, "Available Commands:") {
		t.Errorf("bare `dns` = %v\n%s", err, stdout)
	}
	// The global -p shorthand works on auth login/logout.
	if _, _, err := run(t, cfgPath, "auth", "logout", "-p", "nope"); ExitCodeFor(err) != ExitNotFound {
		t.Errorf("auth logout -p nope = %v (exit %d)", err, ExitCodeFor(err))
	}
}

func TestHelpGroupsAndFlagUsages(t *testing.T) {
	_, cfgPath := setup(t, false)
	stdout, _, err := run(t, cfgPath, "--help")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "Additional Commands:") {
		t.Errorf("core commands fell into cobra's fallback group:\n%s", stdout)
	}
	core := strings.Index(stdout, "Commands:")
	plat := strings.Index(stdout, "Platform-specific Commands:")
	if core < 0 || plat < 0 || core > plat {
		t.Errorf("group order wrong (core %d, platform %d):\n%s", core, plat, stdout)
	}
	// pflag reads text between backticks as the value placeholder, so no
	// flag usage anywhere in the tree may contain one.
	rt := app.New(app.Flags{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if strings.Contains(f.Usage, "`") {
				t.Errorf("%s --%s: usage contains backticks: %q", c.CommandPath(), f.Name, f.Usage)
			}
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(NewRoot(rt))
}

func TestSyncFailureExitsNonZero(t *testing.T) {
	_, cfgPath := setup(t, true)
	fc := client("a")
	fc.zones = []platform.Zone{{ID: "z1", Name: "example.com"}}
	fc.syncErrs = map[platform.ResourceType]error{platform.ResDomain: errors.New("registrar unavailable")}

	stdout, _, err := run(t, cfgPath, "sync", "-o", "json")
	if err == nil || !strings.Contains(err.Error(), "1 resource set of 3 failed to sync: cf/a domain") {
		t.Fatalf("sync with a failing set = %v, want an error", err)
	}
	var reports []app.SyncReport
	if json.Unmarshal([]byte(stdout), &reports) != nil || len(reports) != 3 {
		t.Fatalf("reports = %q", stdout)
	}
	if _, _, err := run(t, cfgPath, "domain", "index"); err == nil {
		t.Error("domain index with a failing set must not exit 0")
	}
}

func TestInventoryPathHonoursEnv(t *testing.T) {
	dir, cfgPath := setup(t, false)
	stdout, _, err := run(t, cfgPath, "inventory", "path")
	if err != nil || strings.TrimSpace(stdout) != filepath.Join(dir, "inventory.db") {
		t.Errorf("default path = %q, %v", stdout, err)
	}
	custom := filepath.Join(t.TempDir(), "x.db")
	t.Setenv("POLYCTL_INVENTORY_DB", custom)
	stdout, _, err = run(t, cfgPath, "inventory", "path")
	if err != nil || strings.TrimSpace(stdout) != custom {
		t.Errorf("env path = %q, %v", stdout, err)
	}
}

func TestDomainInfoErrors(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	// Both lookups miss: one message.
	_, _, err := run(t, cfgPath, "domain", "get", "nothere.org")
	if !errors.Is(err, app.ErrDomainUnknown) || !foundNothing(err) {
		t.Fatalf("double miss = %v (exit %d)", err, ExitCodeFor(err))
	}
	if n := strings.Count(err.Error(), app.ErrDomainUnknown.Error()); n != 1 || !strings.Contains(err.Error(), "neither a registered domain nor a DNS zone") {
		t.Errorf("double miss message = %q", err)
	}
	// An ambiguous zone keeps its own exit code even when the registrar misses.
	db := openInventory(t, dir)
	if err := db.Replace(context.Background(), inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResZone},
		app.ZoneResources([]platform.Zone{{ID: "z1", Name: "example.com"}, {ID: "z2", Name: "example.com"}}), time.Hour); err != nil {
		t.Fatal(err)
	}
	db.Close()
	_, _, err = run(t, cfgPath, "domain", "info", "example.com", "--offline")
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || ExitCodeFor(err) != ExitAmbiguous {
		t.Errorf("ambiguous zone = %v (exit %d)", err, ExitCodeFor(err))
	}
}

func TestAuthStatusOfflineReportsUnverified(t *testing.T) {
	_, cfgPath := setup(t, true)
	stdout, _, err := run(t, cfgPath, "auth", "status", "--offline", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []statusRow
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("rows = %q, %v", stdout, err)
	}
	if !rows[0].OK || rows[0].Verified || rows[0].Identity != nil {
		t.Errorf("row = %+v, want ok, unverified, no identity", rows[0])
	}
	stdout, _, err = run(t, cfgPath, "auth", "status", "--offline")
	if err != nil || !strings.Contains(stdout, "present (not verified)") {
		t.Errorf("table = %q, %v", stdout, err)
	}
}

func TestAuthLoginSecretOptionFromStdin(t *testing.T) {
	_, cfgPath := setup(t, false)
	var out, errb bytes.Buffer
	code := Main([]string{"--config-dir", filepath.Dir(cfgPath), "auth", "login", string(fakePlatform), "--set", "token=-"}, strings.NewReader("from-stdin\n"), &out, &errb)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if strings.Contains(errb.String(), "process listings") {
		t.Errorf("stdin value must not trigger the argv warning: %s", errb.String())
	}
	errb.Reset()
	code = Main([]string{"--config-dir", filepath.Dir(cfgPath), "auth", "login", string(fakePlatform), "--set", "token=plain"}, strings.NewReader(""), &out, &errb)
	if code != ExitOK || !strings.Contains(errb.String(), "process listings") {
		t.Errorf("exit %d, stderr %q: --set token=... must warn", code, errb.String())
	}
}

// A config directory or file that cannot be created or read is an I/O
// failure (exit code 1), not a usage error; a config file that does not
// parse is one (exit code 2).
func TestConfigIOErrorsAreNotUsageErrors(t *testing.T) {
	setup(t, false)
	base := t.TempDir()
	// config.yaml is a directory: it exists but cannot be read.
	unreadable := filepath.Join(base, "unreadable")
	if err := os.MkdirAll(filepath.Join(unreadable, config.FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	// The parent of --config-dir is a file: the directory cannot be made.
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(base, "broken")
	if err := os.MkdirAll(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, config.FileName), []byte("output: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dir  string
		want int
	}{
		{unreadable, ExitError},
		{filepath.Join(file, "sub"), ExitError},
		{broken, ExitUsage},
	} {
		var out, errb bytes.Buffer
		code := Main([]string{"--config-dir", c.dir, "auth", "list"}, strings.NewReader(""), &out, &errb)
		if code != c.want {
			t.Errorf("--config-dir %s: exit %d, want %d (stderr %q)", c.dir, code, c.want, errb.String())
		}
		if c.want == ExitError && strings.Contains(errb.String(), "usage error") {
			t.Errorf("--config-dir %s: stderr %q calls an I/O failure a usage error", c.dir, errb.String())
		}
	}
}

// domain which, domain list and completion leave out index rows of an
// account that is no longer in the config, as routing does.
func TestDomainCommandsIgnoreRowsOfRemovedAccounts(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	db := openInventory(t, dir)
	if err := db.Replace(context.Background(), inventory.Set{Platform: fakePlatform, Profile: "old", Type: platform.ResZone},
		app.ZoneResources([]platform.Zone{{ID: "z-old", Name: "example.com"}, {ID: "z-gone", Name: "gone.com"}}), time.Hour); err != nil {
		t.Fatal(err)
	}
	db.Close()

	stdout, _, err := run(t, cfgPath, "domain", "which", "www.example.com", "--offline", "-o", "json")
	if err != nil || strings.Contains(stdout, "old") || !strings.Contains(stdout, "z1") {
		t.Errorf("which example.com = %q, %v", stdout, err)
	}
	if _, _, err := run(t, cfgPath, "domain", "which", "gone.com", "--offline"); !errors.Is(err, app.ErrDomainUnknown) {
		t.Errorf("which gone.com = %v, want ErrDomainUnknown", err)
	}
	stdout, _, err = run(t, cfgPath, "domain", "list", "-o", "json")
	var entries []inventory.IndexEntry
	if err != nil || json.Unmarshal([]byte(stdout), &entries) != nil || len(entries) != 1 || entries[0].Profile != "a" {
		t.Errorf("domain list = %q, %v", stdout, err)
	}
	stdout, _, err = run(t, cfgPath, "__complete", "domain", "which", "")
	if err != nil || strings.Contains(stdout, "gone.com") || !strings.Contains(stdout, "example.com") {
		t.Errorf("completion = %q, %v", stdout, err)
	}
}

// domain list says where each domain is: its profile, platform and account
// are columns whatever the rows share. The kind is a column only when the
// list holds both kinds, and is never in the heading.
func TestDomainListSaysWhereADomainIs(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	ctx := context.Background()
	db := openInventory(t, dir)
	// A platform with several accounts per login stores the account as
	// the parent of the zone; z3 is a row that names none.
	zones := app.ZoneResources([]platform.Zone{{ID: "z1", Name: "example.com"}, {ID: "z2", Name: "example.net"}, {ID: "z3", Name: "example.org"}})
	zones[0].ParentID, zones[1].ParentID = "Acme", "Beta"
	err := db.Replace(ctx, inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResZone}, zones, time.Hour)
	if err == nil {
		err = db.Replace(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResZone},
			app.ZoneResources([]platform.Zone{{ID: "example.io", Name: "example.io"}}), time.Hour)
	}
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	// The login of profile a names no account of its own: example.org is
	// an entry whose account nothing stored says.
	cfg := loadConfig(t, cfgPath)
	delete(cfg.Profiles["a"].Platforms[fakePlatform].Metadata, "account")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := run(t, cfgPath, "domain", "list")
	want := "" +
		"DOMAIN       PROFILE  PLATFORM  ACCOUNT\n" +
		"example.com  a        cf        Acme\n" +
		"example.io   b        godaddy   acct-b\n" +
		"example.net  a        cf        Beta\n" +
		"example.org  a        cf        -\n"
	// The login nothing was indexed of is named, as its domains are missing.
	if err != nil || stdout != want || stderr != "4 entries in the domain index\n"+
		"note: domains may be missing, as these logins are not indexed yet or have changed since: godaddy/a\n  to read them: polyctl domain list --refresh\n" {
		t.Errorf("domain list = %v\n%s%s", err, stdout, stderr)
	}
	// Narrowed to one account, the columns stay: the list is read for them.
	stdout, stderr, err = run(t, cfgPath, "domain", "list", "--profile", "b")
	if err != nil || stdout != "DOMAIN      PROFILE  PLATFORM  ACCOUNT\nexample.io  b        godaddy   acct-b\n" ||
		stderr != "1 entry in the domain index\n" {
		t.Errorf("domain list --profile b = %q, %q, %v", stdout, stderr, err)
	}
	// So is one whose accounts changed after it was indexed.
	db = openInventory(t, dir)
	err = db.ExpireSet(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResZone})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, stderr, err = run(t, cfgPath, "domain", "list", "--profile", "b"); err != nil || !strings.Contains(stderr, "have changed since: godaddy/b\n") {
		t.Errorf("domain list of a set marked due = %q, %v", stderr, err)
	}
	// json and yaml carry the account, "" when it is not known.
	stdout, _, err = run(t, cfgPath, "domain", "list", "-o", "json")
	var entries []inventory.IndexEntry
	if err != nil || json.Unmarshal([]byte(stdout), &entries) != nil || len(entries) != 4 || entries[0].Account != "Acme" || entries[1].Account != "acct-b" ||
		entries[3].Account != "" || strings.Count(stdout, `"account": `) != 4 {
		t.Errorf("domain list -o json = %v\n%s", err, stdout)
	}
	if stdout, _, err = run(t, cfgPath, "domain", "list", "-o", "yaml"); err != nil || !strings.Contains(stdout, "account: Acme\n") {
		t.Errorf("domain list -o yaml = %v\n%s", err, stdout)
	}
	// domain which answers the same question with the same column.
	stdout, stderr, err = run(t, cfgPath, "domain", "which", "www.example.net", "--offline")
	lines := strings.Split(stdout, "\n")
	if err != nil || len(lines) != 3 || strings.Join(strings.Fields(lines[0]), "|") != "DOMAIN|KIND|PROFILE|PLATFORM|ACCOUNT|RESOURCE|ID|INDEXED" ||
		strings.Join(strings.Fields(lines[1])[:6], "|") != "example.net|zone|a|cf|Beta|z2" || stderr != "1 owner of www.example.net\n" {
		t.Errorf("domain which = %q, %q, %v", stdout, stderr, err)
	}
	if stdout, _, err = run(t, cfgPath, "domain", "which", "example.org", "--offline"); err != nil || strings.Join(strings.Fields(stdout)[8:14], "|") != "example.org|zone|a|cf|-|z3" {
		t.Errorf("domain which of an entry without account = %q, %v", stdout, err)
	}
	if stdout, _, err = run(t, cfgPath, "domain", "which", "example.org", "--offline", "-o", "json"); err != nil || !strings.Contains(stdout, `"account": ""`) {
		t.Errorf("domain which -o json = %q, %v", stdout, err)
	}
}

// A name that is a registered domain and a DNS zone of one account is two
// rows that only the kind tells apart: KIND is a column then. The
// registration says when it ends.
func TestDomainListShowsKindWhenBothKinds(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	ctx := context.Background()
	db := openInventory(t, dir)
	err := db.Replace(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResZone},
		app.ZoneResources([]platform.Zone{{ID: "example.org", Name: "example.org"}}), time.Hour)
	if err == nil {
		err = db.Replace(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResDomain},
			app.DomainResources([]platform.Domain{{Name: "example.org", ExpiresAt: "2027-03-09T10:00:00Z"}}), time.Hour)
	}
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := run(t, cfgPath, "domain", "list", "--profile", "b")
	want := "" +
		"DOMAIN       KIND    PROFILE  PLATFORM  ACCOUNT  EXPIRES\n" +
		"example.org  domain  b        godaddy   acct-b   2027-03-09\n" +
		"example.org  zone    b        godaddy   acct-b   -\n"
	if err != nil || stdout != want || stderr != "2 entries in the domain index\n" {
		t.Errorf("domain list = %v\n%s%s", err, stdout, stderr)
	}
	// json has the time as the registrar writes it, and nothing for a zone.
	stdout, _, err = run(t, cfgPath, "domain", "list", "-o", "json")
	if err != nil || strings.Count(stdout, `"expires_at"`) != 1 || !strings.Contains(stdout, `"expires_at": "2027-03-09T10:00:00Z"`) {
		t.Errorf("domain list -o json = %v\n%s", err, stdout)
	}
}

// Two zones of one name in one account are two rows that only the resource
// id tells apart: it is a column then, on every row.
func TestDomainListShowsTheIDOfSameNames(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	db := openInventory(t, dir)
	err := db.Replace(context.Background(), inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResZone},
		app.ZoneResources([]platform.Zone{{ID: "z1", Name: "example.org"}, {ID: "z2", Name: "example.org"}, {ID: "z3", Name: "example.net"}}), time.Hour)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := run(t, cfgPath, "domain", "list")
	want := "" +
		"DOMAIN       PROFILE  PLATFORM  ACCOUNT  RESOURCE ID\n" +
		"example.net  b        godaddy   acct-b   z3\n" +
		"example.org  b        godaddy   acct-b   z1\n" +
		"example.org  b        godaddy   acct-b   z2\n"
	if err != nil || stdout != want {
		t.Errorf("domain list = %v\n%s%s", err, stdout, stderr)
	}
}
