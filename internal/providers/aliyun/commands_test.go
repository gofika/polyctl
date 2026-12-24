package aliyun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// aliAccount is the account the harness configures.
var aliAccount = config.AccountRef{Profile: "ali", Platform: platform.Aliyun}

// harness is a Runtime with one aliyun account (profile "ali", region cn-shanghai)
// whose requests go to a fake API.
type harness struct {
	t      *testing.T
	rt     *app.Runtime
	api    *fakeAPI
	stdout *bytes.Buffer
	stderr *bytes.Buffer
}

func newHarness(t *testing.T, flags app.Flags) *harness {
	t.Helper()
	f := newFakeAPI(t)
	withFakeEndpoint(t, f)
	dir := inventorytest.TempDir(t)
	t.Setenv(config.EnvConfigDir, dir)
	t.Setenv("POLYCTL_CREDENTIAL_STORE", "file")
	t.Setenv("POLYCTL_INVENTORY_DB", "")
	t.Setenv("POLYCTL_OUTPUT", "")

	cfgPath := filepath.Join(dir, "config.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CredentialStore = "file"
	cfg.Profiles = map[string]*config.Profile{
		"ali": {Platforms: map[platform.ID]*config.Account{
			platform.Aliyun: {Metadata: map[string]string{metaRegion: "cn-shanghai"}},
		}},
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := creds.NewFile(dir).Set(creds.Key("ali", string(platform.Aliyun)), map[string]string{secretKeyID: "LTAItestkeyid000", secretKeySecret: "testsecret"}); err != nil {
		t.Fatal(err)
	}
	flags.ConfigDir = filepath.Dir(cfgPath)
	if flags.Output == "" {
		flags.Output = "json"
	}
	h := &harness{t: t, api: f, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	h.rt = app.New(flags, strings.NewReader(""), h.stdout, h.stderr)
	if err := h.rt.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// The cleanup closes this runtime, not the one h.rt names at the end.
	rt := h.rt
	t.Cleanup(func() { _ = rt.Close() })
	return h
}

func (h *harness) db() *inventory.DB {
	h.t.Helper()
	db, err := h.rt.DB()
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

// run executes `polyctl aliyun <args>` and returns the error.
func (h *harness) run(args ...string) error {
	h.t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	cmd := Command(h.rt)
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	return cmd.ExecuteContext(context.Background())
}

func (h *harness) jsonOut(v any) {
	h.t.Helper()
	if err := json.Unmarshal(h.stdout.Bytes(), v); err != nil {
		h.t.Fatalf("stdout is not JSON: %v\n%s", err, h.stdout.String())
	}
}

func domainListBody(names ...string) map[string]any {
	var items []map[string]any
	for _, n := range names {
		items = append(items, map[string]any{"DomainName": n, "DomainStatus": "3", "DnsList": map[string]any{"Dns": []string{"ns1.x", "ns2.x"}}})
	}
	return map[string]any{"TotalPageNum": 1, "CurrentPageNum": 1, "NextPage": false, "Data": map[string]any{"Domain": items}}
}

func instancesBody(region string, ids ...string) map[string]any {
	var items []map[string]any
	for _, id := range ids {
		items = append(items, map[string]any{"InstanceId": id, "InstanceName": "n-" + id, "Status": "Running", "RegionId": region, "ZoneId": region + "-a"})
	}
	return map[string]any{"TotalCount": len(items), "Instances": map[string]any{"Instance": items}}
}

// regionsBody answers DescribeRegions with ids.
func regionsBody(ids ...string) func(url.Values) (int, any) {
	var items []map[string]any
	for _, id := range ids {
		items = append(items, map[string]any{"RegionId": id})
	}
	return func(url.Values) (int, any) {
		return 200, map[string]any{"Regions": map[string]any{"Region": items}}
	}
}

// The lists are of the region of the login and say when the inventory holds
// more; --region all lists every region.
func TestListsOfEveryRegion(t *testing.T) {
	h := newHarness(t, app.Flags{Output: "table"})
	h.api.on("DescribeRegions", regionsBody("cn-shanghai", "cn-beijing", "cn-hongkong"))
	h.api.on("DescribeInstances", func(q url.Values) (int, any) {
		if r := q.Get("RegionId"); r != "cn-hongkong" {
			return 200, instancesBody(r, "i-"+r)
		}
		return 200, instancesBody("cn-hongkong")
	})
	h.api.on("DescribeEipAddresses", func(q url.Values) (int, any) {
		r := q.Get("RegionId")
		e := map[string]any{"AllocationId": "eip-" + r, "IpAddress": "203.0.113.7", "Status": "Available", "RegionId": r}
		if r == "cn-beijing" {
			e["InstanceId"], e["Status"] = "i-cn-beijing", "InUse"
		}
		return 200, map[string]any{"TotalCount": 1, "EipAddresses": map[string]any{"EipAddress": []map[string]any{e}}}
	})
	const more = "note: the inventory of aliyun/ali holds %s; --region all lists every region\n"
	for _, c := range []struct {
		args string
		rows int
		says string
	}{
		// Nothing is known of the other regions yet.
		{"ecs instance list", 1, ""},
		{"ecs instance list --region all", 2, ""},
		{"ecs instance list", 1, fmt.Sprintf(more, "1 more instance in cn-beijing")},
		{"ecs instance list --region cn-beijing", 1, ""},
		{"eip address list --region all", 3, ""},
		{"eip address list", 1, fmt.Sprintf(more, "2 more EIPs in cn-beijing, cn-hongkong")},
		{"eip address list --unused", 1, fmt.Sprintf(more, "1 more EIP in cn-hongkong")},
		{"eip address list --unused --region all", 2, ""},
	} {
		if err := h.run(strings.Fields(c.args)...); err != nil {
			t.Fatalf("%s: %v", c.args, err)
		}
		if n := strings.Count(strings.TrimSpace(h.stdout.String()), "\n"); n != c.rows {
			t.Errorf("%s: %d rows, want %d\n%s", c.args, n, c.rows, h.stdout.String())
		}
		if s := h.stderr.String(); strings.Contains(s, "note:") != (c.says != "") || !strings.Contains(s, c.says) {
			t.Errorf("%s says %q, want %q", c.args, s, c.says)
		}
		// The title or the column says the region, not both.
		if s := h.stderr.String(); strings.HasPrefix(c.args, "eip") && strings.Contains(h.stdout.String(), "REGION") == strings.Contains(s, "region cn-") {
			t.Errorf("%s: %s%s", c.args, s, h.stdout.String())
		}
	}
}

func TestSyncAccountKeepsDomainsWhenRegistrarForbidden(t *testing.T) {
	h := newHarness(t, app.Flags{})
	ctx := context.Background()
	set := inventory.Set{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResDomain}
	// A previous sync recorded one registered domain.
	if err := h.db().Replace(ctx, set, app.DomainResources([]platform.Domain{{Name: "kept.example", Nameservers: []string{"ns1.x"}}}), time.Hour); err != nil {
		t.Fatal(err)
	}
	before, err := h.db().GetState(ctx, set)
	if err != nil || before == nil {
		t.Fatalf("state before = %v, %v", before, err)
	}

	h.api.on("DescribeDomains", func(q url.Values) (int, any) {
		return 200, map[string]any{"TotalCount": 1, "Domains": map[string]any{"Domain": []map[string]any{{"DomainName": "zone.example"}}}}
	})
	h.api.on("DescribeDomainRecords", func(q url.Values) (int, any) {
		return 200, map[string]any{"TotalCount": 0, "DomainRecords": map[string]any{"Record": []map[string]any{}}}
	})
	h.api.on("QueryDomainList", func(q url.Values) (int, any) {
		return 403, apiErr("Forbidden.RAM", "User not authorized to operate on the specified resource")
	})
	h.api.on("DescribeInstances", func(q url.Values) (int, any) { return 200, instancesBody(q.Get("RegionId"), "i-1") })

	reports, err := h.rt.SyncAccount(ctx, aliAccount, nil)
	if err != nil {
		t.Fatalf("SyncAccount must not abort on a RAM denial: %v", err)
	}
	byType := map[platform.ResourceType]app.SyncReport{}
	for _, r := range reports {
		byType[r.Type] = r
	}
	if r := byType[platform.ResDomain]; !strings.Contains(r.Error, "Forbidden.RAM") {
		t.Errorf("domain report should carry the denial, got %+v", r)
	}
	if r, ok := byType[platform.ResInstance]; !ok || r.Error != "" || r.Count != 1 {
		t.Errorf("instances must still be synced after the denial, got %+v (present %v)", r, ok)
	}
	if r := byType[platform.ResZone]; r.Error != "" || r.Count != 1 {
		t.Errorf("zone report = %+v", r)
	}

	// The registered domains and their index are untouched.
	rows, err := h.db().List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResDomain})
	if err != nil || len(rows) != 1 || rows[0].ID != "kept.example" {
		t.Errorf("domain rows after denied sync = %+v, %v; want kept.example only", rows, err)
	}
	entries, err := h.db().LookupDomain(ctx, []string{"kept.example"}, platform.ResDomain)
	if err != nil || len(entries) != 1 {
		t.Errorf("domain index after denied sync = %+v, %v", entries, err)
	}
	after, err := h.db().GetState(ctx, set)
	if err != nil || after == nil || !after.SyncedAt.Equal(before.SyncedAt) {
		t.Errorf("domain set state must not be marked fresh by a failed sync: before %+v after %+v (%v)", before, after, err)
	}

	// An authentication failure still aborts.
	h.api.on("DescribeDomains", func(q url.Values) (int, any) { return 404, apiErr("InvalidAccessKeyId.NotFound", "bad key") })
	if _, err := h.rt.SyncAccount(ctx, aliAccount, nil); !errors.Is(err, platform.ErrUnauthorized) {
		t.Errorf("bad key sync = %v, want ErrUnauthorized", err)
	}
}

func TestECSListScopesToProfileRegion(t *testing.T) {
	h := newHarness(t, app.Flags{})
	h.api.on("DescribeInstances", func(q url.Values) (int, any) {
		switch q.Get("RegionId") {
		case "cn-shanghai":
			return 200, instancesBody("cn-shanghai", "i-sh")
		case "cn-beijing":
			return 200, instancesBody("cn-beijing", "i-bj")
		}
		t.Errorf("unexpected RegionId %q", q.Get("RegionId"))
		return 400, apiErr("InvalidRegionId.NotFound", "")
	})
	var rows []listedInstance

	if err := h.run("ecs", "instance", "list", "--region", "cn-beijing"); err != nil {
		t.Fatal(err)
	}
	rows = nil
	h.jsonOut(&rows)
	if len(rows) != 1 || rows[0].Region != "cn-beijing" || rows[0].ID != "i-bj" || rows[0].Cached || rows[0].Profile != "ali" {
		t.Errorf("explicit region list = %+v", rows)
	}

	// Without --region: the profile region only, labelled as such, even
	// though cn-beijing instances are cached for the profile.
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	rows = nil
	h.jsonOut(&rows)
	if len(rows) != 1 || rows[0].Region != "cn-shanghai" || rows[0].ID != "i-sh" || rows[0].Cached {
		t.Errorf("unscoped list = %+v, want only the cn-shanghai instance", rows)
	}
	if !strings.Contains(h.stderr.String(), "via aliyun/ali, region cn-shanghai") {
		t.Errorf("status line should name the resolved region: %s", h.stderr.String())
	}

	// Second run is served from the region-scoped cache.
	n := len(h.api.callsFor("DescribeInstances"))
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	rows = nil
	h.jsonOut(&rows)
	if len(rows) != 1 || !rows[0].Cached || rows[0].Region != "cn-shanghai" || rows[0].ID != "i-sh" {
		t.Errorf("cached list = %+v", rows)
	}
	if len(h.api.callsFor("DescribeInstances")) != n {
		t.Error("cached read must not call the API")
	}

	// A full sync (unscoped Replace) still serves the scoped read from cache.
	h.api.on("DescribeDomains", func(q url.Values) (int, any) {
		return 200, map[string]any{"TotalCount": 0, "Domains": map[string]any{"Domain": []map[string]any{}}}
	})
	h.api.on("QueryDomainList", func(q url.Values) (int, any) { return 200, domainListBody() })
	if _, err := h.rt.SyncAccount(context.Background(), aliAccount, nil); err != nil {
		t.Fatal(err)
	}
	n = len(h.api.callsFor("DescribeInstances"))
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	rows = nil
	h.jsonOut(&rows)
	if len(rows) != 1 || !rows[0].Cached || rows[0].ID != "i-sh" || len(h.api.callsFor("DescribeInstances")) != n {
		t.Errorf("after sync: list = %+v (api calls %d -> %d)", rows, n, len(h.api.callsFor("DescribeInstances")))
	}
}

func TestDomainGetUsesInventory(t *testing.T) {
	h := newHarness(t, app.Flags{})
	calls := 0
	h.api.on("QueryDomainByDomainName", func(q url.Values) (int, any) {
		calls++
		return 200, map[string]any{"DomainName": "d1.example", "DomainStatus": "3", "ExpirationDate": "2030-01-01 00:00:00", "DnsList": map[string]any{"Dns": []string{"ns1.x", "ns2.x"}}}
	})
	var out struct {
		Name        string   `json:"name"`
		Nameservers []string `json:"nameservers"`
		Profile     string   `json:"profile"`
		Cached      bool     `json:"cached"`
	}

	// Nothing cached: remote fetch, mirrored into the inventory.
	if err := h.run("domain", "get", "D1.Example"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&out)
	if out.Name != "d1.example" || out.Cached || out.Profile != "ali" || len(out.Nameservers) != 2 || calls != 1 {
		t.Errorf("first get = %+v (calls %d)", out, calls)
	}

	// The set is not marked fresh by an Upsert alone; a sync makes it fresh.
	h.api.on("QueryDomainList", func(q url.Values) (int, any) { return 200, domainListBody("d1.example") })
	if _, err := h.rt.SyncAccount(context.Background(), aliAccount, []platform.ResourceType{platform.ResDomain}); err != nil {
		t.Fatal(err)
	}
	if err := h.run("domain", "get", "d1.example"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&out)
	if !out.Cached || out.Name != "d1.example" || calls != 1 {
		t.Errorf("fresh set should be served from the inventory: %+v (calls %d)", out, calls)
	}
	if !strings.Contains(h.stderr.String(), "(local inventory)") {
		t.Errorf("status line should say the record is cached: %s", h.stderr.String())
	}

	// --refresh forces the registrar.
	h.rt.Flags.Refresh = true
	if err := h.run("domain", "get", "d1.example"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&out)
	if out.Cached || calls != 2 {
		t.Errorf("--refresh get = %+v (calls %d)", out, calls)
	}
	h.rt.Flags.Refresh = false

	// --offline serves the inventory and never opens the client.
	h.rt.Flags.Offline = true
	if err := h.run("domain", "get", "d1.example"); err != nil {
		t.Fatalf("offline get with cached domain: %v", err)
	}
	h.jsonOut(&out)
	if !out.Cached || out.Name != "d1.example" || calls != 2 {
		t.Errorf("offline get = %+v (calls %d)", out, calls)
	}
	if err := h.run("domain", "get", "unknown.example"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("offline get of an unknown domain = %v, want ErrNotFound", err)
	}
}

func TestDomainNSSetDoesNotCacheOnPendingTask(t *testing.T) {
	h := newHarness(t, app.Flags{})
	shortTaskWait(t)
	h.api.on("SaveBatchTaskForModifyingDomainDns", func(q url.Values) (int, any) { return 200, map[string]any{"TaskNo": "t9"} })
	h.api.on("QueryTaskDetailList", func(q url.Values) (int, any) {
		return 200, map[string]any{"Data": map[string]any{"TaskDetail": []map[string]any{{"TaskNo": "t9", "DomainName": "d1.example", "TaskStatus": "EXECUTING", "TaskStatusCode": 1}}}}
	})
	gets := 0
	h.api.on("QueryDomainByDomainName", func(q url.Values) (int, any) {
		gets++
		return 200, map[string]any{"DomainName": "d1.example", "DomainStatus": "3", "DnsList": map[string]any{"Dns": []string{"old1.x", "old2.x"}}}
	})
	err := h.run("domain", "ns", "set", "d1.example", "ns1.example.net", "ns2.example.net")
	if !errors.Is(err, ErrTaskPending) {
		t.Fatalf("pending task = %v, want ErrTaskPending", err)
	}
	if gets != 1 {
		t.Errorf("%d reads of the domain, want the one before the change: the old record must not be re-read while the task is pending", gets)
	}
	rows, _ := h.db().List(context.Background(), inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResDomain})
	if len(rows) != 0 {
		t.Errorf("nothing must be cached for a pending task, got %+v", rows)
	}

	// Once the task succeeds the fresh record is cached and printed.
	h.api.on("QueryTaskDetailList", func(q url.Values) (int, any) {
		return 200, map[string]any{"Data": map[string]any{"TaskDetail": []map[string]any{{"TaskNo": "t9", "DomainName": "d1.example", "TaskStatus": "EXECUTE_SUCCESS", "TaskStatusCode": 2}}}}
	})
	h.api.on("QueryDomainByDomainName", func(q url.Values) (int, any) {
		gets++
		ns := []string{"old1.x", "old2.x"}
		if gets > 2 {
			ns = []string{"ns1.example.net", "ns2.example.net"}
		}
		return 200, map[string]any{"DomainName": "d1.example", "DomainStatus": "3", "DnsList": map[string]any{"Dns": ns}}
	})
	if err := h.run("domain", "ns", "set", "d1.example", "ns1.example.net", "ns2.example.net"); err != nil {
		t.Fatal(err)
	}
	var out platform.Domain
	h.jsonOut(&out)
	if gets != 3 || strings.Join(out.Nameservers, ",") != "ns1.example.net,ns2.example.net" {
		t.Errorf("after success: %+v (gets %d)", out, gets)
	}
	rows, _ = h.db().List(context.Background(), inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResDomain})
	if len(rows) != 1 || rows[0].ID != "d1.example" {
		t.Errorf("new record should be cached, got %+v", rows)
	}
}

// A declined confirmation of `ecs stop` stops nothing and is not a failure:
// "nothing to do", which is exit code 0. The question belongs to the
// interactive flow.
func TestECSStopDeclinedIsNotAnError(t *testing.T) {
	t.Setenv(app.EnvNonInteractive, "") // not the developer's setting
	for _, answer := range []string{"n\n", "\n"} {
		h, f, _ := computeHarness(t, app.Flags{})
		f.addVM("i-1", "site-a", instRunning, "t", "vpc-1", "vsw-b")
		h.rt.Picker = terminalStub{t}
		h.rt.Stdin = strings.NewReader(answer)
		err := h.run("ecs", "instance", "stop", "i-1")
		if !errors.Is(err, platform.ErrNothingToDo) || !strings.Contains(err.Error(), "instance site-a was not stopped") {
			t.Errorf("answer %q: ecs stop = %v, want nothing to do", answer, err)
		}
		stderr := h.stderr.String()
		if !strings.Contains(stderr, "Stop instance site-a (Running)? It is unavailable until it is started again. (y/N)") {
			t.Errorf("answer %q: the question was not asked: %q", answer, stderr)
		}
		if strings.Contains(stderr, "requested") {
			t.Errorf("answer %q: stderr = %q", answer, stderr)
		}
		if h.stdout.Len() != 0 {
			t.Errorf("answer %q: stdout = %q, want nothing", answer, h.stdout.String())
		}
		if n := len(h.api.callsFor("StopInstance")); n != 0 {
			t.Errorf("answer %q: StopInstance was called %d time(s)", answer, n)
		}
	}
}

// The two flows of `ecs stop`: the interactive one asks, the non-interactive
// one never asks or reads stdin and needs --yes.
func TestECSStopFlows(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flags    app.Flags
		env      string // POLYCTL_NON_INTERACTIVE
		terminal bool   // a terminal is attached (the injected picker)
		stdin    string // only read by the interactive flow
		stopped  bool
		refused  bool
		asked    bool
		// unchanged: the instance is Stopped already, nothing is asked
		unchanged bool
	}{
		{name: "interactive, yes", terminal: true, stdin: "y\n", stopped: true, asked: true},
		{name: "interactive, stopped already", terminal: true, stdin: "y\n", stopped: false, unchanged: true},
		{name: "interactive, --yes", flags: app.Flags{Yes: true}, terminal: true, stopped: true},
		{name: "no terminal", refused: true},
		{name: "no terminal, --yes", flags: app.Flags{Yes: true}, stopped: true},
		{name: "--non-interactive on a terminal", flags: app.Flags{NonInteractive: true}, terminal: true, refused: true},
		{name: "--non-interactive --yes on a terminal", flags: app.Flags{NonInteractive: true, Yes: true}, terminal: true, stopped: true},
		{name: "POLYCTL_NON_INTERACTIVE on a terminal", env: "1", terminal: true, refused: true},
		{name: "POLYCTL_NON_INTERACTIVE with --yes", env: "true", flags: app.Flags{Yes: true}, terminal: true, stopped: true},
		// A dry run stops nothing: no question, no --yes needed.
		{name: "no terminal, --dry-run", flags: app.Flags{DryRun: true}},
		{name: "interactive, --dry-run", flags: app.Flags{DryRun: true}, terminal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(app.EnvNonInteractive, tc.env)
			h, f, _ := computeHarness(t, tc.flags)
			status := instRunning
			if tc.unchanged {
				status = instStopped
			}
			f.addVM("i-1", "site-a", status, "t", "vpc-1", "vsw-b")
			if tc.terminal {
				h.rt.Picker = terminalStub{t}
			}
			h.rt.Stdin = unreadStdin{t}
			if tc.asked {
				h.rt.Stdin = strings.NewReader(tc.stdin)
			}
			err := h.run("ecs", "instance", "stop", "i-1")
			stderr := h.stderr.String()
			if asked := strings.Contains(stderr, "(y/N)"); asked != tc.asked {
				t.Errorf("question asked = %v, want %v (stderr %q)", asked, tc.asked, stderr)
			}
			if tc.refused {
				if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "confirmation required: pass --yes to proceed (would stop instance i-1)") {
					t.Errorf("ecs stop = %v, want the usage error that names --yes", err)
				}
				// Refused before the account is opened: nothing was sent.
				if n := len(h.api.calls); n != 0 || stderr != "" || h.stdout.Len() != 0 {
					t.Errorf("refused: %d API call(s), stderr %q, stdout %q; want nothing", n, stderr, h.stdout.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("ecs stop = %v", err)
			}
			if n := len(h.api.callsFor("StopInstance")); (n == 1) != tc.stopped {
				t.Errorf("StopInstance was called %d time(s), stopped want %v", n, tc.stopped)
			}
			if tc.unchanged && !strings.Contains(h.stdout.String(), `"unchanged"`) {
				t.Errorf("stopped already: report = %q", h.stdout.String())
			}
			if tc.flags.DryRun && !strings.Contains(h.stdout.String(), `"would_update"`) {
				t.Errorf("dry run report = %q", h.stdout.String())
			}
		})
	}
}

// terminalStub stands in for a terminal: a Runtime with it is in the
// interactive flow. It fails the test when an arrow-key prompt is shown.
type terminalStub struct{ t *testing.T }

func (p terminalStub) Select(title string, _ []prompt.Option, _ string) (string, error) {
	p.t.Errorf("unexpected select prompt %q", title)
	return "", prompt.ErrAborted
}

func (p terminalStub) MultiSelect(title string, _ []prompt.Option) ([]string, error) {
	p.t.Errorf("unexpected multi-select prompt %q", title)
	return nil, prompt.ErrAborted
}

func (p terminalStub) Confirm(title string, _ bool) (bool, error) {
	p.t.Errorf("unexpected confirm prompt %q", title)
	return false, prompt.ErrAborted
}

func (p terminalStub) Input(title, _ string, _ func(string) error) (string, error) {
	p.t.Errorf("unexpected input prompt %q", title)
	return "", prompt.ErrAborted
}

// unreadStdin fails the test when it is read.
type unreadStdin struct{ t *testing.T }

func (r unreadStdin) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// listedInstance is a row of instance list in json: the instance, with
// the profile and whether the inventory answered.
type listedInstance struct {
	Profile string `json:"profile"`
	Cached  bool   `json:"cached"`
	Instance
}
