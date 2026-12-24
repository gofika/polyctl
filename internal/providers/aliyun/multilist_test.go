package aliyun

import (
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// newMultiHarness is the harness with a login of the aliyun CLI (no key
// stored) whose config reaches accounts 1001 (profile a, cn-beijing) and
// 1002 (profile b, cn-shanghai): every request answers by its key.
func newMultiHarness(t *testing.T, flags app.Flags, meta map[string]string) *harness {
	t.Helper()
	h := newHarness(t, flags)
	t.Setenv("ALIBABA_CLOUD_ROLE_ARN", "")
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"profiles":[
 {"name":"a","mode":"AK","access_key_id":"LTAIa","access_key_secret":"s","region_id":"cn-beijing"},
 {"name":"b","mode":"AK","access_key_id":"LTAIb","access_key_secret":"s","region_id":"cn-shanghai"}]}`))
	cfg, err := h.rt.Config()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN}
	for k, v := range meta {
		m[k] = v
	}
	cfg.Profiles["ali"].Platforms[platform.Aliyun].Metadata = m
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	// No key is stored, as auth login stores it: the login reads the CLI
	// config.
	if err := creds.NewFile(h.rt.Flags.ConfigDir).Set(creds.Key("ali", string(platform.Aliyun)), map[string]string{}); err != nil {
		t.Fatal(err)
	}
	h.api.on("GetCallerIdentity", func(q url.Values) (int, any) {
		id := map[string]string{"LTAIa": "1001", "LTAIb": "1002"}[q.Get("AccessKeyId")]
		return 200, map[string]any{"AccountId": id, "Arn": "acs:ram::" + id + ":user/dev", "IdentityType": "RAMUser"}
	})
	h.api.on("DescribeInstances", func(q url.Values) (int, any) {
		return 200, instancesBody(q.Get("RegionId"), "i-"+q.Get("AccessKeyId"))
	})
	h.api.on("DescribeDomains", func(q url.Values) (int, any) {
		name := map[string]string{"LTAIa": "a.example", "LTAIb": "b.example"}[q.Get("AccessKeyId")]
		return 200, map[string]any{"TotalCount": 1, "Domains": map[string]any{"Domain": []map[string]any{{"DomainName": name, "DomainId": name}}}}
	})
	h.api.on("DescribeDomainInfo", func(q url.Values) (int, any) {
		name := map[string]string{"LTAIa": "a.example", "LTAIb": "b.example"}[q.Get("AccessKeyId")]
		if q.Get("DomainName") != name {
			return 400, apiErr("InvalidDomainName.NoExist", "no such domain")
		}
		return 200, map[string]any{"DomainName": name, "DomainId": name}
	})
	h.api.on("DescribeDomainRecords", func(q url.Values) (int, any) {
		return 200, map[string]any{"TotalCount": 1, "DomainRecords": map[string]any{"Record": []map[string]any{
			{"RecordId": "r-" + q.Get("AccessKeyId"), "RR": "www", "Type": "A", "Value": "192.0.2.1", "TTL": 600, "Line": "default", "Status": "ENABLE"}}}}
	})
	return h
}

// The instance list of a login of several accounts shows every enabled
// account, each in the region of its profile, with the ACCOUNT column and
// the account in JSON; --account keeps one account, a disabled one is left
// out.
func TestMultiAccountInstanceList(t *testing.T) {
	h := newMultiHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, w := range []string{"ACCOUNT", "i-LTAIa", "i-LTAIb", "cn-beijing-a", "cn-shanghai-a"} {
		if !strings.Contains(out, w) {
			t.Errorf("stdout lacks %q:\n%s", w, out)
		}
	}
	if !strings.Contains(out, "\na ") && !strings.Contains(out, "\na  ") {
		t.Errorf("no row named by profile a:\n%s", out)
	}
}

func TestMultiAccountInstanceListOfOneAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("ecs", "instance", "list", "--account", "b"); err != nil {
		t.Fatal(err)
	}
	var got []listedInstance
	h.jsonOut(&got)
	if len(got) != 1 || got[0].ID != "i-LTAIb" || got[0].Account != "1002" || got[0].Region != "cn-shanghai" {
		t.Errorf("--account b: %+v", got)
	}
}

// What an account has in the region the list shows of another one is not
// taken for shown.
func TestMultiAccountListNotesOtherRegions(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	h.api.on("DescribeRegions", regionsBody("cn-beijing", "cn-shanghai"))
	h.api.on("DescribeInstances", func(q url.Values) (int, any) {
		r := q.Get("RegionId")
		return 200, instancesBody(r, "i-"+q.Get("AccessKeyId")+"-"+r)
	})
	if err := h.run("ecs", "instance", "list", "--region", "all"); err != nil {
		t.Fatal(err)
	}
	var got []listedInstance
	h.jsonOut(&got)
	if len(got) != 4 || strings.Contains(h.stderr.String(), "note:") {
		t.Errorf("every region = %+v\n%s", got, h.stderr.String())
	}
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&got)
	if len(got) != 2 || !strings.Contains(h.stderr.String(), "holds 2 more instances in cn-beijing, cn-shanghai; --region all lists every region\n") {
		t.Errorf("default regions = %+v\n%s", got, h.stderr.String())
	}
}

func TestMultiAccountListLeavesDisabledOut(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, map[string]string{app.MetaDisabledAccounts: "1002"})
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var got []listedInstance
	h.jsonOut(&got)
	if len(got) != 1 || got[0].Account != "1001" {
		t.Errorf("instances %+v", got)
	}
	if err := h.run("dns", "domain", "list"); err != nil {
		t.Fatal(err)
	}
	var zones []platform.Zone
	h.jsonOut(&zones)
	if len(zones) != 1 || zones[0].Name != "a.example" || zones[0].Extra["account_id"] != "1001" {
		t.Errorf("zones %+v", zones)
	}
}

// The records of a DNS domain are read in the account that hosts it.
func TestMultiAccountRecordListFindsTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("dns", "record", "list", "b.example"); err != nil {
		t.Fatal(err)
	}
	var got recordList
	h.jsonOut(&got)
	if len(got.Records) != 1 || got.Records[0].ID != "r-LTAIb" {
		t.Errorf("records %+v", got.Records)
	}
	// The platform interface routes the same way.
	c, _, err := h.rt.Open(t.Context(), "ali", platform.Aliyun)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := c.(*client).ListRecords(t.Context(), "a.example")
	if err != nil || len(recs) != 1 || recs[0].ID != "r-LTAIa" {
		t.Errorf("routed records %+v, %v", recs, err)
	}
	if _, err := c.(*client).ListRecords(t.Context(), "nowhere.example"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("no account hosts it: %v", err)
	}
}

// A command whose answer belongs to no account (the public images of a
// region) never asks for an account: it reads the first enabled one, the
// next when the credentials of one are refused, or the one of --account.
func TestMultiAccountImagesNeedNoAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: true}, nil)
	var keys []string
	refused := map[string]bool{}
	h.api.on("DescribeImages", func(q url.Values) (int, any) {
		keys = append(keys, q.Get("AccessKeyId")+"@"+q.Get("RegionId"))
		if refused[q.Get("AccessKeyId")] {
			return 403, apiErr("Forbidden.RAM", "denied")
		}
		return 200, map[string]any{"TotalCount": 0, "Images": map[string]any{"Image": []map[string]any{}}}
	})
	if err := h.run("ecs", "image", "latest"); !errors.Is(err, platform.ErrNotFound) || !slices.Equal(keys, []string{"LTAIa@cn-beijing"}) {
		t.Fatalf("err = %v, keys %v; want not found from the first account", err, keys)
	}
	keys = nil
	refused["LTAIa"] = true
	if err := h.run("ecs", "image", "latest"); !errors.Is(err, platform.ErrNotFound) || !slices.Equal(keys, []string{"LTAIa@cn-beijing", "LTAIb@cn-shanghai"}) {
		t.Errorf("first account refused: %v, keys %v", err, keys)
	}
	keys = nil
	if err := h.run("ecs", "image", "latest", "--account", "1002"); !errors.Is(err, platform.ErrNotFound) || !slices.Equal(keys, []string{"LTAIb@cn-shanghai"}) {
		t.Errorf("--account 1002: %v, keys %v", err, keys)
	}
	one := newMultiHarness(t, app.Flags{NonInteractive: true}, map[string]string{app.MetaDisabledAccounts: "1001"})
	keys = nil
	one.api.on("DescribeImages", func(q url.Values) (int, any) {
		keys = append(keys, q.Get("AccessKeyId")+"@"+q.Get("RegionId"))
		return 200, map[string]any{"TotalCount": 0, "Images": map[string]any{"Image": []map[string]any{}}}
	})
	if err := one.run("ecs", "image", "latest"); !errors.Is(err, platform.ErrNotFound) || !slices.Equal(keys, []string{"LTAIb@cn-shanghai"}) {
		t.Errorf("only enabled: %v, keys %v", err, keys)
	}
}

// A disabled account named with --account is read live and not cached.
func TestMultiAccountDisabledPinnedIsNotCached(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, map[string]string{app.MetaDisabledAccounts: "1002"})
	if err := h.run("ecs", "instance", "list", "--account", "b"); err != nil {
		t.Fatal(err)
	}
	var got []listedInstance
	h.jsonOut(&got)
	if len(got) != 1 || got[0].ID != "i-LTAIb" {
		t.Errorf("instances %+v", got)
	}
	rows, err := h.db().List(t.Context(), inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResInstance})
	if err != nil || len(rows) != 0 {
		t.Errorf("cached %+v, %v", rows, err)
	}
}

// A re-login that moves an old login of one account (rows parented by a
// region alone) to the aliyun CLI config drops what the inventory cached of
// it; a row of that shape that is still there is out of the scope of a
// lookup, which then reads the accounts instead of failing with no account
// chosen.
func TestMultiAccountReLoginForgetsOneAccountRows(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	ctx := t.Context()
	set := inventory.Set{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResInstance, Scope: "cn-hangzhou"}
	old := platform.Resource{Type: platform.ResInstance, ID: "i-old", Name: "web", ParentID: "cn-hangzhou",
		Data: Instance{ID: "i-old", Name: "web", Region: "cn-hangzhou"}}
	if err := h.db().Upsert(ctx, set, old, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := h.db().Expire(ctx, platform.Aliyun, "ali"); err != nil {
		t.Fatal(err)
	}
	err := h.run("ecs", "instance", "get", "web")
	if err == nil || strings.Contains(err.Error(), "none was chosen") || !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("stale row: %v", err)
	}
	if err := h.run("ecs", "instance", "get", "n-i-LTAIb"); err != nil {
		t.Errorf("row of an account: %v", err)
	}
	// The re-login purges the profile, either way.
	if err := h.db().Upsert(ctx, set, old, time.Hour); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{metaMethod: methodCLIProfile, metaCLIProfile: "work", metaAccountID: "42", metaSite: siteCN}
	after := map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN}
	if err := (&provider{}).ForgetUncovered(ctx, h.rt, "ali", before, after); err != nil {
		t.Fatal(err)
	}
	rows, err := h.db().List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResInstance})
	if err != nil || len(rows) != 0 {
		t.Errorf("after re-login: %+v, %v", rows, err)
	}
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if err := (&provider{}).ForgetUncovered(ctx, h.rt, "ali", after, after); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.db().List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResInstance}); len(rows) != 2 {
		t.Errorf("same shape purged: %d rows", len(rows))
	}
	if err := (&provider{}).ForgetUncovered(ctx, h.rt, "ali", after, map[string]string{metaMethod: methodAccessKey}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.db().List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResInstance}); len(rows) != 0 {
		t.Errorf("to an AccessKey: %d rows", len(rows))
	}
}

// The region of every account is the region the login set: in account
// list, in the table enable and disable end with, and offline.
func TestMultiAccountRegionOfTheLogin(t *testing.T) {
	for _, offline := range []bool{false, true} {
		h := newMultiHarness(t, app.Flags{}, map[string]string{metaRegion: "ap-southeast-1"})
		if err := h.run("account", "list"); err != nil {
			t.Fatal(err)
		}
		h.rt.Flags.Offline = offline
		for _, args := range [][]string{{"account", "disable", "b"}, {"account", "enable", "b"}} {
			if err := h.run(args...); err != nil {
				t.Fatal(err)
			}
			var rows []accountRow
			h.jsonOut(&rows)
			if len(rows) != 2 {
				t.Fatalf("%v (offline %v): %+v", args, offline, rows)
			}
			for _, r := range rows {
				if r.Region != "ap-southeast-1" {
					t.Errorf("%v (offline %v): %+v", args, offline, r)
				}
			}
		}
	}
}

// withBrokenAccount adds to the CLI config of the harness a profile o of
// account 1003 whose credentials cannot be read (its OIDC token file is
// gone), which the memo remembers as checked.
func withBrokenAccount(t *testing.T, h *harness) {
	t.Helper()
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"profiles":[
 {"name":"a","mode":"AK","access_key_id":"LTAIa","access_key_secret":"s","region_id":"cn-beijing"},
 {"name":"b","mode":"AK","access_key_id":"LTAIb","access_key_secret":"s","region_id":"cn-shanghai"},
 {"name":"o","mode":"OIDC","oidc_token_file":`+jsonString(t, filepath.Join(t.TempDir(), "gone"))+`,"oidc_provider_arn":"acs:ram::1003:oidc-provider/x","ram_role_arn":"acs:ram::1003:role/x","region_id":"cn-hangzhou"}]}`))
	now := time.Now()
	platform.WriteReachMemo(t.Context(), h.rt.Memo(platform.Aliyun, "ali"), map[string]platform.ReachState{
		"a": {Name: "a", Account: "1001", Region: "cn-beijing", CheckedAt: now},
		"b": {Name: "b", Account: "1002", Region: "cn-shanghai", CheckedAt: now},
		"o": {Name: "o", Account: "1003", Region: "cn-hangzhou", CheckedAt: now},
	})
}

// An account whose credentials cannot be read is a warning in a regional
// list: the other accounts are still listed.
func TestMultiAccountListSkipsAnAccountWithoutCredentials(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	withBrokenAccount(t, h)
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var got []listedInstance
	h.jsonOut(&got)
	if len(got) != 2 {
		t.Errorf("instances %+v", got)
	}
	if !strings.Contains(h.stderr.String(), "warning: aliyun/ali, account o (1003), region cn-hangzhou: ") {
		t.Errorf("no warning about account 1003:\n%s", h.stderr.String())
	}
}

// A disabled account named with --account is read live by the lists that
// cover every region too (DNS domains here), and nothing of it is cached.
func TestMultiAccountDisabledPinnedAccountList(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, map[string]string{app.MetaDisabledAccounts: "1002"})
	if err := h.run("dns", "domain", "list", "--account", "b"); err != nil {
		t.Fatal(err)
	}
	var zones []platform.Zone
	h.jsonOut(&zones)
	if len(zones) != 1 || zones[0].Name != "b.example" || zones[0].Extra["account_id"] != "1002" {
		t.Errorf("zones %+v", zones)
	}
	rows, err := h.db().List(t.Context(), inventory.Query{Platform: platform.Aliyun, Profile: "ali", Type: platform.ResZone})
	if err != nil || slices.ContainsFunc(rows, func(r inventory.Resource) bool { return rowAccount(r) == "1002" }) {
		t.Errorf("cached %+v, %v", rows, err)
	}
	if err := h.run("dns", "domain", "list", "--account", "a"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&zones)
	if len(zones) != 1 || zones[0].Name != "a.example" {
		t.Errorf("--account a: %+v", zones)
	}
}

// whoami of a login of several accounts answers for the first enabled
// account that works: one whose key is refused is named in
// extra.failed_accounts, and the login fails only when every account
// fails.
func TestMultiAccountVerifySkipsAFailingAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("account", "list"); err != nil {
		t.Fatal(err)
	}
	refused := map[string]bool{"LTAIa": true}
	h.api.on("GetCallerIdentity", func(q url.Values) (int, any) {
		key := q.Get("AccessKeyId")
		if refused[key] {
			return 400, apiErr("InvalidAccessKeyId.Inactive", "Specified access key is disabled.")
		}
		id := map[string]string{"LTAIa": "1001", "LTAIb": "1002"}[key]
		return 200, map[string]any{"AccountId": id, "Arn": "acs:ram::" + id + ":user/dev", "IdentityType": "RAMUser"}
	})
	c, _, err := h.rt.Open(t.Context(), "ali", platform.Aliyun)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Verify(t.Context())
	if err != nil || id.Account != "1002" || id.Extra["failed_accounts"] != "1001" || id.Extra["cli_profile"] != "b" {
		t.Fatalf("one account refused: %+v, %v", id, err)
	}
	refused["LTAIb"] = true
	c, _, err = h.rt.Open(t.Context(), "ali", platform.Aliyun)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(t.Context()); err == nil || !strings.Contains(err.Error(), "InvalidAccessKeyId.Inactive") {
		t.Errorf("every account refused: %v", err)
	}
}

// An enabled account named with --account is served from the inventory,
// as without --account: a profile of it that cannot be used for a while
// does not stop a list whose rows are fresh.
func TestMultiAccountEnabledPinnedAccountListUsesTheInventory(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("dns", "domain", "list"); err != nil {
		t.Fatal(err)
	}
	// A new run, with profile b in a mode polyctl cannot use.
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"profiles":[
 {"name":"a","mode":"AK","access_key_id":"LTAIa","access_key_secret":"s","region_id":"cn-beijing"},
 {"name":"b","mode":"CloudSSO","region_id":"cn-shanghai"}]}`))
	flags := h.rt.Flags
	h.rt = app.New(flags, strings.NewReader(""), h.stdout, h.stderr)
	if err := h.rt.Init(); err != nil {
		t.Fatal(err)
	}
	// The cleanup closes this runtime, not the one h.rt names at the end.
	rt := h.rt
	t.Cleanup(func() { _ = rt.Close() })
	if err := h.run("dns", "domain", "list", "--account", "b"); err != nil {
		t.Fatalf("--account b with fresh rows: %v", err)
	}
	var zones []platform.Zone
	h.jsonOut(&zones)
	if len(zones) != 1 || zones[0].Name != "b.example" {
		t.Errorf("zones %+v", zones)
	}
}

// An --account the login does not reach is not found (exit code 4) even
// when the rows of the list are fresh: it does not list nothing.
func TestMultiAccountUnknownPinnedAccountListIsNotFound(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("dns", "domain", "list"); err != nil {
		t.Fatal(err)
	}
	h.stdout.Reset()
	err := h.run("dns", "domain", "list", "--account", "nosuch")
	if !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("--account nosuch: %v, stdout %q", err, h.stdout.String())
	}
}

// A list without rows has no ACCOUNT column: its title names the account
// when the list is of one only.
func TestMultiAccountEmptyListNamesTheAccount(t *testing.T) {
	for _, tc := range []struct {
		meta map[string]string
		args []string
		want string
	}{
		{nil, []string{"instance", "list"}, "no instances via aliyun/ali, regions cn-beijing, cn-shanghai\n"},
		{nil, []string{"instance", "list", "--account", "b"}, "no instances via aliyun/ali, account b (1002), region cn-shanghai\n"},
		{map[string]string{app.MetaDisabledAccounts: "1002"}, []string{"security-group", "list"}, "no security groups via aliyun/ali, account a (1001), region cn-beijing\n"},
		{nil, []string{"vpc", "list", "--account", "1002"}, "no VPCs via aliyun/ali, account b (1002), region cn-shanghai\n"},
	} {
		h := newMultiHarness(t, app.Flags{Output: "table"}, tc.meta)
		h.api.on("DescribeInstances", func(q url.Values) (int, any) { return 200, map[string]any{"TotalCount": 0} })
		h.api.on("DescribeSecurityGroups", func(q url.Values) (int, any) { return 200, map[string]any{"TotalCount": 0} })
		h.api.on("DescribeVpcs", func(q url.Values) (int, any) { return 200, map[string]any{"TotalCount": 0} })
		args := append([]string{"ecs"}, tc.args...)
		if tc.args[0] == "vpc" {
			args = append([]string{"vpc"}, tc.args...)
		}
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if got := h.stderr.String(); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.args, got, tc.want)
		}
	}
}
