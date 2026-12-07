package aliyun

import (
	"errors"
	"net/url"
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
	var got instanceList
	h.jsonOut(&got)
	if len(got.Instances) != 1 || got.Instances[0].ID != "i-LTAIb" || got.Instances[0].Account != "1002" || got.Region != "cn-shanghai" {
		t.Errorf("--account b: %+v", got)
	}
}

func TestMultiAccountListLeavesDisabledOut(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, map[string]string{app.MetaDisabledAccounts: "1002"})
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var got instanceList
	h.jsonOut(&got)
	if len(got.Instances) != 1 || got.Instances[0].Account != "1001" {
		t.Errorf("instances %+v", got.Instances)
	}
	if err := h.run("dns", "domain", "list"); err != nil {
		t.Fatal(err)
	}
	var zones zoneList
	h.jsonOut(&zones)
	if len(zones.Zones) != 1 || zones.Zones[0].Name != "a.example" || zones.Zones[0].Extra["account_id"] != "1001" {
		t.Errorf("zones %+v", zones.Zones)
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

// A command that works in one account (here one that reads the images of
// a region) needs --account in scripts when several accounts are enabled
// (exit code 5), and works in the only enabled one.
func TestMultiAccountOneAccountCommands(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: true}, nil)
	var keys []string
	h.api.on("DescribeImages", func(q url.Values) (int, any) {
		keys = append(keys, q.Get("AccessKeyId")+"@"+q.Get("RegionId"))
		return 200, map[string]any{"TotalCount": 0, "Images": map[string]any{"Image": []map[string]any{}}}
	})
	err := h.run("ecs", "image", "latest")
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || len(amb.Candidates) != 2 || !strings.Contains(err.Error(), "--account") {
		t.Fatalf("err = %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("asked %v", keys)
	}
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
	var got instanceList
	h.jsonOut(&got)
	if len(got.Instances) != 1 || got.Instances[0].ID != "i-LTAIb" {
		t.Errorf("instances %+v", got.Instances)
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
