package aliyun

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// memMemo is a platform.Memo in memory.
type memMemo struct {
	mu sync.Mutex
	v  map[string]string
}

func (m *memMemo) Get(_ context.Context, key string) (string, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.v[key]
	return v, time.Now(), ok, nil
}

func (m *memMemo) Put(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v == nil {
		m.v = map[string]string{}
	}
	m.v[key] = value
	return nil
}

// multiConfigJSON is an aliyun CLI config whose profiles reach two
// accounts (b and b2 reach the same one), and three profiles polyctl
// cannot use.
const multiConfigJSON = `{"current":"a","profiles":[
 {"name":"a","mode":"AK","access_key_id":"LTAIa","access_key_secret":"s","region_id":"cn-beijing"},
 {"name":"b","mode":"AK","access_key_id":"LTAIb","access_key_secret":"s","region_id":"cn-shanghai"},
 {"name":"b2","mode":"StsToken","access_key_id":"LTAIb2","access_key_secret":"s","sts_token":"t","region_id":"cn-shanghai"},
 {"name":"sso","mode":"CloudSSO","region_id":"cn-hangzhou"},
 {"name":"role","mode":"RamRoleArn","access_key_id":"LTAIr","access_key_secret":"s"},
 {"name":"ext","mode":"External"}]}`

// accountsOfKeys are the accounts the fake STS gives each key.
var accountsOfKeys = map[string]string{"LTAIa": "1001", "LTAIb": "1002", "LTAIb2": "1002"}

// multiFake is a fake API whose STS answers by key (accountsOfKeys), with
// the CLI config of multiConfigJSON.
func multiFake(t *testing.T) *fakeAPI {
	t.Helper()
	f := newFakeAPI(t)
	withFakeEndpoint(t, f)
	t.Setenv("ALIBABA_CLOUD_ROLE_ARN", "")
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, multiConfigJSON))
	t.Setenv(envKeyID, "")
	t.Setenv(envKeySecret, "")
	f.on("GetCallerIdentity", func(q url.Values) (int, any) {
		id, ok := accountsOfKeys[q.Get("AccessKeyId")]
		if !ok {
			return 404, apiErr("InvalidAccessKeyId.NotFound", "Specified access key is not found.")
		}
		return 200, map[string]any{"AccountId": id, "Arn": "acs:ram::" + id + ":user/dev", "IdentityType": "RAMUser"}
	})
	return f
}

// openMulti opens a login of the CLI config with the metadata given.
func openMulti(t *testing.T, meta map[string]string) *client {
	t.Helper()
	m := map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN}
	for k, v := range meta {
		m[k] = v
	}
	c, err := (&provider{}).Open(context.Background(), platform.Profile{Name: "ali", Platform: platform.Aliyun, Metadata: m})
	if err != nil {
		t.Fatal(err)
	}
	ac := c.(*client)
	ac.SetMemo(&memMemo{})
	return ac
}

// Every mode of the CLI config that the SDK resolves without a browser
// gives credentials; the others say why not.
func TestCLICredential(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ROLE_ARN", "")
	cfg := &cliConfig{Profiles: []cliProfile{
		{Name: "ak", AccessKeyID: "k", AccessKeySecret: "s"},
		{Name: "noKey", Mode: "AK"},
		{Name: "sts", Mode: "StsToken", AccessKeyID: "k", AccessKeySecret: "s", StsToken: "t"},
		{Name: "role", Mode: "RamRoleArn", AccessKeyID: "k", AccessKeySecret: "s", RoleArn: "acs:ram::1:role/x"},
		{Name: "chain", Mode: "ChainableRamRoleArn", SourceProfile: "ak", RoleArn: "acs:ram::1:role/x"},
		{Name: "loop", Mode: "ChainableRamRoleArn", SourceProfile: "loop", RoleArn: "acs:ram::1:role/x"},
		{Name: "ecs", Mode: "EcsRamRole", RoleName: "r"},
		{Name: "sso", Mode: "CloudSSO"},
		{Name: "ext", Mode: "External"},
	}}
	for _, c := range []struct{ name, why string }{
		{"ak", ""}, {"sts", ""}, {"role", ""}, {"chain", ""}, {"ecs", ""},
		{"noKey", "no access_key_id"}, {"loop", "more than 5 profiles"},
		{"sso", "CloudSSO signs in with a browser"}, {"ext", "mode External is not supported"}, {"gone", "no profile"},
	} {
		cred, why := cliCredential(cfg, c.name)
		if (cred == nil) != (c.why != "") || !strings.Contains(why, c.why) {
			t.Errorf("%s: %v, %q (want %q)", c.name, cred, why, c.why)
		}
	}
}

// The CLI method logs in without asking anything and without copying a
// key: it says which accounts the profiles reach, and stores the site, an
// explicit region and the disabled accounts.
func TestLoginCLIConfigCoversEveryAccount(t *testing.T) {
	multiFake(t)
	var stderr bytes.Buffer
	res, err := (&provider{}).Login(context.Background(), platform.LoginInput{ProfileName: "ali",
		Options: map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Secret) != 0 {
		t.Errorf("secret %v", res.Secret)
	}
	want := map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN}
	if len(res.Metadata) != len(want) || res.Metadata[metaMethod] != methodCLIProfile || res.Metadata[metaSite] != siteCN {
		t.Errorf("metadata %v", res.Metadata)
	}
	out := stderr.String()
	for _, w := range []string{"2 Alibaba Cloud accounts that 3 profiles", "1001 (a), 1002 (b)", "ext (mode External is not supported", "sso (mode CloudSSO", "role ([SDK.InvalidParam] The RoleArn is empty)"} {
		if !strings.Contains(out, w) {
			t.Errorf("stderr lacks %q:\n%s", w, out)
		}
	}
	if !coversCLIConfig(res.Metadata) {
		t.Error("the login does not cover the CLI config")
	}

	// An explicit region and disabled accounts are stored; an
	// aliyun_profile of an earlier version is noted and not stored.
	stderr.Reset()
	res, err = (&provider{}).Login(context.Background(), platform.LoginInput{ProfileName: "ali",
		Options: map[string]string{optCLIProfile: "a", metaSite: siteCN, metaRegion: "cn-hongkong", app.MetaDisabledAccounts: "1002"},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr, NoBrowser: true})
	if err != nil || res.Metadata[metaRegion] != "cn-hongkong" || res.Metadata[app.MetaDisabledAccounts] != "1002" || res.Metadata[metaCLIProfile] != "" {
		t.Fatalf("%v, %v", res, err)
	}
	if !strings.Contains(stderr.String(), "aliyun_profile=a is not used") || !strings.Contains(stderr.String(), "Disabled: 1002") {
		t.Errorf("stderr %s", stderr.String())
	}
	// A re-login keeps the disabled accounts; disabling every account is
	// a usage error.
	res, err = (&provider{}).Login(context.Background(), platform.LoginInput{ProfileName: "ali", Existing: res.Metadata,
		Options: map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, NoBrowser: true})
	if err != nil || res.Metadata[app.MetaDisabledAccounts] != "1002" {
		t.Errorf("re-login %v, %v", res, err)
	}
	for _, v := range []string{"1001,1002", "x1"} {
		_, err = (&provider{}).Login(context.Background(), platform.LoginInput{ProfileName: "ali",
			Options: map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN, app.MetaDisabledAccounts: v},
			Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, NoBrowser: true})
		if !errors.Is(err, app.ErrUsage) {
			t.Errorf("disabled %s: %v", v, err)
		}
	}
}

// Without a CLI config the method is not found (exit code 4), naming the
// file and what to do; a config whose profiles reach nothing is refused.
func TestLoginCLIConfigWithoutAccounts(t *testing.T) {
	multiFake(t)
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"current":"","profiles":[]}`))
	_, err := (&provider{}).Login(context.Background(), platform.LoginInput{Options: map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN},
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "aliyun configure") {
		t.Errorf("empty config: %v", err)
	}
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"profiles":[{"name":"x","mode":"AK","access_key_id":"LTAIbad","access_key_secret":"s"},{"name":"sso","mode":"CloudSSO"}]}`))
	_, err = (&provider{}).Login(context.Background(), platform.LoginInput{Options: map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN},
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "x (sts GetCallerIdentity") || !strings.Contains(err.Error(), "sso (mode CloudSSO") {
		t.Errorf("no account: %v", err)
	}
}

// A login of the CLI config covers one account once whatever number of
// profiles reach it, the profile used first by name; the profiles it
// cannot use are rows without an account, with the reason. A profile
// added later is covered without a new login.
func TestCLIConfigAccounts(t *testing.T) {
	f := multiFake(t)
	c := openMulti(t, map[string]string{app.MetaDisabledAccounts: "1002,9999"})
	if !c.multi() {
		t.Fatal("not a login of several accounts")
	}
	rows, err := accountRowsOf(context.Background(), c.cov, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.ID+"|"+r.Profile+"|"+strings.Join(r.Profiles, ",")+"|"+r.Region+"|"+map[bool]string{true: "on", false: "off"}[r.Enabled]+"|"+map[bool]string{true: "hidden"}[r.Hidden]+"|"+r.Unusable)
	}
	want := []string{
		"1001|a|a|cn-beijing|on||",
		"1002|b|b,b2|cn-shanghai|off||",
		"9999||||off|hidden|",
		"|ext|ext||off||mode External is not supported (polyctl uses AK, StsToken, RamRoleArn, ChainableRamRoleArn, EcsRamRole, OIDC)",
		"|role|role||off||[SDK.InvalidParam] The RoleArn is empty",
		"|sso|sso|cn-hangzhou|off||mode CloudSSO signs in with a browser, which polyctl does not do",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	enabled, err := c.enabledAccounts(context.Background())
	if err != nil || len(enabled) != 1 || enabled[0].ID != "1001" {
		t.Errorf("enabled %v, %v", enabled, err)
	}
	// The client of an account signs with the key of its profile and
	// works in its region; a client that is not bound refuses to send.
	ac, err := c.inAccount(context.Background(), "1002")
	if err != nil || ac.cliProfile != "b" || ac.region != "cn-shanghai" || ac.multi() {
		t.Fatalf("1002: %+v, %v", ac, err)
	}
	if _, err := c.inAccount(context.Background(), "4242"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("unknown account: %v", err)
	}
	n := len(f.callsFor("GetCallerIdentity"))
	if _, err := c.keyPairResources(context.Background(), "cn-hangzhou"); err == nil || !strings.Contains(err.Error(), "none was chosen") {
		t.Errorf("unbound request: %v", err)
	}
	// What a run learned is remembered: a second login asks nothing.
	memo := c.cov.memo
	c2 := openMulti(t, nil)
	c2.SetMemo(memo)
	if _, err := c2.enabledAccounts(context.Background()); err != nil || len(f.callsFor("GetCallerIdentity")) != n {
		t.Errorf("asked again: %d calls, %v", len(f.callsFor("GetCallerIdentity"))-n, err)
	}
	// A profile added to the CLI config later is covered.
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, strings.Replace(multiConfigJSON, `{"name":"ext","mode":"External"}`,
		`{"name":"ext","mode":"External"},{"name":"c","mode":"AK","access_key_id":"LTAIc","access_key_secret":"s"}`, 1)))
	accountsOfKeys["LTAIc"] = "1003"
	t.Cleanup(func() { delete(accountsOfKeys, "LTAIc") })
	c3 := openMulti(t, nil)
	c3.SetMemo(memo)
	enabled, err = c3.enabledAccounts(context.Background())
	if err != nil || len(enabled) != 3 || enabled[2].ID != "1003" || enabled[2].Region != "" {
		t.Errorf("added profile: %v, %v", enabled, err)
	}
	if ac, _ := c3.inAccount(context.Background(), "1003"); ac == nil || ac.region != DefaultRegion {
		t.Errorf("region of a profile without one: %+v", ac)
	}
}

// A sync of a login of several accounts reads every enabled account with
// its own key, and its rows carry their account: in the parent and in the
// data. An account that fails keeps its rows (a failure of its tree).
func TestCLIConfigSyncStampsAccounts(t *testing.T) {
	f := multiFake(t)
	f.on("DescribeDomains", func(q url.Values) (int, any) {
		switch q.Get("AccessKeyId") {
		case "LTAIa":
			return 200, map[string]any{"TotalCount": 1, "Domains": map[string]any{"Domain": []map[string]any{{"DomainName": "a.example", "DomainId": "1"}}}}
		case "LTAIc":
			return 403, apiErr("Forbidden.RAM", "denied")
		}
		return 200, map[string]any{"TotalCount": 1, "Domains": map[string]any{"Domain": []map[string]any{{"DomainName": "b.example", "DomainId": "2"}}}}
	})
	c := openMulti(t, nil)
	res, err := c.Sync(context.Background(), platform.ResZone)
	if err != nil || len(res) != 2 {
		t.Fatalf("%v, %v", res, err)
	}
	for _, r := range res {
		z := r.Data.(platform.Zone)
		want := map[string]string{"a.example": "1001", "b.example": "1002"}[r.ID]
		if r.ParentID != want || z.Extra["account_id"] != want {
			t.Errorf("%s: parent %q, extra %v", r.ID, r.ParentID, z.Extra)
		}
	}
	// One account that fails: the rows of the other, the failure of the
	// tree of the first.
	accountsOfKeys["LTAIc"] = "1003"
	t.Cleanup(func() { delete(accountsOfKeys, "LTAIc") })
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, `{"profiles":[
 {"name":"a","mode":"AK","access_key_id":"LTAIa","access_key_secret":"s"},
 {"name":"c","mode":"AK","access_key_id":"LTAIc","access_key_secret":"s"}]}`))
	c = openMulti(t, nil)
	res, err = c.Sync(context.Background(), platform.ResZone)
	rse := platform.AsRegionSyncError(err)
	if len(res) != 1 || res[0].ID != "a.example" || rse == nil || len(rse.Failures) != 1 || !rse.Failures[0].Tree || rse.Failures[0].Region != "1003" ||
		!strings.Contains(rse.Failures[0].Err.Error(), "polyctl aliyun account disable 1003 --profile ali") {
		t.Errorf("%v, %v", res, err)
	}
}

// --account binds a client to one account: by the CLI profile used for
// it, another profile of the account (whose key is then used), or an id.
// A login of one account takes its own account only.
func TestPinAccount(t *testing.T) {
	multiFake(t)
	rt := &app.Runtime{}
	c := openMulti(t, nil)
	for _, c2 := range []struct{ ref, account, profile string }{{"a", "1001", "a"}, {"b2", "1002", "b2"}, {"1002", "1002", "b"}} {
		rt.Flags.Account = c2.ref
		ac, err := pinAccount(context.Background(), rt, c, "ali")
		if err != nil || ac.account != c2.account || ac.cliProfile != c2.profile || ac.multi() {
			t.Errorf("%s: %+v, %v", c2.ref, ac, err)
		}
	}
	rt.Flags.Account = "nobody"
	if _, err := pinAccount(context.Background(), rt, c, "ali"); !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "no aliyun CLI profile is named so") {
		t.Errorf("unknown: %v", err)
	}
	// A profile polyctl cannot use is named with the reason.
	rt.Flags.Account = "sso"
	if _, err := pinAccount(context.Background(), rt, c, "ali"); !errors.Is(err, platform.ErrNotFound) ||
		!strings.Contains(err.Error(), "aliyun CLI profile sso cannot be used: mode CloudSSO signs in with a browser") {
		t.Errorf("unusable: %v", err)
	}
	rt.Flags.Account = "ext"
	if _, err := pinAccount(context.Background(), rt, c, "ali"); !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "mode External is not supported") {
		t.Errorf("unsupported: %v", err)
	}
	single := newClient("cn-hangzhou", "k", "s")
	single.account = "77"
	rt.Flags.Account = "77"
	if ac, err := pinAccount(context.Background(), rt, single, "one"); err != nil || ac != single {
		t.Errorf("own account: %v", err)
	}
	rt.Flags.Account = "78"
	if _, err := pinAccount(context.Background(), rt, single, "one"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("other account: %v", err)
	}
}

// A login that copied the key of one CLI profile (an earlier version)
// keeps its key and its one account; a re-login with the CLI method makes
// it cover the CLI config, and the coverage change says so.
func TestOldCLIProfileLoginStaysOneAccount(t *testing.T) {
	old := map[string]string{metaMethod: methodCLIProfile, metaCLIProfile: "work", metaAccountID: "42", metaRegion: "cn-shenzhen", metaSite: siteCN}
	if coversCLIConfig(old) {
		t.Fatal("an old login covers the CLI config")
	}
	c, err := (&provider{}).Open(context.Background(), platform.Profile{Name: "old", Metadata: old, Secret: map[string]string{secretKeyID: "LTAIwork", secretKeySecret: "s"}})
	if err != nil || c.(*client).multi() || c.(*client).account != "42" {
		t.Fatalf("%v, %v", c, err)
	}
	now := map[string]string{metaMethod: methodCLIProfile, metaSite: siteCN, app.MetaDisabledAccounts: "1002"}
	if dropped, changed := (&provider{}).CoverageChange(old, now); !changed || !slices.Equal(dropped, []string{"1002"}) {
		t.Errorf("change %v %v", dropped, changed)
	}
	if dropped, changed := (&provider{}).CoverageChange(now, now); changed || len(dropped) != 0 {
		t.Errorf("no change %v %v", dropped, changed)
	}
}

// The region of an account follows the region_id of its CLI profile while
// the account it reaches is still remembered: the config is read each run,
// STS is not asked again, and the memo follows.
func TestCLIConfigRegionFollowsTheProfile(t *testing.T) {
	f := multiFake(t)
	c := openMulti(t, nil)
	if ac, err := c.inAccount(context.Background(), "1001"); err != nil || ac.region != "cn-beijing" {
		t.Fatalf("before: %+v, %v", ac, err)
	}
	memo := c.cov.memo
	n := len(f.callsFor("GetCallerIdentity"))
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, strings.Replace(multiConfigJSON,
		`"access_key_id":"LTAIa","access_key_secret":"s","region_id":"cn-beijing"`, `"access_key_id":"LTAIa","access_key_secret":"s","region_id":"ap-southeast-1"`, 1)))
	c2 := openMulti(t, nil)
	c2.SetMemo(memo)
	if ac, err := c2.inAccount(context.Background(), "1001"); err != nil || ac.region != "ap-southeast-1" {
		t.Errorf("after: %+v, %v", ac, err)
	}
	if len(f.callsFor("GetCallerIdentity")) != n {
		t.Errorf("asked STS again")
	}
	if got := platform.ReadReachMemo(context.Background(), memo)["a"]; got.Region != "ap-southeast-1" || got.Account != "1001" {
		t.Errorf("memo %+v", got)
	}
}
