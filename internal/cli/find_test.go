package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// ipFake is a provider whose inventory rows carry addresses, installed over
// the real AWS and GCP providers for the find tests.
type ipFake struct{ id platform.ID }

// ipFakeState is what the fake accounts hold and what they were asked.
type ipFakeState struct {
	mu        sync.Mutex
	resources map[string]map[platform.ResourceType][]platform.Resource // by profile/platform
	syncErrs  map[string]error                                         // by profile/platform
	partial   map[string]error                                         // by profile/platform: region failure
	detailErr error
	calls     []string
}

var ipState *ipFakeState

func (s *ipFakeState) record(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

func (s *ipFakeState) callList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func (p *ipFake) ID() platform.ID                    { return p.id }
func (p *ipFake) DisplayName() string                { return "Fake " + string(p.id) }
func (*ipFake) LoginHelp() string                    { return "fake" }
func (*ipFake) LoginExample() string                 { return "" }
func (*ipFake) LoginSummary() string                 { return "fake" }
func (*ipFake) LoginOptions() []string               { return []string{"token"} }
func (p *ipFake) FindTypes() []platform.ResourceType { return app.FindTypes }
func (p *ipFake) ResourceTypes() []platform.ResourceType {
	return app.FindTypes
}

func (p *ipFake) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	return &platform.LoginResult{Secret: map[string]string{"token": "x"}}, nil
}

func (p *ipFake) Open(ctx context.Context, prof platform.Profile) (platform.Client, error) {
	ipState.record("Open:" + prof.Name + "/" + string(p.id))
	return &ipFakeClient{key: prof.Name + "/" + string(p.id)}, nil
}

// fakeIPData is the stored data of a fake resource.
type fakeIPData struct {
	Region   string   `json:"region"`
	State    string   `json:"state"`
	Internal []string `json:"internal"`
	External []string `json:"external"`
	Network  string   `json:"network"`
	Holders  []string `json:"holders,omitempty"`
	// Label is a name the fake lists the resource under that is not the
	// name of its row.
	Label string `json:"label,omitempty"`
}

func (p *ipFake) MatchNames(t platform.ResourceType, data []byte) []string {
	var d fakeIPData
	if t != platform.ResEIP && t != platform.ResLoadBalancer || json.Unmarshal(data, &d) != nil || d.Label == "" {
		return nil
	}
	return []string{d.Label}
}

func (p *ipFake) DescribeMatch(meta map[string]string, m *platform.FindMatch) error {
	var d fakeIPData
	if err := json.Unmarshal(m.Data, &d); err != nil {
		return err
	}
	m.Region, m.State, m.InternalIPs, m.ExternalIPs, m.Network = d.Region, d.State, d.Internal, d.External, d.Network
	m.Holders = d.Holders
	return nil
}

func (p *ipFake) ConsoleURL(meta map[string]string, m *platform.FindMatch) string {
	return fmt.Sprintf("https://console.example/%s/%s/%s?account=%s", p.id, m.Type, m.ID, meta["account"])
}

type ipFakeClient struct{ key string }

func (c *ipFakeClient) Verify(ctx context.Context) (*platform.Identity, error) {
	return &platform.Identity{}, nil
}

func (c *ipFakeClient) Sync(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	ipState.record("Sync:" + c.key + ":" + string(rt))
	ipState.mu.Lock()
	defer ipState.mu.Unlock()
	if err := ipState.syncErrs[c.key]; err != nil {
		return nil, err
	}
	res := ipState.resources[c.key][rt]
	if err := ipState.partial[c.key]; err != nil && rt == platform.ResInstance {
		return res, &platform.RegionSyncError{Failures: []platform.RegionError{{Region: "ap-south-2", Err: err}}}
	}
	return res, nil
}

func (c *ipFakeClient) NetworkDetail(ctx context.Context, m *platform.FindMatch) (*platform.NetworkDetail, error) {
	ipState.record("Detail:" + c.key + ":" + m.ID)
	if ipState.detailErr != nil {
		return nil, ipState.detailErr
	}
	return &platform.NetworkDetail{Subnet: "sub-1", SubnetCIDR: "10.0.0.0/20", SubnetGateway: "10.0.0.1"}, nil
}

// fakeIPRes builds a fake resource holding the given addresses.
func fakeIPRes(rt platform.ResourceType, id string, internal, external []string, dns ...string) platform.Resource {
	var s platform.IPSet
	s.Add(platform.IPInternal, internal...)
	s.Add(platform.IPExternal, external...)
	s.AddDNS(dns...)
	return platform.Resource{Type: rt, ID: id, Name: "name-" + id,
		Data: fakeIPData{Region: "r1", State: "running", Internal: internal, External: external, Network: "net-" + id}, IPs: s.Refs()}
}

// setupFind installs the fakes over AWS and GCP and writes a config with
// two profiles: acme (aws, gcp) and lab (aws).
func setupFind(t *testing.T) (dir, cfgPath string) {
	t.Helper()
	dir, cfgPath = setup(t, false)
	ipState = &ipFakeState{resources: map[string]map[platform.ResourceType][]platform.Resource{}, syncErrs: map[string]error{}, partial: map[string]error{}}
	for _, id := range []platform.ID{platform.AWS, platform.GCP} {
		restore := platform.Override(&ipFake{id: id})
		t.Cleanup(restore)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CredentialStore = "file"
	cfg.Profiles["acme"] = &config.Profile{Platforms: map[platform.ID]*config.Account{
		platform.AWS: {CredentialBackend: "file", Metadata: map[string]string{"account": "111"}},
		platform.GCP: {CredentialBackend: "file", Metadata: map[string]string{"account": "proj"}},
	}}
	cfg.Profiles["lab"] = &config.Profile{Platforms: map[platform.ID]*config.Account{
		platform.AWS: {CredentialBackend: "file", Metadata: map[string]string{"account": "222"}},
	}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{creds.Key("acme", "aws"), creds.Key("acme", "gcp"), creds.Key("lab", "aws")} {
		if err := creds.NewFile(dir).Set(k, map[string]string{"token": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	return dir, cfgPath
}

// seedFind stores resources as a completed sync of every find type would,
// with the given age.
func seedFind(t *testing.T, dir string, id platform.ID, profile string, age time.Duration, res ...platform.Resource) {
	t.Helper()
	db := openInventory(t, dir)
	defer db.Close()
	by := map[platform.ResourceType][]platform.Resource{}
	for _, r := range res {
		by[r.Type] = append(by[r.Type], r)
	}
	for _, rt := range app.FindTypes {
		if err := db.Replace(context.Background(), inventory.Set{Platform: id, Profile: profile, Type: rt}, by[rt], time.Hour-age); err != nil {
			t.Fatal(err)
		}
	}
}

type findJSON struct {
	Query    string               `json:"query"`
	Kind     string               `json:"kind"`
	Cached   bool                 `json:"cached"`
	SyncedAt *time.Time           `json:"synced_at"`
	Matches  []platform.FindMatch `json:"matches"`
	Errors   []app.FindError      `json:"errors"`
	Hint     string               `json:"hint"`
}

func decodeFind(t *testing.T, stdout string) findJSON {
	t.Helper()
	var r findJSON
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatalf("json %q: %v", stdout, err)
	}
	return r
}

func TestFindFromInventoryOnly(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0,
		fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.1.100"}, []string{"203.0.113.10"}))
	seedFind(t, dir, platform.AWS, "lab", 0,
		fakeIPRes(platform.ResInstance, "i-2", []string{"10.0.1.100"}, nil))
	seedFind(t, dir, platform.GCP, "acme", 0,
		fakeIPRes(platform.ResLoadBalancer, "fr-1", nil, []string{"203.0.113.10"}))

	stdout, stderr, err := run(t, cfgPath, "find", "10.0.1.100", "-o", "json")
	if err != nil {
		t.Fatalf("find: %v (%s)", err, stderr)
	}
	r := decodeFind(t, stdout)
	if r.Kind != "ip" || !r.Cached || r.SyncedAt == nil || len(r.Matches) != 2 || len(r.Errors) != 0 || r.Hint != "" {
		t.Fatalf("result = %+v", r)
	}
	if m := r.Matches[0]; m.Profile != "acme" || m.ID != "i-1" || m.MatchedField != "internal_ip" || m.Network != "net-i-1" ||
		m.URL != "https://console.example/aws/instance/i-1?account=111" || m.Detail != nil {
		t.Errorf("match 0 = %+v", m)
	}
	if m := r.Matches[1]; m.Profile != "lab" || m.ID != "i-2" {
		t.Errorf("match 1 = %+v", m)
	}
	if !strings.Contains(stderr, "matched 2 resources (local inventory, synced") {
		t.Errorf("stderr = %q", stderr)
	}
	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}

	// Several platforms, a public address; the table lists them all.
	stdout, stderr, err = run(t, cfgPath, "find", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "name-fr-1") || !strings.Contains(stdout, "name-i-1") || strings.Contains(stdout, "URL") {
		t.Errorf("table = %q", stdout)
	}
	// Where a match is (platform, profile, type, region) is the answer:
	// those columns stay in the table also when every match shares them,
	// and nothing is said above it.
	if h := strings.Fields(strings.SplitN(stdout, "\n", 2)[0]); strings.Join(h, "|") != "PLATFORM|PROFILE|TYPE|NAME|REGION/ZONE|INTERNAL|EXTERNAL|STATE|NETWORK" {
		t.Errorf("headers = %q", h)
	}
	if !strings.HasPrefix(stderr, "matched ") {
		t.Errorf("stderr = %q", stderr)
	}
	stdout, _, _ = run(t, cfgPath, "find", "203.0.113.10", "-v")
	if !strings.Contains(stdout, "https://console.example/gcp/load_balancer/fr-1") {
		t.Errorf("verbose table = %q", stdout)
	}

	// --platform and --profile narrow the search.
	stdout, _, err = run(t, cfgPath, "find", "203.0.113.10", "--platform", "gcp", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || len(r.Matches) != 1 || r.Matches[0].Platform != platform.GCP {
		t.Errorf("--platform = %+v, %v", r, err)
	}
	stdout, _, err = run(t, cfgPath, "find", "10.0.1.100", "--profile", "lab", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || len(r.Matches) != 1 || r.Matches[0].Profile != "lab" {
		t.Errorf("--profile = %+v, %v", r, err)
	}
	// --offline changes nothing for find; --dry-run is ignored.
	if _, _, err := run(t, cfgPath, "find", "10.0.1.100", "--offline", "--dry-run"); err != nil {
		t.Errorf("--offline: %v", err)
	}
	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}
}

func TestFindDNSAndIPv6(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0,
		fakeIPRes(platform.ResDBInstance, "db-1", nil, nil, "mydb.abc123.ap-east-1.rds.amazonaws.com"),
		fakeIPRes(platform.ResInstance, "i-6", []string{"2001:db8::10"}, nil))
	stdout, _, err := run(t, cfgPath, "find", "MyDB.abc123.ap-east-1.RDS.amazonaws.com.", "-o", "json")
	r := decodeFind(t, stdout)
	if err != nil || r.Kind != "dns" || r.Query != "mydb.abc123.ap-east-1.rds.amazonaws.com" || len(r.Matches) != 1 || r.Matches[0].MatchedField != "endpoint" {
		t.Errorf("dns = %+v, %v", r, err)
	}
	stdout, _, err = run(t, cfgPath, "find", "2001:DB8:0:0::10", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || len(r.Matches) != 1 || r.Matches[0].ID != "i-6" {
		t.Errorf("ipv6 = %+v, %v", r, err)
	}
}

func TestFindNoMatch(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0, fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil))
	stdout, stderr, err := run(t, cfgPath, "find", "203.0.113.99", "-o", "json")
	if !foundNothing(err) {
		t.Fatalf("exit = %d (%v)", ExitCodeFor(err), err)
	}
	r := decodeFind(t, stdout)
	if len(r.Matches) != 0 || r.Hint != app.FindHintRefresh || r.Matches == nil {
		t.Errorf("result = %+v", r)
	}
	for _, want := range []string{"no resource found for 203.0.113.99 in the local inventory (searched aws/acme, last synced",
		"\nNever synced, and so not searched: gcp/acme, aws/lab\n",
		"\nOnly instances, load balancers, public addresses and databases are searched, not the DNS records that may point to it.\n",
		"polyctl find 203.0.113.99 --refresh", "polyctl sync --type instance,load_balancer,eip,db_instance"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q (stderr %q)", err, want, stderr)
		}
	}
	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}
	// Without a match there is no table: stderr says so.
	stdout, _, _ = run(t, cfgPath, "find", "203.0.113.99")
	if stdout != "" {
		t.Errorf("table = %q", stdout)
	}
	// A match does not hide that other accounts were never looked into.
	if _, stderr, err = run(t, cfgPath, "find", "10.0.0.1"); err != nil || !strings.Contains(stderr, "never synced, and so not searched: gcp/acme, aws/lab; rerun with --refresh") {
		t.Errorf("err = %v, stderr = %q", err, stderr)
	}
}

// Logins that hold DNS zones and domains alone have nothing find searches:
// that is an answer, which names them and what is searched.
func TestFindWithoutAnAccountThatHoldsResources(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, nil)
	const kinds = "find searches instances, load balancers, public addresses and databases, and these accounts hold none: "
	code, stdout, stderr := mainRun(cfgPath, "find", "203.0.113.99", "-o", "json")
	if code != ExitOK || !strings.HasPrefix(stderr, "no resource found for 203.0.113.99: "+kinds) || !strings.HasSuffix(stderr, "\nThe DNS records that may point to it are not searched.\n") {
		t.Errorf("find = exit %d, stderr %q", code, stderr)
	}
	if r := decodeFind(t, stdout); r.Matches == nil || len(r.Matches) != 0 || r.Hint != app.FindHintNoneHolds {
		t.Errorf("result = %+v", r)
	}
	// A name in a zone: the command that shows its records.
	if code, _, stderr := mainRun(cfgPath, "find", "www.example.com"); code != ExitOK || !strings.Contains(stderr, kinds) || !strings.HasSuffix(stderr, "\n  polyctl dns list example.com www\n") {
		t.Errorf("find of a name in a zone = exit %d, stderr %q", code, stderr)
	}
}

func TestFindNeverSynced(t *testing.T) {
	_, cfgPath := setupFind(t)
	stdout, _, err := run(t, cfgPath, "find", "10.0.0.1", "-o", "json")
	if ExitCodeFor(err) != ExitNotFound || !strings.Contains(err.Error(), "never been synced") || !strings.Contains(err.Error(), "polyctl sync") {
		t.Fatalf("err = %v", err)
	}
	if r := decodeFind(t, stdout); r.Hint != app.FindHintNeverSynced || r.SyncedAt != nil {
		t.Errorf("result = %+v", r)
	}
	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}
}

// Of an account of which one set is out of date, only that one is named: a
// command of polyctl marks what it changed as due.
func TestFindNamesTheStaleSet(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0, fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil))
	db := openInventory(t, dir)
	err := db.ExpireSet(context.Background(), inventory.Set{Platform: platform.AWS, Profile: "acme", Type: platform.ResEIP})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, err := run(t, cfgPath, "find", "10.0.0.1")
	if err != nil || !strings.Contains(stderr, "out of date in the local inventory: aws/acme (eip); rerun with --refresh to sync first\n") {
		t.Errorf("%v, stderr = %q", err, stderr)
	}
}

func TestFindStaleStillMatches(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 3*time.Hour, fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil))
	stdout, stderr, err := run(t, cfgPath, "find", "10.0.0.1", "-o", "json")
	if err != nil || len(decodeFind(t, stdout).Matches) != 1 {
		t.Fatalf("stale = %q, %v", stdout, err)
	}
	if !strings.Contains(stderr, "(local inventory, synced just now)") || !strings.Contains(stderr, "out of date in the local inventory: aws/acme; rerun with --refresh to sync first") {
		t.Errorf("stderr = %q", stderr)
	}
	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}
}

func TestFindRefresh(t *testing.T) {
	_, cfgPath := setupFind(t)
	ipState.resources["acme/aws"] = map[platform.ResourceType][]platform.Resource{
		platform.ResInstance: {fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil)},
	}
	ipState.resources["acme/gcp"] = map[platform.ResourceType][]platform.Resource{
		platform.ResEIP: {fakeIPRes(platform.ResEIP, "addr-1", []string{"10.0.0.1"}, nil)},
	}
	ipState.syncErrs["lab/aws"] = fmt.Errorf("%w: expired token", platform.ErrUnauthorized)
	ipState.partial["acme/aws"] = errors.New("dial tcp: no such host")

	stdout, stderr, err := run(t, cfgPath, "find", "10.0.0.1", "--refresh", "-o", "json")
	if err != nil {
		t.Fatalf("refresh: %v (%s)", err, stderr)
	}
	r := decodeFind(t, stdout)
	if r.Cached || len(r.Matches) != 2 {
		t.Fatalf("result = %+v", r)
	}
	var region, auth bool
	for _, e := range r.Errors {
		if e.Profile == "acme" && e.Region == "ap-south-2" && e.Type == platform.ResInstance {
			region = true
		}
		if e.Profile == "lab" && strings.Contains(e.Error, "expired token") {
			auth = true
		}
	}
	if !region || !auth {
		t.Errorf("errors = %+v", r.Errors)
	}
	if !strings.Contains(stderr, "polyctl auth status") || !strings.Contains(stderr, "warning: aws/acme instance in ap-south-2") {
		t.Errorf("stderr = %q", stderr)
	}
	if n := len(ipState.callList()); n == 0 {
		t.Error("no sync")
	}
}

func TestFindRefreshAllFailed(t *testing.T) {
	_, cfgPath := setupFind(t)
	for _, k := range []string{"acme/aws", "acme/gcp", "lab/aws"} {
		ipState.syncErrs[k] = errors.New("boom")
	}
	stdout, _, err := run(t, cfgPath, "find", "10.0.0.1", "--refresh", "-o", "json")
	if ExitCodeFor(err) != ExitError {
		t.Fatalf("exit = %d (%v)", ExitCodeFor(err), err)
	}
	if r := decodeFind(t, stdout); len(r.Errors) != 12 {
		t.Errorf("errors = %+v", r.Errors)
	}
}

func TestFindDetail(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0,
		fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil),
		fakeIPRes(platform.ResEIP, "eip-1", []string{"10.0.0.1"}, nil))
	stdout, _, err := run(t, cfgPath, "find", "10.0.0.1", "--detail", "-o", "json")
	r := decodeFind(t, stdout)
	if err != nil || len(r.Matches) != 2 {
		t.Fatalf("detail = %+v, %v", r, err)
	}
	for _, m := range r.Matches {
		if (m.Type == platform.ResInstance) != (m.Detail != nil) {
			t.Errorf("match %s detail = %+v", m.ID, m.Detail)
		}
	}
	stdout, _, _ = run(t, cfgPath, "find", "10.0.0.1", "--detail")
	if !strings.Contains(stdout, "10.0.0.0/20") || !strings.Contains(stdout, "URL") {
		t.Errorf("table = %q", stdout)
	}

	// A failed lookup keeps the match and is reported.
	ipState.detailErr = errors.New("throttled")
	stdout, stderr, err := run(t, cfgPath, "find", "10.0.0.1", "--detail", "-o", "json")
	r = decodeFind(t, stdout)
	if err != nil || len(r.Matches) != 2 || len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Error, "throttled") || r.Errors[0].Resource != "i-1" {
		t.Errorf("failed detail = %+v, %v (%s)", r, err, stderr)
	}
}

func TestFindUsage(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0)
	for _, args := range [][]string{
		{"find"},
		{"find", "a", "b"},
		{"find", ""},
		{"find", "  "},
		{"find", "tab\there"},
		{"find", strings.Repeat("a", 257)},
		{"find", "10.0.0.0/24"},
		{"find", "10.0.0.1:80"},
		{"find", "10.0.0.1", "--refresh", "--offline"},
		{"find", "10.0.0.1", "--detail", "--offline"},
		{"find", "10.0.0.1", "--platform", "nope"},
	} {
		if _, _, err := run(t, cfgPath, args...); ExitCodeFor(err) != ExitUsage {
			t.Errorf("%v: exit %d (%v)", args, ExitCodeFor(err), err)
		}
	}
	if _, _, err := run(t, cfgPath, "find", "10.0.0.1", "--profile", "nobody"); ExitCodeFor(err) != ExitNotFound {
		t.Errorf("unknown profile: %v", err)
	}
}

// A name in a zone of an account that no resource has: the records of the
// name are what was meant.
func TestFindPointsToTheRecords(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0)
	db := openInventory(t, dir)
	set := inventory.Set{Platform: platform.AWS, Profile: "acme", Type: platform.ResZone}
	if err := db.Replace(context.Background(), set, app.ZoneResources([]platform.Zone{{ID: "Z1", Name: "example.com"}}), time.Hour); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	for query, want := range map[string]string{
		"www.example.com":           "polyctl dns list example.com www",
		"https://example.com/login": "polyctl dns list example.com",
	} {
		if _, _, err := run(t, cfgPath, "find", query); ExitCodeFor(err) != ExitOK || !strings.HasSuffix(err.Error(), "\n  "+want) {
			t.Errorf("find %s = %v, want %q", query, err, want)
		}
	}
	if _, _, err := run(t, cfgPath, "find", "web-9"); err == nil || strings.Contains(err.Error(), "dns list") {
		t.Errorf("find web-9 = %v", err)
	}
}

func TestFindReservedAddressAnnotates(t *testing.T) {
	dir, cfgPath := setupFind(t)
	inst := fakeIPRes(platform.ResInstance, "i-1", nil, []string{"203.0.113.5"})
	addr := platform.Resource{Type: platform.ResEIP, ID: "addr-1", Name: "web-ip", Data: fakeIPData{}, IPs: []platform.IPRef{{Value: "203.0.113.5", Kind: platform.IPReserved}}}
	lone := platform.Resource{Type: platform.ResEIP, ID: "addr-2", Name: "spare-ip", Data: fakeIPData{}, IPs: []platform.IPRef{{Value: "203.0.113.6", Kind: platform.IPReserved}}}
	seedFind(t, dir, platform.GCP, "acme", 0, inst, addr, lone)
	stdout, _, err := run(t, cfgPath, "find", "203.0.113.5", "-o", "json")
	r := decodeFind(t, stdout)
	if err != nil || len(r.Matches) != 1 || r.Matches[0].ID != "i-1" || len(r.Matches[0].Addresses) != 1 || r.Matches[0].Addresses[0] != "web-ip" {
		t.Errorf("annotated = %+v, %v", r, err)
	}
	stdout, _, err = run(t, cfgPath, "find", "203.0.113.6", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || len(r.Matches) != 1 || r.Matches[0].ID != "addr-2" {
		t.Errorf("alone = %+v, %v", r, err)
	}
}

// A reserved address that names its user annotates that match only, not
// another resource of the account holding the same private address in
// another network.
func TestFindReservedAddressAnnotatesItsUser(t *testing.T) {
	dir, cfgPath := setupFind(t)
	a := fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.5"}, nil)
	b := fakeIPRes(platform.ResInstance, "i-2", []string{"10.0.0.5"}, nil)
	addr := platform.Resource{Type: platform.ResEIP, ID: "addr-1", Name: "db-ip", Data: fakeIPData{Holders: []string{"name-i-2"}},
		IPs: []platform.IPRef{{Value: "10.0.0.5", Kind: platform.IPReserved}}}
	seedFind(t, dir, platform.GCP, "acme", 0, a, b, addr)
	stdout, _, err := run(t, cfgPath, "find", "10.0.0.5", "-o", "json")
	r := decodeFind(t, stdout)
	if err != nil || len(r.Matches) != 2 {
		t.Fatalf("matches = %+v, %v", r, err)
	}
	for _, m := range r.Matches {
		if want := m.ID == "i-2"; (len(m.Addresses) == 1) != want {
			t.Errorf("match %s addresses = %v", m.ID, m.Addresses)
		}
	}
}

// A region that fails during --refresh keeps what the inventory held for
// it, so its resources are still found.
func TestFindRefreshKeepsFailedRegion(t *testing.T) {
	dir, cfgPath := setupFind(t)
	old := fakeIPRes(platform.ResInstance, "i-far", []string{"10.9.9.9"}, nil)
	old.ParentID = "ap-south-2"
	seedFind(t, dir, platform.AWS, "acme", 0, old)
	ipState.resources["acme/aws"] = map[platform.ResourceType][]platform.Resource{
		platform.ResInstance: {fakeIPRes(platform.ResInstance, "i-1", []string{"10.0.0.1"}, nil)},
	}
	ipState.partial["acme/aws"] = errors.New("dial tcp: no such host")
	stdout, stderr, err := run(t, cfgPath, "find", "10.9.9.9", "--refresh", "--profile", "acme", "--platform", "aws", "-o", "json")
	if err != nil {
		t.Fatalf("refresh: %v (%s)", err, stderr)
	}
	if r := decodeFind(t, stdout); len(r.Matches) != 1 || r.Matches[0].ID != "i-far" {
		t.Errorf("result = %+v", r)
	}
	if stdout, _, err := run(t, cfgPath, "find", "10.0.0.1", "-o", "json"); err != nil || len(decodeFind(t, stdout).Matches) != 1 {
		t.Errorf("synced region: %s, %v", stdout, err)
	}
}

// namedRes is a fake resource with a name of its own.
func namedRes(rt platform.ResourceType, id, name string, internal []string, dns ...string) platform.Resource {
	r := fakeIPRes(rt, id, internal, nil, dns...)
	r.Name = name
	return r
}

// seedNames stores named resources on three accounts of two platforms.
func seedNames(t *testing.T, dir string) {
	t.Helper()
	seedFind(t, dir, platform.AWS, "acme", 0,
		namedRes(platform.ResInstance, "i-0aaa", "Web-1", []string{"10.0.0.1"}),
		namedRes(platform.ResInstance, "i-0bbb", "prod-web-10", []string{"10.0.0.2"}),
		namedRes(platform.ResInstance, "i-0ccc", "Prod API (blue)", []string{"10.0.0.3"}),
		namedRes(platform.ResInstance, "i-0ddd", "", []string{"10.0.0.4"}),
		namedRes(platform.ResLoadBalancer, "arn:aws:elb:lb/web-1", "web-1", nil, "web-1.elb.example.com"),
		namedRes(platform.ResEIP, "eipalloc-1", "203.0.113.10", nil),
		namedRes(platform.ResDBInstance, "r1/orders", "orders", nil, "orders.abc.rds.example.com"))
	seedFind(t, dir, platform.AWS, "lab", 0,
		namedRes(platform.ResInstance, "i-0eee", "web-1", []string{"10.1.0.1"}))
	seedFind(t, dir, platform.GCP, "acme", 0,
		namedRes(platform.ResInstance, "4455667788", "web-1", []string{"10.2.0.1"}),
		namedRes(platform.ResEIP, "9900112233", "web-1-ip", []string{"10.2.0.9"}),
		// A host name of the instance that is the name of another one.
		namedRes(platform.ResInstance, "5566778899", "bastion", []string{"10.2.0.2"}, "orders"))
}

func matchIDs(r findJSON) string {
	ids := make([]string, 0, len(r.Matches))
	for _, m := range r.Matches {
		ids = append(ids, m.ID+"="+m.MatchedField+"/"+m.Match)
	}
	return strings.Join(ids, " ")
}

func TestFindByName(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)

	// A name that is also a DNS label: every resource of that name on every
	// platform and profile, exact matches before the names that contain it.
	stdout, stderr, err := run(t, cfgPath, "find", "web-1", "-o", "json")
	if err != nil {
		t.Fatalf("find: %v (%s)", err, stderr)
	}
	r := decodeFind(t, stdout)
	want := "i-0aaa=name/exact arn:aws:elb:lb/web-1=name/exact i-0eee=name/exact 4455667788=name/exact " +
		"i-0bbb=name/partial 9900112233=name/partial"
	if r.Kind != "dns" || r.Query != "web-1" || matchIDs(r) != want {
		t.Errorf("web-1: kind %s, query %q, matches %s", r.Kind, r.Query, matchIDs(r))
	}
	if m := r.Matches[0]; m.Name != "Web-1" || m.Network != "net-i-0aaa" || len(m.InternalIPs) != 1 ||
		m.URL != "https://console.example/aws/instance/i-0aaa?account=111" {
		t.Errorf("match 0 = %+v", m)
	}
	if !strings.Contains(stderr, "matched 6 resources (local inventory, synced") {
		t.Errorf("stderr = %q", stderr)
	}

	// Mixed case, and --platform / --profile narrow it.
	stdout, _, err = run(t, cfgPath, "find", "WEB-1", "--platform", "gcp", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "4455667788=name/exact 9900112233=name/partial" {
		t.Errorf("WEB-1 on gcp = %s, %v", matchIDs(r), err)
	}
	stdout, _, err = run(t, cfgPath, "find", "web-1", "--profile", "lab", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "i-0eee=name/exact" {
		t.Errorf("web-1 in lab = %s, %v", matchIDs(r), err)
	}

	// A part of a name only.
	stdout, _, err = run(t, cfgPath, "find", "prod", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "i-0ccc=name/partial i-0bbb=name/partial" {
		t.Errorf("prod = %s, %v", matchIDs(r), err)
	}

	// A name with characters no DNS name has.
	stdout, _, err = run(t, cfgPath, "find", " prod api (BLUE) ", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || r.Kind != "name" || r.Query != "prod api (BLUE)" || matchIDs(r) != "i-0ccc=name/exact" {
		t.Errorf("name with spaces = %+v, %v", r, err)
	}
	stdout, _, err = run(t, cfgPath, "find", "api (", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "i-0ccc=name/partial" {
		t.Errorf("part with spaces = %s, %v", matchIDs(r), err)
	}

	if calls := ipState.callList(); len(calls) != 0 {
		t.Errorf("find used the network: %v", calls)
	}
}

func TestFindByID(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)
	for query, want := range map[string]string{
		"i-0aaa":               "i-0aaa=id/exact",
		"I-0AAA":               "i-0aaa=id/exact",
		"i-0ddd":               "i-0ddd=id/exact", // an instance without a name
		"4455667788":           "4455667788=id/exact",
		"arn:aws:elb:lb/web-1": "arn:aws:elb:lb/web-1=id/exact",
		"eipalloc-1":           "eipalloc-1=id/exact",
	} {
		stdout, _, err := run(t, cfgPath, "find", query, "-o", "json")
		if r := decodeFind(t, stdout); err != nil || matchIDs(r) != want {
			t.Errorf("%s = %s, %v; want %s", query, matchIDs(r), err, want)
		}
	}
	// An id never matches in part, nor does an address that stands in for
	// the name of a resource without one.
	for _, query := range []string{"i-0a", "i-0", "445566", "eipalloc", "203.0.113", "0aaa"} {
		stdout, _, err := run(t, cfgPath, "find", query, "-o", "json")
		if r := decodeFind(t, stdout); !foundNothing(err) || len(r.Matches) != 0 {
			t.Errorf("%s = %s, exit %d", query, matchIDs(r), ExitCodeFor(err))
		}
	}
}

// A query that is the DNS name of one resource and the name of another
// finds both; a resource that holds it both ways is listed once, as the
// holder of the DNS name.
func TestFindNameAndDNS(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)
	stdout, _, err := run(t, cfgPath, "find", "Orders", "-o", "json")
	r := decodeFind(t, stdout)
	if err != nil || matchIDs(r) != "r1/orders=name/exact 5566778899=dns_name/" {
		t.Errorf("orders = %s, %v", matchIDs(r), err)
	}
	seedFind(t, dir, platform.AWS, "lab", 0, namedRes(platform.ResLoadBalancer, "lb-9", "edge.example.com", nil, "edge.example.com"))
	stdout, _, err = run(t, cfgPath, "find", "edge.example.com.", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "lb-9=dns_name/" {
		t.Errorf("edge = %s, %v", matchIDs(r), err)
	}
	// The whole DNS name still matches as before, and a part of it is not
	// a part of a name.
	stdout, _, err = run(t, cfgPath, "find", "orders.abc.rds.example.com", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "r1/orders=endpoint/" {
		t.Errorf("endpoint = %s, %v", matchIDs(r), err)
	}
	if _, _, err := run(t, cfgPath, "find", "abc.rds", "-o", "json"); !foundNothing(err) {
		t.Errorf("part of a DNS name: %v", err)
	}
}

// labeledRes is a fake resource listed under a name that is not the name
// of its row.
func labeledRes(rt platform.ResourceType, id, name, label string, external ...string) platform.Resource {
	r := namedRes(rt, id, name, nil)
	d := r.Data.(fakeIPData)
	d.External, d.Label = external, label
	r.Data = d
	return r
}

// A resource is found by a name its list command shows that its row is
// not named by, and the match says which name that was.
func TestFindByOtherName(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedFind(t, dir, platform.AWS, "acme", 0,
		labeledRes(platform.ResEIP, "eip-abc123", "47.1.2.3", "nat-egress", "47.1.2.3"),
		labeledRes(platform.ResEIP, "eip-def456", "47.1.2.4", ""),
		// The label of an instance is not a name the fake lists.
		labeledRes(platform.ResInstance, "i-1", "bastion", "nat-egress"))
	seedFind(t, dir, platform.GCP, "acme", 0,
		labeledRes(platform.ResLoadBalancer, "123456", "fr-https-443", "shop-frontend"),
		labeledRes(platform.ResLoadBalancer, "123457", "shop", "shop"))
	type row struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		MatchedName string `json:"matched_name"`
	}
	for _, tc := range []struct{ query, want, name, matched string }{
		{"NAT-egress", "eip-abc123=name/exact", "47.1.2.3", "nat-egress"},
		{"nat", "eip-abc123=name/partial", "47.1.2.3", "nat-egress"},
		{"eip-abc123", "eip-abc123=id/exact", "47.1.2.3", ""},
		{"shop-frontend", "123456=name/exact", "fr-https-443", "shop-frontend"},
		{"fr-https-443", "123456=name/exact", "fr-https-443", ""},
		{"shop", "123457=name/exact 123456=name/partial", "shop", ""},
	} {
		stdout, _, err := run(t, cfgPath, "find", tc.query, "-o", "json")
		r := decodeFind(t, stdout)
		if err != nil || matchIDs(r) != tc.want {
			t.Errorf("%s = %s, %v; want %s", tc.query, matchIDs(r), err, tc.want)
			continue
		}
		var out struct {
			Matches []row `json:"matches"`
		}
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatal(err)
		}
		if m := out.Matches[0]; m.Name != tc.name || m.MatchedName != tc.matched {
			t.Errorf("%s: name %q, matched_name %q; want %q, %q", tc.query, m.Name, m.MatchedName, tc.name, tc.matched)
		}
	}
	// The address of an EIP still matches whole only.
	if _, _, err := run(t, cfgPath, "find", "47.1"); !foundNothing(err) {
		t.Errorf("part of an address: %v", err)
	}
	// The table shows the name that matched next to what matched.
	stdout, _, err := run(t, cfgPath, "find", "shop-front")
	if err != nil || !strings.Contains(stdout, "fr-https-443  name shop-frontend (partial)  ") {
		t.Errorf("table = %q, %v", stdout, err)
	}
	stdout, _, _ = run(t, cfgPath, "find", "nat-egress")
	if !strings.Contains(stdout, "47.1.2.3  name nat-egress  ") {
		t.Errorf("table = %q", stdout)
	}
}

// The dot a DNS name may end with does not keep a name from matching.
func TestFindNameTrailingDot(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)
	stdout, _, err := run(t, cfgPath, "find", "bastion.", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || matchIDs(r) != "5566778899=name/exact" {
		t.Errorf("bastion. = %s, %v", matchIDs(r), err)
	}
}

func TestFindByNameTable(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)
	stdout, _, err := run(t, cfgPath, "find", "web-1", "--profile", "acme")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if h := strings.Join(strings.Fields(lines[0]), "|"); h != "PLATFORM|PROFILE|TYPE|NAME|MATCH|REGION/ZONE|INTERNAL|STATE|NETWORK" {
		t.Errorf("headers = %q", h)
	}
	var got []string
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		i := 4
		for !strings.HasPrefix(f[i], "r1") {
			i++
		}
		got = append(got, f[0]+" "+f[2]+" "+strings.Join(f[3:i], " "))
	}
	want := []string{
		"aws instance Web-1 name",
		"aws load_balancer web-1 name",
		"gcp instance web-1 name",
		"aws instance prod-web-10 name (partial)",
		"gcp eip web-1-ip name (partial)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A match by id shows the name of the resource and says the id matched.
	stdout, _, _ = run(t, cfgPath, "find", "i-0aaa")
	if f := strings.Fields(strings.Split(stdout, "\n")[1]); len(f) < 5 || f[3] != "Web-1" || f[4] != "id" {
		t.Errorf("id row = %q", stdout)
	}
	// A match by DNS name says so; a query by address has no MATCH column.
	stdout, _, _ = run(t, cfgPath, "find", "web-1.elb.example.com")
	if f := strings.Fields(strings.Split(stdout, "\n")[1]); len(f) < 5 || f[4] != "dns_name" {
		t.Errorf("dns row = %q", stdout)
	}
	stdout, _, _ = run(t, cfgPath, "find", "10.0.0.1")
	if strings.Contains(stdout, "MATCH") {
		t.Errorf("address table = %q", stdout)
	}
}

func TestFindByNameNoMatch(t *testing.T) {
	dir, cfgPath := setupFind(t)
	seedNames(t, dir)
	stdout, _, err := run(t, cfgPath, "find", "no such box", "-o", "json")
	if !foundNothing(err) {
		t.Fatalf("exit = %d (%v)", ExitCodeFor(err), err)
	}
	if r := decodeFind(t, stdout); r.Kind != "name" || len(r.Matches) != 0 || r.Matches == nil || r.Hint != app.FindHintRefresh {
		t.Errorf("result = %+v", r)
	}
	// The command to run again is one a shell reads as one argument.
	for _, want := range []string{"no resource found for no such box in the local inventory", "polyctl find 'no such box' --refresh"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	stdout, _, err = run(t, cfgPath, "find", "no such box")
	if !foundNothing(err) || stdout != "" {
		t.Errorf("empty table = %q, %v", stdout, err)
	}
	// A name of an account that is not selected is not found.
	if _, _, err := run(t, cfgPath, "find", "bastion", "--platform", "aws"); !foundNothing(err) {
		t.Errorf("--platform aws: %v", err)
	}
}

// --refresh fetches first, then the name is looked up in what was stored.
func TestFindByNameRefresh(t *testing.T) {
	_, cfgPath := setupFind(t)
	ipState.resources["acme/aws"] = map[platform.ResourceType][]platform.Resource{
		platform.ResInstance: {namedRes(platform.ResInstance, "i-1", "Batch Runner", []string{"10.0.0.1"})},
	}
	if _, _, err := run(t, cfgPath, "find", "batch runner"); ExitCodeFor(err) != ExitNotFound {
		t.Fatalf("before the sync: %v", err)
	}
	stdout, stderr, err := run(t, cfgPath, "find", "batch runner", "--refresh", "-o", "json")
	if r := decodeFind(t, stdout); err != nil || r.Cached || matchIDs(r) != "i-1=name/exact" {
		t.Errorf("refresh = %+v, %v (%s)", r, err, stderr)
	}
}

// Two projects of a Google Cloud login may each have a web-1: the ACCOUNT
// column tells them apart.
func TestFindGridNamesTheProject(t *testing.T) {
	g := findGrid(&app.FindResult{Matches: []platform.FindMatch{
		{Platform: platform.GCP, Profile: "acme", Type: platform.ResInstance, Name: "web-1", Project: "acme-prod"},
		{Platform: platform.GCP, Profile: "acme", Type: platform.ResInstance, Name: "web-1", Project: "acme-dev"},
	}}, false, false, false)
	if g.Rows[0][2] != "acme-prod" || g.Rows[1][2] != "acme-dev" {
		t.Errorf("rows = %q", g.Rows)
	}
}
