package aws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gofika/polyctl/internal/platform"
)

// memMemo is a platform.Memo in memory.
type memMemo struct {
	mu  sync.Mutex
	v   map[string]string
	at  map[string]time.Time
	put int
}

func (m *memMemo) Get(_ context.Context, key string) (string, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.v[key]
	return v, m.at[key], ok, nil
}

func (m *memMemo) Put(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v == nil {
		m.v, m.at = map[string]string{}, map[string]time.Time{}
	}
	m.v[key], m.at[key] = value, time.Now()
	m.put++
	return nil
}

// sharedFilesFor writes shared AWS files holding the profiles given as
// "name=keyid" (static keys whose key id says which fake account they
// reach), in a new home, and points the SDK at them.
func sharedFilesFor(t *testing.T, profiles ...string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	writeSharedFiles(t, profiles...)
}

// writeSharedFiles writes the shared AWS files of the profiles given as
// "name=keyid" or "name=keyid@region" (region eu-west-1 by default) in a
// temporary directory and points the SDK at them.
func writeSharedFiles(t *testing.T, profiles ...string) {
	t.Helper()
	dir := t.TempDir()
	var cfg, creds strings.Builder
	for _, p := range profiles {
		name, key, _ := strings.Cut(p, "=")
		key, region, ok := strings.Cut(key, "@")
		if !ok {
			region = "eu-west-1"
		}
		if name == "default" {
			fmt.Fprintf(&cfg, "[default]\nregion = %s\n", region)
		} else {
			fmt.Fprintf(&cfg, "[profile %s]\nregion = %s\n", name, region)
		}
		fmt.Fprintf(&creds, "[%s]\naws_access_key_id = %s\naws_secret_access_key = x\n", name, key)
	}
	cfgPath, credPath := filepath.Join(dir, "config"), filepath.Join(dir, "credentials")
	if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, []byte(creds.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgPath)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credPath)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
}

// fakeAccounts makes callerAccount answer from the static key id of the
// credentials: a key id "KEY<account>" reaches that account, a key id
// "DENIED..." fails as an expired session. It counts the calls.
func fakeAccounts(t *testing.T) *int {
	t.Helper()
	var mu sync.Mutex
	calls := new(int)
	old := callerAccount
	callerAccount = func(ctx context.Context, cfg awssdk.Config) (string, error) {
		mu.Lock()
		*calls++
		mu.Unlock()
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(c.AccessKeyID, "DENIED") {
			return "", fmt.Errorf("%w: ExpiredToken: the SSO session has expired", platform.ErrUnauthorized)
		}
		return strings.TrimPrefix(c.AccessKeyID, "KEY"), nil
	}
	t.Cleanup(func() { callerAccount = old })
	return calls
}

func TestResolveProfilesAndMemo(t *testing.T) {
	ctx := context.Background()
	sharedFilesFor(t, "default=KEY111111111111", "dev=KEY222222222222", "dev-admin=KEY222222222222", "broken=DENIED1")
	calls := fakeAccounts(t)
	m := &memMemo{}
	src := profileSource{}
	rs, _ := src.reaches(ctx)
	got := resolveProfiles(ctx, rs, m, false, true)
	if *calls != 4 || len(got) != 4 {
		t.Fatalf("first resolve: %d calls, %+v", *calls, got)
	}
	accounts, unknown := accountsOf(got)
	if len(accounts) != 2 || accounts[0].ID != "111111111111" || accounts[1].Profile != "dev" ||
		!slices.Equal(accounts[1].Profiles, []string{"dev", "dev-admin"}) {
		t.Errorf("accounts = %+v", accounts)
	}
	if len(unknown) != 1 || unknown[0].Name != "broken" || !strings.Contains(unknown[0].Error, "expired") {
		t.Errorf("unknown = %+v", unknown)
	}
	// The memo answers the next run; a new profile is asked alone, and a
	// profile gone from the files leaves the memo.
	sharedFilesFor(t, "default=KEY111111111111", "dev=KEY222222222222", "lab=KEY333333333333")
	rs, _ = src.reaches(ctx)
	*calls = 0
	got = resolveProfiles(ctx, rs, m, false, true)
	if *calls != 1 {
		t.Errorf("second resolve asked %d profiles, want only the new one", *calls)
	}
	if names := memoNames(ctx, m); !slices.Equal(names, []string{"default", "dev", "lab"}) {
		t.Errorf("memo holds %v", names)
	}
	accounts, _ = accountsOf(got)
	if len(accounts) != 3 {
		t.Errorf("accounts = %+v", accounts)
	}
	// --refresh asks every profile; offline asks none.
	*calls = 0
	resolveProfiles(ctx, rs, m, true, true)
	if *calls != 3 {
		t.Errorf("refresh asked %d profiles", *calls)
	}
	*calls = 0
	resolveProfiles(ctx, rs, m, true, false)
	if *calls != 0 {
		t.Errorf("offline asked %d profiles", *calls)
	}
}

func memoNames(ctx context.Context, m *memMemo) []string {
	var names []string
	for n := range readAccountsMemo(ctx, m) {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func TestResolveKeepsTheLastKnownAccount(t *testing.T) {
	ctx := context.Background()
	sharedFilesFor(t, "default=KEY111111111111", "prod=KEY222222222222")
	fakeAccounts(t)
	m := &memMemo{}
	rs, _ := profileSource{}.reaches(ctx)
	resolveProfiles(ctx, rs, m, false, true)
	sharedFilesFor(t, "default=KEY111111111111", "prod=DENIED2")
	rs, _ = profileSource{}.reaches(ctx)
	got := resolveProfiles(ctx, rs, m, true, true)
	accounts, unknown := accountsOf(got)
	if len(unknown) != 0 || len(accounts) != 2 || accounts[1].ID != "222222222222" {
		t.Fatalf("accounts = %+v, unknown %+v", accounts, unknown)
	}
	if p := got[1]; p.Error == "" {
		t.Errorf("the failed check is not recorded: %+v", p)
	}
}

func TestAccountsOfPicksTheProfile(t *testing.T) {
	ps := []memoProfile{
		{Name: "b-admin", Account: "222222222222"},
		{Name: "a-read", Account: "222222222222", Error: "expired"},
		{Name: "main", Account: "111111111111"},
		{Name: "z-main", Account: "111111111111"},
	}
	accounts, _ := accountsOf(ps)
	if accounts[0].ID != "111111111111" || accounts[0].Profile != "main" || !slices.Equal(accounts[0].Profiles, []string{"main", "z-main"}) {
		t.Errorf("the first profile by name does not win: %+v", accounts[0])
	}
	if accounts[1].Profile != "b-admin" || !slices.Equal(accounts[1].Profiles, []string{"b-admin", "a-read"}) {
		t.Errorf("the first profile that worked does not win: %+v", accounts[1])
	}
}

func TestCheckReachTimesOut(t *testing.T) {
	old := callerAccount
	callerAccount = func(ctx context.Context, _ awssdk.Config) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	t.Cleanup(func() { callerAccount = old })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := checkReach(ctx, reach{name: "slow", load: func(context.Context) (awssdk.Config, error) { return awssdk.Config{}, nil }})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "no answer") {
		t.Errorf("checkReach = %v", err)
	}
}
