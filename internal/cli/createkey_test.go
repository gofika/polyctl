package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
)

// setupCreatedKey is setupMulti with a/fakePlatform holding an access key
// the login created, which logout deletes only on request.
func setupCreatedKey(t *testing.T) (dir, cfgPath string) {
	t.Helper()
	dir, cfgPath = setupMulti(t)
	if err := creds.NewFile(dir).Set(creds.Key("a", p1), map[string]string{"token": "access-k", "grant": "k", "key": "AKIAK"}); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

// In scripts the key the login created is kept without --yes, with a note,
// and deleted with it; the account is removed either way.
func TestAuthLogoutCreatedKeyInScripts(t *testing.T) {
	_, cfgPath := setupCreatedKey(t)
	code, _, stderr := mainRun(cfgPath, "auth", "logout", p1, "--profile", "a")
	if code != ExitOK || len(revokedGrants()) != 0 || !strings.Contains(stderr, "note: the access key AKIAK is kept: pass --yes to delete it with the account") {
		t.Errorf("without --yes: exit %d, revoked %v, stderr %q", code, revokedGrants(), stderr)
	}
	if got := accountNames(loadConfig(t, cfgPath)); got != "a/"+p2+" b/"+p2 {
		t.Errorf("accounts = %q", got)
	}

	resetFake()
	_, cfgPath = setupCreatedKey(t)
	code, _, stderr = mainRun(cfgPath, "auth", "logout", p1, "--profile", "a", "--yes")
	if code != ExitOK || !reflect.DeepEqual(revokedGrants(), []string{"a/" + p1 + ":k"}) || !strings.Contains(stderr, "deleted the access key AKIAK") {
		t.Errorf("--yes: exit %d, revoked %v, stderr %q", code, revokedGrants(), stderr)
	}
}

// A key that cannot be deleted is a warning: the account is removed.
func TestAuthLogoutCreatedKeyFailure(t *testing.T) {
	_, cfgPath := setupCreatedKey(t)
	fakeMu.Lock()
	fakeRevokeErr = errFakeDelete
	fakeMu.Unlock()
	code, _, stderr := mainRun(cfgPath, "auth", "logout", p1, "--profile", "a", "--yes")
	if code != ExitOK || !strings.Contains(stderr, "warning: the access key AKIAK could not be deleted (fake delete failure)") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if got := accountNames(loadConfig(t, cfgPath)); got != "a/"+p2+" b/"+p2 {
		t.Errorf("accounts = %q", got)
	}
}

// On a terminal the removal asks whether to delete the key too.
func TestAuthLogoutCreatedKeyAsks(t *testing.T) {
	for _, yes := range []bool{true, false} {
		resetFake()
		_, cfgPath := setupCreatedKey(t)
		ref := (config.AccountRef{Profile: "a", Platform: fakePlatform}).String()
		_, stderr, err, p := runPick(t, cfgPath, []any{[]string{ref}, true, yes}, "auth", "logout", "--keep-inventory")
		if err != nil {
			t.Fatalf("logout: %v (stderr %q)", err, stderr)
		}
		if titles := p.Titles(); len(titles) != 3 || titles[2] != "confirm:Also delete the access key AKIAK?" {
			t.Errorf("questions %v", titles)
		}
		if deleted := len(revokedGrants()) == 1; deleted != yes {
			t.Errorf("answer %v: revoked %v", yes, revokedGrants())
		}
	}
}

// --create-key is a flag of the AWS login: another platform refuses it,
// and so does a --set method it contradicts, before anything is asked.
func TestAuthLoginCreateKeyFlag(t *testing.T) {
	_, cfgPath := setup(t, true)
	code, _, stderr := mainRun(cfgPath, "auth", "login", p1, "--profile", "a", "--create-key")
	if code != ExitUsage || !strings.Contains(stderr, "--create-key is a flag of the aws login") {
		t.Errorf("other platform: exit %d, stderr %q", code, stderr)
	}
	code, _, stderr = mainRun(cfgPath, "auth", "login", "aws", "--profile", "a", "--create-key", "--set", "method=keys")
	if code != ExitUsage || !strings.Contains(stderr, "contradict") || loginCalls() != 0 {
		t.Errorf("contradiction: exit %d, stderr %q", code, stderr)
	}
}
