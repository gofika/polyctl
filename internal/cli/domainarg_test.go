package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// A domain may be given as it is at hand: the address of a page.
func TestDomainArgumentFromAnAddress(t *testing.T) {
	dir, cfgPath := setup(t, true)
	seed(t, dir, []platform.Zone{{ID: "z1", Name: "example.com"}}, map[string][]platform.Record{
		"z1": {{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "203.0.113.10"}}})
	stdout, stderr, err := run(t, cfgPath, "dns", "list", "https://alice:pw@example.com/pricing?token=abc", "--offline")
	if err != nil || !strings.Contains(stdout, "203.0.113.10") || !strings.Contains(stderr, "note: the domain is read as example.com\n") || strings.Contains(stderr, "token") {
		t.Errorf("dns list = %q, %q, %v", stdout, stderr, err)
	}
	if _, stderr, err = run(t, cfgPath, "domain", "which", "example.com", "--offline"); err != nil || strings.Contains(stderr, "is read as") {
		t.Errorf("which = %q, %v", stderr, err)
	}
	r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "list", "203.0.113.10", "--offline")
	if r.code != ExitUsage || !strings.Contains(r.err.Error(), "polyctl find 203.0.113.10") {
		t.Errorf("dns list of an address: exit %d, %v", r.code, r.err)
	}
}

// Two logins to one account see the same zone: that is one owner, and
// nothing is asked. Two accounts with a zone of the same name stay two.
func TestZoneSeenByTwoLogins(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	seedZone(t, dir, config.AccountRef{Profile: "a", Platform: fakePlatform2}, "shared.example")
	seedZone(t, dir, config.AccountRef{Profile: "b", Platform: fakePlatform2}, "shared.example")
	r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "list", "shared.example", "--offline")
	if r.code != ExitAmbiguous {
		t.Errorf("two accounts: exit %d, %v", r.code, r.err)
	}
	cfg := loadConfig(t, cfgPath)
	cfg.Profiles["b"].Platforms[fakePlatform2].Metadata["account"] = "acct-a2"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	r = runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "domain", "info", "shared.example", "--offline")
	if r.code != ExitOK || !strings.Contains(r.stdout, "acct-a2") || strings.Contains(r.stderr, "ambiguous") {
		t.Errorf("one account: exit %d, %v\n%s%s", r.code, r.err, r.stdout, r.stderr)
	}
}

// A miss says what the index knows: a slip in the name, an account the
// flags left out, a disabled account nobody looks into.
func TestMissHints(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	seedZone(t, dir, config.AccountRef{Profile: "a", Platform: fakePlatform}, "example.com")
	seedZone(t, dir, config.AccountRef{Profile: "b", Platform: fakePlatform2}, "other.example")
	seedZone(t, dir, config.AccountRef{Profile: "a", Platform: fakePlatform2}, "third.example")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"dns", "list", "www.exmaple.com"}, "did you mean example.com?"},
		{[]string{"domain", "which", "exampel.com"}, "did you mean example.com?"},
		{[]string{"domain", "info", "examples.com"}, "did you mean example.com?"},
		{[]string{"dns", "list", "example.com", "--profile", "b"}, "it is a zone of " + string(fakePlatform) + "/a, account acct-a, which --profile / --platform leave out"},
	} {
		r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), append(c.args, "--offline")...)
		if r.err == nil || !strings.Contains(r.err.Error(), c.want) {
			t.Errorf("%v = %v, want %q", c.args, r.err, c.want)
		}
	}
	r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "list", "something-else.net", "--offline")
	if r.err == nil || strings.Contains(r.err.Error(), "did you mean") || strings.Contains(r.err.Error(), "disabled") {
		t.Errorf("nothing near: %v", r.err)
	}
	cfg := loadConfig(t, cfgPath)
	cfg.Profiles["a"].Platforms[fakePlatform].Metadata["disabled_accounts"] = "acct-old"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	r = runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "list", "something-else.net", "--offline")
	if r.err == nil || !strings.Contains(r.err.Error(), "not looked into: the disabled account acct-old of ") {
		t.Errorf("disabled account: %v", r.err)
	}
}

// Without a login there is nothing to index: the message says to log in.
func TestDomainPickWithoutALogin(t *testing.T) {
	_, cfgPath := setup(t, false)
	r := runFlow(t, context.Background(), cfgPath, prompttest.New(t), strings.NewReader(""), "dns", "list")
	if r.code != ExitOK || !strings.Contains(r.err.Error(), "run `polyctl auth login`") {
		t.Errorf("exit %d, %v", r.code, r.err)
	}
}
