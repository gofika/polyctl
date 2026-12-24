package aws

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// refusingReader fails the test when the login reads stdin.
type refusingReader struct{ t *testing.T }

func (r refusingReader) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// stubVerify replaces the STS check and records the credentials it was
// given.
func stubVerify(t *testing.T) *awssdk.Credentials {
	t.Helper()
	var seen awssdk.Credentials
	old := verifyLogin
	verifyLogin = func(ctx context.Context, cfg awssdk.Config) (*platform.Identity, error) {
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return nil, err
		}
		seen = c
		return &platform.Identity{Account: "111122223333", User: "arn:aws:iam::111122223333:user/dev"}, nil
	}
	t.Cleanup(func() { verifyLogin = old })
	return &seen
}

func clearKeyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{envAccessKeyID, envSecretAccessKey, envSessionToken} {
		t.Setenv(k, "")
	}
}

// login runs the provider's Login with a counting browser.
func login(t *testing.T, interactive bool, stdin io.Reader, opts, existing map[string]string) (*platform.LoginResult, string, int, error) {
	t.Helper()
	var stderr bytes.Buffer
	opened := 0
	res, err := (&provider{}).Login(context.Background(), platform.LoginInput{
		Interactive: interactive, Options: opts, Existing: existing,
		Stdin: stdin, Stdout: &bytes.Buffer{}, Stderr: &stderr,
		OpenBrowser: func(string) error { opened++; return nil },
	})
	return res, stderr.String(), opened, err
}

// The non-interactive flow asks nothing and reads nothing: an open choice or
// a missing value is a usage error naming the --set key, before any request.
func TestLoginNonInteractiveNeverAsks(t *testing.T) {
	clearKeyEnv(t)
	seen := stubVerify(t)
	for _, tc := range []struct {
		name    string
		opts    map[string]string
		want    []string
		wantNot string
	}{
		{"no method", nil, []string{"--set method=console", "--set method=keys", "--set method=profile"}, ""},
		{"keys without values", map[string]string{"method": "keys"}, []string{"--set access_key_id=<id>", "--set secret_access_key=-", envAccessKeyID, envSecretAccessKey, envSessionToken}, ""},
		{"keys without the secret", map[string]string{"method": "keys", "access_key_id": "AKIAONE"}, []string{"--set secret_access_key=-"}, "--set access_key_id"},
		{"keys without the id", map[string]string{"method": "keys", "secret_access_key": "s"}, []string{"--set access_key_id=<id>"}, "--set secret_access_key"},
		{"the removed sso method", map[string]string{"method": "sso"}, []string{"--set method=console", "method=profile"}, ""},
	} {
		_, stderr, opened, err := login(t, false, refusingReader{t}, tc.opts, nil)
		if !errors.Is(err, app.ErrUsage) {
			t.Errorf("%s: %v, want a usage error", tc.name, err)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error does not name %q: %v", tc.name, w, err)
			}
		}
		if tc.wantNot != "" && strings.Contains(err.Error(), tc.wantNot) {
			t.Errorf("%s: the error names %q, which was given: %v", tc.name, tc.wantNot, err)
		}
		if opened != 0 || stderr != "" || seen.AccessKeyID != "" {
			t.Errorf("%s: browser opened %d time(s), stderr %q, verified %q; want none of it", tc.name, opened, stderr, seen.AccessKeyID)
		}
	}
}

// The keys method takes its values from --set, then from the environment as
// a whole, and prompts only in the interactive flow.
func TestLoginKeysSources(t *testing.T) {
	clearKeyEnv(t)
	seen := stubVerify(t)

	res, stderr, _, err := login(t, false, refusingReader{t}, map[string]string{"method": "keys", "access_key_id": "AKIASET", "secret_access_key": "setsecret"}, nil)
	if err != nil || seen.AccessKeyID != "AKIASET" || seen.SecretAccessKey != "setsecret" || seen.SessionToken != "" {
		t.Fatalf("--set keys: %v %+v", err, seen)
	}
	if res.Secret[secretAccessKeyID] != "AKIASET" || res.Secret[secretSecretAccessKey] != "setsecret" || res.Metadata[metaMethod] != methodKeys ||
		res.Metadata[metaAccountID] != "111122223333" {
		t.Errorf("--set keys result: %+v", res)
	}
	if _, has := res.Secret[secretSessionToken]; has || stderr != "" {
		t.Errorf("--set keys: session token stored or something printed: %+v / %q", res.Secret, stderr)
	}
	if res, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "keys", "access_key_id": "AKIASET", "secret_access_key": "s", "session_token": "tok"}, nil); err != nil || res.Secret[secretSessionToken] != "tok" {
		t.Errorf("--set session_token: %v %+v", err, res)
	}

	t.Setenv(envAccessKeyID, "AKIAENV")
	t.Setenv(envSecretAccessKey, "envsecret")
	t.Setenv(envSessionToken, "envtoken")
	res, stderr, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "keys"}, nil)
	if err != nil || seen.AccessKeyID != "AKIAENV" || seen.SecretAccessKey != "envsecret" || seen.SessionToken != "envtoken" {
		t.Fatalf("environment keys: %v %+v", err, seen)
	}
	if !strings.Contains(stderr, envAccessKeyID) || strings.Contains(stderr, "envsecret") || res.Secret[secretSessionToken] != "envtoken" {
		t.Errorf("environment keys: stderr %q, secret %+v", stderr, res.Secret)
	}
	// --set wins as a pair, and takes nothing of the environment's pair.
	if _, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "keys", "access_key_id": "AKIASET", "secret_access_key": "s"}, nil); err != nil || seen.AccessKeyID != "AKIASET" || seen.SessionToken != "" {
		t.Errorf("--set over the environment: %v %+v", err, seen)
	}
	if _, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "keys", "access_key_id": "AKIASET"}, nil); !errors.Is(err, app.ErrUsage) {
		t.Errorf("half a key next to the environment = %v, want a usage error", err)
	}

	// Interactive: the three questions, in order.
	clearKeyEnv(t)
	res, stderr, _, err = login(t, true, strings.NewReader("AKIAASK\nasksecret\n\n"), map[string]string{"method": "keys"}, nil)
	if err != nil || seen.AccessKeyID != "AKIAASK" || seen.SecretAccessKey != "asksecret" {
		t.Fatalf("interactive keys: %v %+v", err, seen)
	}
	for _, label := range []string{"Access key id: ", "Secret access key: ", "Session token"} {
		if !strings.Contains(stderr, label) {
			t.Errorf("interactive keys: the question %q was not asked: %q", label, stderr)
		}
	}
	// Interactive, with the method left by the options: the login asks no
	// method of its own, and an access key wins over the stored method.
	res, stderr, _, err = login(t, true, strings.NewReader("asksecret\n\n"), map[string]string{"access_key_id": "AKIAIMP"}, map[string]string{metaMethod: methodSSO})
	if err != nil || seen.AccessKeyID != "AKIAIMP" || res.Metadata[metaMethod] != methodKeys || strings.Contains(stderr, "Method") {
		t.Errorf("method left by the options: %v %+v (stderr %q)", err, res, stderr)
	}
}

// The profile method asks nothing, on a terminal or not: the profile it
// checks the credentials with is the one stored before, else "default",
// else the first by name. No account is a default.
func TestLoginProfileAsksNothing(t *testing.T) {
	stubVerify(t)
	dir := t.TempDir()
	cfgFile, credFile := filepath.Join(dir, "config"), filepath.Join(dir, "credentials")
	if err := os.WriteFile(cfgFile, []byte("[default]\nregion = eu-west-1\n\n[profile work]\nregion = eu-central-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credFile, []byte("[default]\naws_access_key_id = AKIADEF\naws_secret_access_key = s\n\n[work]\naws_access_key_id = AKIAWORK\naws_secret_access_key = s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credFile)
	for _, k := range []string{"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", envAccessKeyID, envSecretAccessKey, envSessionToken} {
		t.Setenv(k, "")
	}
	res, stderr, _, err := login(t, false, refusingReader{t}, map[string]string{"method": "profile"}, nil)
	if err != nil || res.Metadata[metaAWSProfile] != "default" {
		t.Fatalf("default profile: %v %+v", err, res)
	}
	if strings.Contains(stderr, "AWS profile name") || strings.Contains(stderr, "default") || !strings.Contains(stderr, "every AWS account the 2 profiles") {
		t.Errorf("default profile: stderr %q", stderr)
	}
	// A re-authentication keeps its profile; --set wins and says nothing.
	if res, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile"}, map[string]string{metaAWSProfile: "work"}); err != nil || res.Metadata[metaAWSProfile] != "work" {
		t.Errorf("existing profile: %v %+v", err, res)
	}
	if res, stderr, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile", "aws_profile": "work"}, nil); err != nil || res.Metadata[metaAWSProfile] != "work" || strings.Contains(stderr, "using AWS profile") {
		t.Errorf("--set aws_profile: %v %+v (stderr %q)", err, res, stderr)
	}
	// The disabled accounts of a re-login stay; --set replaces them, and
	// takes account ids only.
	if res, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile"}, map[string]string{metaAWSProfile: "work", metaDisabledAccounts: "222222222222"}); err != nil || res.Metadata[metaDisabledAccounts] != "222222222222" {
		t.Errorf("kept disabled accounts: %v %+v", err, res)
	}
	if res, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile", metaDisabledAccounts: ""}, map[string]string{metaAWSProfile: "work", metaDisabledAccounts: "222222222222"}); err != nil || res.Metadata[metaDisabledAccounts] != "" {
		t.Errorf("cleared disabled accounts: %v %+v", err, res)
	}
	if _, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile", metaDisabledAccounts: "lab"}, nil); !errors.Is(err, app.ErrUsage) {
		t.Errorf("disabled_accounts=lab = %v, want a usage error", err)
	}
	// The account of the home profile is disabled like any other: a
	// re-login keeps it disabled, and --set may disable it while other
	// profiles may reach other accounts.
	if res, stderr, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile"}, map[string]string{metaAWSProfile: "work", metaDisabledAccounts: "111122223333,222222222222"}); err != nil ||
		res.Metadata[metaDisabledAccounts] != "111122223333,222222222222" || strings.Contains(stderr, "enabled again") {
		t.Errorf("re-login with the home account disabled: %v %+v (stderr %q)", err, res, stderr)
	}
	// Both profiles reach 111122223333: disabling it disables every account.
	if _, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile", metaDisabledAccounts: "111122223333"}, nil); !errors.Is(err, app.ErrUsage) {
		t.Errorf("--set disabled_accounts with every account = %v, want a usage error", err)
	}
	// Another profile reaching another account leaves one enabled.
	old := verifyLogin
	verifyLogin = func(ctx context.Context, cfg awssdk.Config) (*platform.Identity, error) {
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return nil, err
		}
		if c.AccessKeyID == "AKIAWORK" {
			return &platform.Identity{Account: "444455556666"}, nil
		}
		return &platform.Identity{Account: "111122223333"}, nil
	}
	if res, _, _, err = login(t, false, refusingReader{t}, map[string]string{"method": "profile", metaDisabledAccounts: "111122223333"}, nil); err != nil || res.Metadata[metaDisabledAccounts] != "111122223333" {
		t.Errorf("--set disabled_accounts with the home account: %v %+v", err, res)
	}
	verifyLogin = old
	// Interactive: nothing is asked either.
	if res, stderr, _, err = login(t, true, refusingReader{t}, map[string]string{"method": "profile"}, nil); err != nil || res.Metadata[metaAWSProfile] != "default" ||
		strings.Contains(stderr, "eu-central-1") {
		t.Errorf("interactive profile: %v %+v (stderr %q)", err, res, stderr)
	}
	// Shared files without a profile: an error naming them, nothing asked.
	empty := filepath.Join(dir, "none")
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
	if _, _, _, err = login(t, true, refusingReader{t}, map[string]string{"method": "profile"}, nil); !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), empty) {
		t.Errorf("no shared profile: %v", err)
	}
}

func TestCoverageChange(t *testing.T) {
	p := &provider{}
	m := func(def, disabled string) map[string]string {
		return map[string]string{metaMethod: methodProfile, metaAWSProfile: def, metaDisabledAccounts: disabled}
	}
	if dropped, changed := p.CoverageChange(m("default", "111111111111"), m("default", "111111111111,222222222222")); len(dropped) != 1 || dropped[0] != "222222222222" || !changed {
		t.Errorf("disable = %v %v", dropped, changed)
	}
	if dropped, changed := p.CoverageChange(m("default", "222222222222"), m("default", "")); len(dropped) != 0 || !changed {
		t.Errorf("enable = %v %v", dropped, changed)
	}
	if _, changed := p.CoverageChange(m("default", ""), m("prod", "")); !changed {
		t.Error("a new default profile is no change")
	}
	if _, changed := p.CoverageChange(m("default", ""), m("default", "")); changed {
		t.Error("the same login is a change")
	}
}
