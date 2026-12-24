package aws

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login on a terminal asks for the method with LoginMethods: the console
// sign-in that creates a key at a first login, the way of the account
// after that.
func TestLoginMethods(t *testing.T) {
	p := &provider{}
	sharedConfig(t, "[profile work]\nregion = eu-west-1\n")
	for _, c := range []struct {
		name     string
		existing map[string]string
		want     string
	}{
		{"first login", nil, methodConsoleKey},
		{"console account", map[string]string{metaMethod: methodConsole}, methodConsole},
		{"removed sso account", map[string]string{metaMethod: methodSSO}, methodConsoleKey},
		{"keys account", map[string]string{metaMethod: methodKeys}, methodKeys},
		{"key polyctl created", map[string]string{metaMethod: methodKeys, metaKeyCreatedBy: keyCreatedByConsole}, methodConsoleKey},
		{"profile account", map[string]string{metaMethod: "Profile"}, methodProfile},
		{"no metadata", map[string]string{}, methodConsoleKey},
		{"unknown stored method", map[string]string{metaMethod: "saml"}, methodConsoleKey},
	} {
		key, opts, def := p.LoginMethods(c.existing, map[string]string{metaRegion: "eu-west-1"})
		if key != metaMethod || !methodValues(opts) || def != c.want {
			t.Errorf("%s: key %q, options %v, default %q (want %q)", c.name, key, opts, def, c.want)
		}
	}
	_, opts, _ := p.LoginMethods(nil, nil)
	for i, want := range []string{
		prompt.Cells("Sign in to the AWS console, then create an access key", "one account, no expiry"),
		prompt.Cells("Sign in to the AWS console in the browser", "one account, ends with the sign-in session"),
		prompt.Cells("Enter an access key", "one account"),
		prompt.Cells("Use a profile of ~/.aws/config", "every account the ~/.aws profiles reach"),
	} {
		if opts[i].Label != want {
			t.Errorf("label %d = %q, want %q", i, opts[i].Label, want)
		}
	}
}

// Without a profile in the shared files the profile method is listed all
// the same, and preselected for an account of that method: choosing it
// says then what to do (exit code 4).
func TestLoginMethodsWithoutSharedProfile(t *testing.T) {
	sharedConfig(t, "[sso-session corp]\nsso_region = us-east-1\n")
	for _, c := range []struct {
		existing map[string]string
		want     string
	}{{nil, methodConsoleKey}, {map[string]string{metaMethod: methodProfile}, methodProfile}} {
		_, opts, def := (&provider{}).LoginMethods(c.existing, nil)
		if !methodValues(opts) || def != c.want {
			t.Errorf("%v: options %v, default %q", c.existing, opts, def)
		}
	}
	_, stderr, _, err := login(t, true, strings.NewReader(""), map[string]string{"method": methodProfile}, nil)
	if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "aws configure sso") || !strings.Contains(err.Error(), "another method") {
		t.Errorf("profile chosen without a profile: %v (stderr %q)", err, stderr)
	}
}

// methodValues reports whether opts are every way to log in, the
// recommended one first.
func methodValues(opts []prompt.Option) bool {
	want := []string{methodConsoleKey, methodConsole, methodKeys, methodProfile}
	if len(opts) != len(want) {
		return false
	}
	for i, o := range opts {
		if o.Value != want[i] {
			return false
		}
	}
	return true
}

// sharedConfig points the shared AWS files at a config file of the given
// content and an absent credentials file.
func sharedConfig(t *testing.T, content string) {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", config)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
}

// Nothing is asked when --set method decides, or when the options give
// values only one method takes. Values of several methods leave the
// question.
func TestLoginMethodsNothingToAsk(t *testing.T) {
	p := &provider{}
	for _, c := range []struct {
		given map[string]string
		want  string
	}{
		{map[string]string{"method": "profile"}, ""},
		{map[string]string{secretAccessKeyID: "AKIA", secretSecretAccessKey: "s"}, methodKeys},
		{map[string]string{secretSessionToken: "t"}, methodKeys},
		{map[string]string{metaAWSProfile: "work"}, methodProfile},
	} {
		for _, existing := range []map[string]string{nil, {metaMethod: methodConsole}} {
			if key, opts, _ := p.LoginMethods(existing, c.given); key != "" || len(opts) != 0 {
				t.Errorf("%v: asks for %q with %v", c.given, key, opts)
			}
		}
		if got := impliedMethod(c.given); got != c.want {
			t.Errorf("%v: implied method %q, want %q", c.given, got, c.want)
		}
	}
	if key, _, _ := p.LoginMethods(nil, map[string]string{secretAccessKeyID: "AKIA", metaAWSProfile: "work"}); key != metaMethod {
		t.Errorf("values of two methods do not leave the question")
	}
	for _, k := range []string{secretAccessKeyID, secretSessionToken, metaAWSProfile} {
		given := map[string]string{k: " "}
		if key, _, _ := p.LoginMethods(map[string]string{metaMethod: methodKeys}, given); key != metaMethod || impliedMethod(given) != "" {
			t.Errorf("--set %s= empty answers the question", k)
		}
	}
}

// The default the question preselects is what the login takes without the
// answer on a terminal.
func TestLoginMethodsDefaultIsTheLogin(t *testing.T) {
	clearKeyEnv(t)
	seen := stubVerify(t)
	p := &provider{}
	existing := map[string]string{metaMethod: methodKeys}
	_, _, def := p.LoginMethods(existing, nil)
	res, stderr, _, err := login(t, true, strings.NewReader("AKIAKEEP\nsecret\n\n"), nil, existing)
	if err != nil || res.Metadata[metaMethod] != def || seen.AccessKeyID != "AKIAKEEP" {
		t.Errorf("re-login takes %v, %v; the question preselects %q (stderr %q)", res, err, def, stderr)
	}
}

// A script needs no method either when an option leaves one: the values of
// an access key are of keys, over the stored method. A first login that
// leaves the choice open is a usage error. The Alibaba Cloud name of the
// method is taken too.
func TestLoginNonInteractiveMethod(t *testing.T) {
	clearKeyEnv(t)
	seen := stubVerify(t)
	key := func(more ...string) map[string]string {
		m := map[string]string{secretAccessKeyID: "AKIA", secretSecretAccessKey: "s"}
		for i := 0; i < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name            string
		given, existing map[string]string
	}{
		{"first login", key(), nil},
		{"re-login of a console account", key(), map[string]string{metaMethod: methodConsole}},
		{"re-login of a keys account", key(), map[string]string{metaMethod: methodKeys}},
		{"the name of the other platform", key(metaMethod, "access_key"), nil},
	} {
		seen.AccessKeyID = ""
		res, _, opened, err := login(t, false, refusingReader{t}, c.given, c.existing)
		if err != nil || res.Metadata[metaMethod] != methodKeys || seen.AccessKeyID != "AKIA" || opened != 0 {
			t.Errorf("%s: %v %+v", c.name, err, res)
		}
	}
	_, _, _, err := login(t, false, refusingReader{t}, map[string]string{metaRegion: "eu-west-1"}, nil)
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set method=keys") || !strings.Contains(err.Error(), "--create-key (recommended)") {
		t.Errorf("first login without a method = %v, want the usage error", err)
	}
}
