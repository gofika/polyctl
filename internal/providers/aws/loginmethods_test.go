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

// A login on a terminal asks for the method with LoginMethods: sso at a
// first login, the method of the account after that.
func TestLoginMethods(t *testing.T) {
	p := &provider{}
	sharedConfig(t, "[profile work]\nregion = eu-west-1\n")
	for _, c := range []struct {
		name     string
		existing map[string]string
		want     string
	}{
		{"first login", nil, methodSSO},
		{"sso account", map[string]string{metaMethod: methodSSO}, methodSSO},
		{"keys account", map[string]string{metaMethod: methodKeys}, methodKeys},
		{"profile account", map[string]string{metaMethod: "Profile"}, methodProfile},
		{"no metadata", map[string]string{}, methodSSO},
		{"unknown stored method", map[string]string{metaMethod: "saml"}, methodSSO},
	} {
		key, opts, def := p.LoginMethods(c.existing, map[string]string{metaRegion: "eu-west-1"})
		if key != metaMethod || len(opts) != 3 || opts[0].Value != methodSSO || opts[1].Value != methodKeys || opts[2].Value != methodProfile || def != c.want {
			t.Errorf("%s: key %q, options %v, default %q (want %q)", c.name, key, opts, def, c.want)
		}
	}
	_, opts, _ := p.LoginMethods(nil, nil)
	for i, want := range []string{
		prompt.Cells("Log in with IAM Identity Center in the browser", "one account"),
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
	}{{nil, methodSSO}, {map[string]string{metaMethod: methodProfile}, methodProfile}} {
		_, opts, def := (&provider{}).LoginMethods(c.existing, nil)
		if len(opts) != 3 || opts[0].Value != methodSSO || opts[1].Value != methodKeys || opts[2].Value != methodProfile || def != c.want {
			t.Errorf("%v: options %v, default %q", c.existing, opts, def)
		}
	}
	_, stderr, _, err := login(t, true, strings.NewReader(""), map[string]string{"method": methodProfile}, nil)
	if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "aws configure sso") || !strings.Contains(err.Error(), "another method") {
		t.Errorf("profile chosen without a profile: %v (stderr %q)", err, stderr)
	}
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
		{map[string]string{metaStartURL: "https://x.awsapps.com/start"}, methodSSO},
		{map[string]string{metaAccountID: "111122223333", metaRegion: "us-west-2"}, methodSSO},
		{map[string]string{metaAWSProfile: "work"}, methodProfile},
	} {
		for _, existing := range []map[string]string{nil, {metaMethod: methodSSO}} {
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
	for _, k := range []string{metaStartURL, secretSessionToken, metaAWSProfile} {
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

// The non-interactive flow does not take the method from the options: a
// first login without --set method stays a usage error, and a re-login
// keeps the stored method.
func TestLoginNonInteractiveMethodUnchanged(t *testing.T) {
	clearKeyEnv(t)
	seen := stubVerify(t)
	_, _, _, err := login(t, false, refusingReader{t}, map[string]string{secretAccessKeyID: "AKIA", secretSecretAccessKey: "s"}, nil)
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set method=keys") {
		t.Errorf("first login with keys and no method = %v, want the usage error", err)
	}
	res, _, _, err := login(t, false, refusingReader{t}, map[string]string{secretAccessKeyID: "AKIA", secretSecretAccessKey: "s"}, map[string]string{metaMethod: methodKeys})
	if err != nil || res.Metadata[metaMethod] != methodKeys || seen.AccessKeyID != "AKIA" {
		t.Errorf("re-login of a keys account: %v %+v", err, res)
	}
}
