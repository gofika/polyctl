package aliyun

import (
	"errors"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login on a terminal asks for the method with LoginMethods: both
// methods, each with what it covers, an AccessKey preselected at a first
// login and the method of the account at a re-login.
func TestLoginMethods(t *testing.T) {
	p := &provider{}
	for _, c := range []struct {
		name     string
		existing map[string]string
		want     string
	}{
		{"first login", nil, methodAccessKey},
		{"access key account", map[string]string{metaMethod: methodAccessKey}, methodAccessKey},
		{"imported account", map[string]string{metaMethod: methodCLIProfile, metaCLIProfile: "work"}, methodCLIProfile},
		{"CLI config account", map[string]string{metaMethod: methodCLIProfile}, methodCLIProfile},
		{"no method", map[string]string{metaRegion: "cn-hangzhou"}, methodAccessKey},
	} {
		key, opts, def := p.LoginMethods(c.existing, map[string]string{metaSite: "cn"})
		if key != metaMethod || len(opts) != 2 || opts[0].Value != methodAccessKey || opts[1].Value != methodCLIProfile || def != c.want {
			t.Errorf("%s: key %q, options %v, default %q (want %q)", c.name, key, opts, def, c.want)
		}
	}
	_, opts, _ := p.LoginMethods(nil, nil)
	if opts[0].Label != prompt.Cells("Enter an AccessKey", "one account") || opts[1].Label != prompt.Cells("Use the profiles of the aliyun CLI", "every account the ~/.aliyun profiles reach") {
		t.Errorf("labels: %v", opts)
	}
}

// Nothing is asked when --set method, the AccessKey, aliyun_profile or
// disabled_accounts decides; an option given empty decides nothing.
func TestLoginMethodsNothingToAsk(t *testing.T) {
	p := &provider{}
	for _, given := range []map[string]string{
		{metaMethod: methodCLIProfile},
		{secretKeyID: "LTAI"},
		{secretKeySecret: "-"},
		{optCLIProfile: "work"},
		{app.MetaDisabledAccounts: "1002"},
	} {
		for _, existing := range []map[string]string{nil, {metaMethod: methodCLIProfile}} {
			if key, opts, _ := p.LoginMethods(existing, given); key != "" || len(opts) != 0 {
				t.Errorf("%v: asks for %q with %v", given, key, opts)
			}
		}
	}
	if key, _, _ := p.LoginMethods(nil, map[string]string{optCLIProfile: " "}); key != metaMethod {
		t.Error("an empty aliyun_profile answers the question")
	}
}

// disabled_accounts is taken by the aliyun CLI method alone: it chooses
// that method, and with a key or --set method=access_key it is a usage
// error instead of being dropped.
func TestLoginMethodOfDisabledAccounts(t *testing.T) {
	in := func(opts map[string]string) platform.LoginInput { return platform.LoginInput{Options: opts} }
	if m, err := loginMethod(in(map[string]string{app.MetaDisabledAccounts: "1002"})); err != nil || m != methodCLIProfile {
		t.Errorf("disabled_accounts alone: %q, %v", m, err)
	}
	for _, opts := range []map[string]string{
		{app.MetaDisabledAccounts: "1002", secretKeyID: "LTAI", secretKeySecret: "-"},
		{app.MetaDisabledAccounts: "1002", metaMethod: methodAccessKey},
	} {
		if _, err := loginMethod(in(opts)); !errors.Is(err, app.ErrUsage) {
			t.Errorf("%v: %v, want a usage error", opts, err)
		}
	}
}

// The names the AWS login gives its methods are taken for the ones they
// stand for, and stored under the names of this platform.
func TestLoginMethodNamesOfAWS(t *testing.T) {
	for given, want := range map[string]string{"keys": methodAccessKey, "profile": methodCLIProfile, methodAccessKey: methodAccessKey, methodCLIProfile: methodCLIProfile} {
		if m, err := loginMethod(platform.LoginInput{Options: map[string]string{metaMethod: given}}); err != nil || m != want {
			t.Errorf("--set method=%s: %q, %v; want %q", given, m, err, want)
		}
	}
}
