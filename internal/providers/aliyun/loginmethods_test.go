package aliyun

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// A login on a terminal asks for the method with LoginMethods: both
// methods, each covering one account, an AccessKey preselected at a first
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
		{"no method", map[string]string{metaRegion: "cn-hangzhou"}, methodAccessKey},
	} {
		key, opts, def := p.LoginMethods(c.existing, map[string]string{metaSite: "cn"})
		if key != metaMethod || len(opts) != 2 || opts[0].Value != methodAccessKey || opts[1].Value != methodCLIProfile || def != c.want {
			t.Errorf("%s: key %q, options %v, default %q (want %q)", c.name, key, opts, def, c.want)
		}
	}
	_, opts, _ := p.LoginMethods(nil, nil)
	if opts[0].Label != prompt.Cells("Enter an AccessKey", "one account") || opts[1].Label != prompt.Cells("Import the AccessKey of an aliyun CLI profile", "one account") {
		t.Errorf("labels: %v", opts)
	}
}

// Nothing is asked when --set method, the AccessKey or aliyun_profile
// decides; an option given empty decides nothing.
func TestLoginMethodsNothingToAsk(t *testing.T) {
	p := &provider{}
	for _, given := range []map[string]string{
		{metaMethod: methodCLIProfile},
		{secretKeyID: "LTAI"},
		{secretKeySecret: "-"},
		{optCLIProfile: "work"},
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

// cliLoginFake is a fake STS that gives every key account 42.
func cliLoginFake(t *testing.T) *[]string {
	t.Helper()
	f := newFakeAPI(t)
	withFakeEndpoint(t, f)
	var seen []string
	f.on("GetCallerIdentity", func(q url.Values) (int, any) {
		seen = append(seen, q.Get("AccessKeyId"))
		return 200, map[string]any{"AccountId": "42", "Arn": "acs:ram::42:user/dev", "IdentityType": "RAMUser"}
	})
	return &seen
}

// cliLogin runs a login of the site cn with no AccessKey in the
// environment and the given aliyun CLI config path.
func cliLogin(t *testing.T, cfgPath string, interactive bool, pick *prompttest.Picker, opts, existing map[string]string) (*platform.LoginResult, string, error) {
	t.Helper()
	t.Setenv(envKeyID, "")
	t.Setenv(envKeySecret, "")
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", cfgPath)
	o := map[string]string{metaSite: "cn"}
	for k, v := range opts {
		o[k] = v
	}
	var stderr bytes.Buffer
	in := platform.LoginInput{Interactive: interactive, Options: o, Existing: existing, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr, NoBrowser: true}
	if pick != nil {
		in.Picker = pick
	}
	res, err := (&provider{}).Login(context.Background(), in)
	return res, stderr.String(), err
}

// Choosing the CLI profile method on a terminal lists the profiles of the
// CLI config, with their mode and region, the CLI's current one
// preselected; the key of the chosen one is imported and recorded.
func TestLoginCLIProfileIsChosenFromAList(t *testing.T) {
	seen := cliLoginFake(t)
	pick := prompttest.New(t, "default")
	res, _, err := cliLogin(t, writeCLIConfig(t, cliConfigJSON), true, pick, map[string]string{metaMethod: methodCLIProfile}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pick.Asked) != 1 {
		t.Fatalf("asked %+v", pick.Asked)
	}
	q := pick.Asked[0]
	if q.Default != "work" || len(q.Options) != 3 || q.Options[0].Label != prompt.Cells("default", "AK", "cn-beijing") || q.Options[2].Label != prompt.Cells("sso", "RamRoleArn", "cn-hangzhou") {
		t.Errorf("asked %+v", q)
	}
	if len(*seen) != 1 || (*seen)[0] != "LTAIdefault00001" || res.Secret[secretKeyID] != "LTAIdefault00001" {
		t.Errorf("verified %v, stored %v", *seen, res.Secret)
	}
	if res.Metadata[metaMethod] != methodCLIProfile || res.Metadata[metaCLIProfile] != "default" || res.Metadata[metaRegion] != "cn-beijing" {
		t.Errorf("metadata %v", res.Metadata)
	}

	// A re-login of that account takes the stored method without the
	// answer, and preselects the stored profile.
	pick = prompttest.New(t, "work")
	res, _, err = cliLogin(t, writeCLIConfig(t, cliConfigJSON), true, pick, nil, res.Metadata)
	if err != nil || len(pick.Asked) != 1 || pick.Asked[0].Default != "default" || res.Metadata[metaCLIProfile] != "work" {
		t.Errorf("re-login: %v, %v, asked %+v", res, err, pick.Asked)
	}
	// A stored profile the CLI no longer has preselects the current one.
	pick = prompttest.New(t, "work")
	if _, _, err := cliLogin(t, writeCLIConfig(t, cliConfigJSON), true, pick, nil, map[string]string{metaMethod: methodCLIProfile, metaCLIProfile: "gone"}); err != nil || pick.Asked[0].Default != "work" {
		t.Errorf("gone profile: %v, asked %+v", err, pick.Asked)
	}
}

// A profile that is not in AK mode is listed, and refused once chosen.
func TestLoginCLIProfileNotAKRefusedWhenChosen(t *testing.T) {
	seen := cliLoginFake(t)
	pick := prompttest.New(t, "sso")
	_, _, err := cliLogin(t, writeCLIConfig(t, cliConfigJSON), true, pick, map[string]string{metaMethod: methodCLIProfile}, nil)
	if err == nil || !strings.Contains(err.Error(), "uses mode RamRoleArn; only AK (AccessKey) profiles can be imported") || len(*seen) != 0 {
		t.Errorf("err %v, verified %v", err, *seen)
	}
}

// Without a CLI config, or with one without a profile, the method is
// refused once chosen: not found (exit code 4), naming the file and what
// to do.
func TestLoginCLIProfileWithoutConfig(t *testing.T) {
	cliLoginFake(t)
	missing := filepath.Join(t.TempDir(), "config.json")
	empty := writeCLIConfig(t, `{"current":"","profiles":[]}`)
	for _, path := range []string{missing, empty} {
		for _, interactive := range []bool{true, false} {
			_, _, err := cliLogin(t, path, interactive, prompttest.New(t), map[string]string{metaMethod: methodCLIProfile}, nil)
			if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "aliyun configure") || !strings.Contains(err.Error(), "log in with an AccessKey") {
				t.Errorf("%s (interactive %v): %v", path, interactive, err)
			}
		}
	}
}

// In scripts nothing changed without --set method; method=aliyun_profile
// alone imports the CLI's current profile.
func TestLoginMethodNonInteractive(t *testing.T) {
	seen := cliLoginFake(t)
	cfg := writeCLIConfig(t, cliConfigJSON)
	res, _, err := cliLogin(t, cfg, false, nil, map[string]string{metaMethod: methodCLIProfile}, nil)
	if err != nil || res.Metadata[metaCLIProfile] != "work" || (*seen)[0] != "LTAIwork00000001" {
		t.Errorf("method alone: %v, %v", res, err)
	}
	// An account whose key was imported is not imported again unasked.
	for _, existing := range []map[string]string{nil, {metaMethod: methodCLIProfile, metaCLIProfile: "work"}} {
		_, _, err := cliLogin(t, cfg, false, nil, nil, existing)
		if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set aliyun_profile=<profile>") {
			t.Errorf("existing %v: %v", existing, err)
		}
	}
	// A typed key keeps method access_key.
	res, _, err = cliLogin(t, cfg, false, nil, map[string]string{secretKeyID: "LTAItyped", secretKeySecret: "typedsecret"}, nil)
	if err != nil || res.Metadata[metaMethod] != methodAccessKey || res.Metadata[metaCLIProfile] != "" {
		t.Errorf("typed key: %v, %v", res, err)
	}
	for _, c := range []struct {
		opts map[string]string
		want string
	}{
		{map[string]string{metaMethod: "sso"}, `unknown login method "sso"`},
		{map[string]string{metaMethod: methodAccessKey, optCLIProfile: "work"}, "takes no aliyun_profile"},
		{map[string]string{metaMethod: methodCLIProfile, secretKeyID: "LTAI"}, "takes no access_key_id"},
	} {
		if _, _, err := cliLogin(t, cfg, false, nil, c.opts, nil); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.opts, err)
		}
	}
}

// The environment's AccessKey is asked about only on the AccessKey path:
// importing a CLI profile asks nothing about it.
func TestLoginCLIProfileSkipsEnvKey(t *testing.T) {
	seen := cliLoginFake(t)
	t.Setenv("ALIBABA_CLOUD_CLI_CONFIG", writeCLIConfig(t, cliConfigJSON))
	t.Setenv(envKeyID, "LTAIenv")
	t.Setenv(envKeySecret, "envsecret")
	pick := prompttest.New(t, "work")
	in := platform.LoginInput{Interactive: true, Picker: pick, Options: map[string]string{metaSite: "cn", metaMethod: methodCLIProfile},
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, NoBrowser: true}
	res, err := (&provider{}).Login(context.Background(), in)
	if err != nil || len(pick.Asked) != 1 || res.Secret[secretKeyID] != "LTAIwork00000001" || len(*seen) != 1 {
		t.Errorf("%v, %v, asked %+v, verified %v", res, err, pick.Asked, *seen)
	}
}

// In scripts, method=aliyun_profile alone with a CLI config that names no
// current profile is not found, saying which profile to pass.
func TestLoginCLIProfileWithoutCurrent(t *testing.T) {
	cliLoginFake(t)
	path := writeCLIConfig(t, `{"current":"","profiles":[{"name":"work","mode":"AK","access_key_id":"LTAIwork00000001","access_key_secret":"s"}]}`)
	_, _, err := cliLogin(t, path, false, nil, map[string]string{metaMethod: methodCLIProfile}, nil)
	if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "has no current profile: pass --set aliyun_profile=<profile> (available: work)") {
		t.Errorf("err %v", err)
	}
}
