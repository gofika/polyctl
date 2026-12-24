package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login on a terminal asks for the method with LoginMethods: the browser
// at a first login of a build with the built-in client, the method of the
// account after that. Every method is listed, Application Default
// Credentials also on a machine without them, each with what it covers.
func TestLoginMethods(t *testing.T) {
	f := newFake(t)
	withBuiltinClient(t, testBuiltin)
	p := &provider{}
	for _, haveADC := range []bool{true, false} {
		if haveADC {
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeServiceAccountKey(t, f, "proj"))
		} else {
			withoutADC(t)
		}
		for _, c := range []struct {
			name     string
			existing map[string]string
			want     string
			own      bool
		}{
			{"first login", nil, methodOAuth, false},
			{"oauth account, built-in client", map[string]string{"method": "oauth", "oauth_client": oauthClientBuiltin}, methodOAuth, false},
			{"oauth account, own client", map[string]string{"method": "oauth"}, methodOAuth, true},
			{"service account", map[string]string{"method": "service_account"}, methodServiceAccount, false},
			{"0.1.x service account", map[string]string{"method": "sa"}, methodServiceAccount, false},
			{"adc account", map[string]string{"method": "adc"}, methodADC, false},
			{"no metadata", map[string]string{}, methodADC, false},
			{"unknown stored method", map[string]string{"method": "saml"}, methodOAuth, false},
		} {
			key, opts, def := p.LoginMethods(c.existing, map[string]string{"project": "p1"})
			if key != "method" || len(opts) != 3 || opts[0].Value != methodOAuth || opts[1].Value != methodServiceAccount || opts[2].Value != methodADC || def != c.want {
				t.Errorf("adc=%v, %s: key %q, options %v, default %q (want %q)", haveADC, c.name, key, opts, def, c.want)
				continue
			}
			if own := strings.Contains(opts[0].Label, "of your own"); own != c.own {
				t.Errorf("adc=%v, %s: browser label %q", haveADC, c.name, opts[0].Label)
			}
		}
		_, opts, _ := p.LoginMethods(nil, nil)
		for i, want := range []string{
			prompt.Cells("Sign in with your Google account in the browser", "every project your Google account sees"),
			prompt.Cells("Use the key file of a service account", "every project the service account sees"),
			prompt.Cells("Use the Application Default Credentials of gcloud", "every project the credentials see"),
		} {
			if opts[i].Label != want {
				t.Errorf("adc=%v: label %d = %q, want %q", haveADC, i, opts[i].Label, want)
			}
		}
	}
}

// A build without the built-in client preselects Application Default
// Credentials at a first login when the machine has them.
func TestLoginMethodsWithoutBuiltinClientWithADC(t *testing.T) {
	f := newFake(t)
	withBuiltinClient(t, oauthClient{})
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeServiceAccountKey(t, f, "proj"))
	if _, _, def := (&provider{}).LoginMethods(nil, nil); def != methodADC {
		t.Errorf("default %q, want %q", def, methodADC)
	}
}

// Nothing is asked when --set method decides, or when the options give
// values only one method takes.
func TestLoginMethodsNothingToAsk(t *testing.T) {
	withBuiltinClient(t, testBuiltin)
	p := &provider{}
	for _, c := range []struct {
		given map[string]string
		want  string
	}{
		{map[string]string{"method": "adc"}, ""},
		{map[string]string{"key_file": "sa.json", "project": "p1"}, methodServiceAccount},
		{map[string]string{"client_id": "id", "client_secret": "s"}, methodOAuth},
	} {
		for _, existing := range []map[string]string{nil, {"method": "adc"}} {
			if key, opts, _ := p.LoginMethods(existing, c.given); key != "" || len(opts) != 0 {
				t.Errorf("%v: asks for %q with %v", c.given, key, opts)
			}
		}
		if got := impliedMethod(c.given); got != c.want {
			t.Errorf("%v: implied method %q, want %q", c.given, got, c.want)
		}
	}
	if key, _, _ := p.LoginMethods(nil, map[string]string{"key_file": "sa.json", "client_id": "id"}); key != "method" {
		t.Errorf("values of two methods do not leave the question")
	}
	for _, k := range []string{"key_file", "client_id", "client_secret"} {
		given := map[string]string{k: " "}
		if key, _, _ := p.LoginMethods(nil, given); key != "method" || impliedMethod(given) != "" {
			t.Errorf("--set %s= empty answers the question", k)
		}
	}
}

// The options decide the method the login takes, over the stored one, on a
// terminal and in scripts alike. A script without such an option takes the
// stored method, else Application Default Credentials.
func TestLoginMethodFromOptions(t *testing.T) {
	f := newFake(t)
	withFakeEndpoints(t, f)
	withoutADC(t)
	withBuiltinClient(t, testBuiltin)
	p := &provider{}
	ctx := context.Background()
	keyPath := writeServiceAccountKey(t, f, "proj")

	in, errBuf := loginInput("\n", map[string]string{"key_file": keyPath})
	in.Existing = map[string]string{"method": "adc"}
	if res, err := p.Login(ctx, in); err != nil || res.Metadata["method"] != methodServiceAccount {
		t.Fatalf("terminal, key_file: %v (stderr %q)", err, errBuf.String())
	}

	for _, existing := range []map[string]string{nil, {"method": "adc"}, {"method": "service_account"}} {
		in, _ = loginInput("", map[string]string{"key_file": keyPath})
		in.Existing = existing
		if res, err := p.Login(ctx, in); err != nil || res.Metadata["method"] != methodServiceAccount {
			t.Errorf("script, key_file, stored login %v: %v", existing, err)
		}
	}
	in, _ = loginInput("", map[string]string{"project": "proj"})
	if _, err := p.Login(ctx, in); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "application default credentials not found") {
		t.Errorf("script, first login without an option of one method = %v, want the ADC failure", err)
	}
}

// The default the question preselects is what the login takes on a
// terminal without the answer.
func TestLoginMethodsDefaultIsTheLogin(t *testing.T) {
	f := newFake(t)
	withFakeEndpoints(t, f)
	withoutADC(t)
	withBuiltinClient(t, testBuiltin)
	p := &provider{}
	existing := map[string]string{"method": "service_account"}
	_, _, def := p.LoginMethods(existing, nil)
	in, errBuf := loginInput(writeServiceAccountKey(t, f, "proj")+"\n", nil)
	in.Existing = existing
	res, err := p.Login(context.Background(), in)
	if err != nil || res.Metadata["method"] != def {
		t.Errorf("re-login takes %v, %v; the question preselects %q (stderr %q)", res, err, def, errBuf.String())
	}
}
