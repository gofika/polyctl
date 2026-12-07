package godaddy

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login on a terminal asks for the method with LoginMethods: a Personal
// Access Token at a first login, the method of the account after that.
func TestLoginMethods(t *testing.T) {
	p := &provider{}
	for _, c := range []struct {
		name     string
		existing map[string]string
		want     string
	}{
		{"first login", nil, methodPAT},
		{"pat account", map[string]string{metaMethod: methodPAT}, methodPAT},
		{"api key account", map[string]string{metaMethod: methodAPIKey}, methodAPIKey},
		{"0.1.x key account", map[string]string{metaMethod: "sso-key"}, methodAPIKey},
		{"no metadata", map[string]string{}, methodPAT},
	} {
		key, opts, def := p.LoginMethods(c.existing, map[string]string{metaEnv: "ote"})
		if key != metaMethod || len(opts) != 2 || opts[0].Value != methodPAT || opts[1].Value != methodAPIKey || def != c.want {
			t.Errorf("%s: key %q, options %v, default %q (want %q)", c.name, key, opts, def, c.want)
		}
	}
	_, opts, _ := p.LoginMethods(nil, nil)
	if opts[0].Label != prompt.Cells("Enter a Personal Access Token", "one account") || opts[1].Label != prompt.Cells("Enter an API key and its secret", "one account") {
		t.Errorf("labels: %v", opts)
	}
}

// Nothing is asked when --set method, --set token or the key pair decides.
func TestLoginMethodsNothingToAsk(t *testing.T) {
	p := &provider{}
	for _, given := range []map[string]string{
		{metaMethod: methodAPIKey},
		{secretToken: "t"},
		{optAPIKey: "k"},
		{optAPISecret: "s"},
	} {
		for _, existing := range []map[string]string{nil, {metaMethod: methodAPIKey}} {
			if key, opts, _ := p.LoginMethods(existing, given); key != "" || len(opts) != 0 {
				t.Errorf("%v: asks for %q with %v", given, key, opts)
			}
		}
	}
}

// The default the question preselects is what the login takes on a
// terminal without the answer: the key pair of a legacy account is asked
// for again.
func TestLoginMethodsDefaultIsTheLogin(t *testing.T) {
	_, srv := newFake(t, testKey, testSecret)
	existing := map[string]string{metaMethod: methodAPIKey, metaEnv: "ote"}
	_, _, def := (&provider{}).LoginMethods(existing, nil)
	var stderr bytes.Buffer
	in := platform.LoginInput{
		Options: map[string]string{metaBaseURL: srv.URL}, Existing: existing, Interactive: true,
		Stdin: strings.NewReader(testKey + "\n" + testSecret + "\n"), Stdout: &bytes.Buffer{}, Stderr: &stderr,
		NoBrowser: true, OpenBrowser: func(string) error { return errors.New("no browser") },
	}
	res, err := (&provider{}).Login(context.Background(), in)
	if err != nil || res.Metadata[metaMethod] != def {
		t.Errorf("re-login takes %v, %v; the question preselects %q (stderr %q)", res, err, def, stderr.String())
	}
}

// In scripts nothing changed: a login without a credential is a usage
// error, whatever the stored method.
func TestLoginNonInteractiveMethodUnchanged(t *testing.T) {
	for _, existing := range []map[string]string{nil, {metaMethod: methodPAT}} {
		in := platform.LoginInput{Existing: existing, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
		if _, err := (&provider{}).Login(context.Background(), in); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set token=-") {
			t.Errorf("existing %v: %v", existing, err)
		}
	}
	in := platform.LoginInput{Existing: map[string]string{metaMethod: methodAPIKey}, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if _, err := (&provider{}).Login(context.Background(), in); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set api_key=<api key>") {
		t.Errorf("legacy account: %v", err)
	}
}
