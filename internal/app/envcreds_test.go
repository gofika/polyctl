package app_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

var envOthers = []prompt.Option{{Label: "Log in in a browser", Value: "browser"}, {Label: "Enter another API token", Value: "token"}}

// The non-interactive flow takes the credentials of the environment
// without verifying or asking, and names the variables on stderr.
func TestAskEnvCredentialsNonInteractive(t *testing.T) {
	var stderr bytes.Buffer
	in := platform.LoginInput{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr, Picker: prompttest.New(t)}
	env := app.EnvCredentials{What: "access key", Vars: []string{"KEY_ID", "KEY_SECRET"}, Identify: func() (string, error) {
		t.Error("the non-interactive flow verified the credentials")
		return "", nil
	}}
	v, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, "")
	if err != nil || v != app.UseEnvCredentials {
		t.Fatalf("got %q, %v", v, err)
	}
	if got := stderr.String(); got != "using the access key from KEY_ID / KEY_SECRET\n" {
		t.Errorf("stderr = %q", got)
	}
}

// The interactive flow asks: the first option says what the credentials
// belong to, or that they are not valid, and is never the default.
func TestAskEnvCredentialsInteractive(t *testing.T) {
	long := strings.Repeat("x", 200)
	for _, tc := range []struct {
		name      string
		identity  string
		err       error
		def       string
		wantLabel string
		wantDef   string
	}{
		{name: "valid", identity: "account Acme", def: "browser", wantLabel: "Use the API token from TOKEN (account Acme)", wantDef: "browser"},
		{name: "default left out", identity: "account Acme", wantLabel: "Use the API token from TOKEN (account Acme)", wantDef: "browser"},
		{name: "default the variable", identity: "account Acme", def: app.UseEnvCredentials, wantLabel: "Use the API token from TOKEN (account Acme)", wantDef: "browser"},
		{name: "not valid", err: errors.New("unauthorized: Invalid API Token\nmore"), def: "token", wantLabel: "Use the API token from TOKEN (not valid: unauthorized: Invalid API Token)", wantDef: "token"},
		{name: "not valid, with identity", identity: "AKIAEXAMPLE", err: errors.New(long), def: "token", wantLabel: "Use the API token from TOKEN (AKIAEXAMPLE, not valid: " + strings.Repeat("x", 77) + "...)", wantDef: "token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pick := prompttest.New(t, "token")
			in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
			calls := 0
			env := app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}, Identify: func() (string, error) { calls++; return tc.identity, tc.err }}
			v, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, tc.def)
			if err != nil || v != "token" || calls != 1 {
				t.Fatalf("got %q, %v, verified %d times", v, err, calls)
			}
			q := pick.Asked[0]
			if q.Title != "TOKEN is set. Log in with" || len(q.Options) != 3 || q.Options[0].Label != tc.wantLabel || q.Options[0].Value != app.UseEnvCredentials || q.Default != tc.wantDef {
				t.Errorf("asked %+v; want label %q, default %q", q, tc.wantLabel, tc.wantDef)
			}
		})
	}
}

// Leaving the question is prompt.ErrAborted.
func TestAskEnvCredentialsAborted(t *testing.T) {
	in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: prompttest.New(t, prompttest.Abort{})}
	_, err := app.AskEnvCredentials(in, in.IO(context.Background()), app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}}, envOthers, "")
	if !errors.Is(err, prompt.ErrAborted) {
		t.Fatalf("err = %v", err)
	}
}
