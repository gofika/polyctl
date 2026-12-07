package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

var envOthers = []prompt.Option{{Label: "Log in with the browser", Value: "browser"}, {Label: "Enter another API token", Value: "token"}}

// In scripts the login takes the credentials of the environment
// without verifying or asking, and names the variables on stderr.
func TestAskEnvCredentialsNonInteractive(t *testing.T) {
	var stderr bytes.Buffer
	in := platform.LoginInput{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr, Picker: prompttest.New(t)}
	env := app.EnvCredentials{What: "access key", Vars: []string{"KEY_ID", "KEY_SECRET"}, Identify: func() (string, error) {
		t.Error("the credentials were verified without a terminal")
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

// On a terminal the login asks: the title says what the credentials belong
// to, that the platform refused them or that they could not be verified;
// the option that uses them is short and never the default.
func TestAskEnvCredentialsInteractive(t *testing.T) {
	long := strings.Repeat("x", 200)
	refused := fmt.Errorf("verify token: %w: Invalid API Token.\nmore", platform.ErrUnauthorized)
	for _, tc := range []struct {
		name      string
		identity  string
		err       error
		reason    func(error) string
		def       string
		wantTitle string
		wantDef   string
	}{
		{name: "valid", identity: "account Acme", def: "browser", wantTitle: "TOKEN is set (account Acme). How do you want to log in?", wantDef: "browser"},
		{name: "default left out", identity: "account Acme", wantTitle: "TOKEN is set (account Acme). How do you want to log in?", wantDef: "browser"},
		{name: "default the variable", identity: "account Acme", def: app.UseEnvCredentials, wantTitle: "TOKEN is set (account Acme). How do you want to log in?", wantDef: "browser"},
		{name: "not valid", err: fmt.Errorf("%w: Invalid API Token\nmore", platform.ErrUnauthorized), def: "token",
			wantTitle: "TOKEN is set, but the API token is not valid: Invalid API Token. How do you want to log in?", wantDef: "token"},
		{name: "not valid, the provider's reason", identity: "AKIAEXAMPLE", err: refused, reason: func(error) string { return "Invalid API Token" }, def: "token",
			wantTitle: "TOKEN is set (AKIAEXAMPLE), but the API token is not valid: Invalid API Token. How do you want to log in?", wantDef: "token"},
		{name: "not valid, the platform's code", err: fmt.Errorf("verify: %w", codedErr{"InvalidClientTokenId"}),
			wantTitle: "TOKEN is set, but the API token is not valid: InvalidClientTokenId. How do you want to log in?", wantDef: "browser"},
		{name: "platform not reached", err: fmt.Errorf("verify token: %w", &url.Error{Op: "Get", URL: "http://127.0.0.1:1/user/tokens/verify", Err: errors.New("dial tcp 127.0.0.1:1: connect: connection refused")}),
			wantTitle: "TOKEN is set, but the API token could not be verified: dial tcp 127.0.0.1:1: connect: connection refused. How do you want to log in?", wantDef: "browser"},
		{name: "platform error, cut", identity: "AKIAEXAMPLE", err: errors.New(long), def: "token",
			wantTitle: "TOKEN is set (AKIAEXAMPLE), but the API token could not be verified: " + strings.Repeat("x", 77) + ".... How do you want to log in?", wantDef: "token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pick := prompttest.New(t, "token")
			in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
			calls := 0
			env := app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}, Identify: func() (string, error) { calls++; return tc.identity, tc.err }, Reason: tc.reason}
			v, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, tc.def)
			if err != nil || v != "token" || calls != 1 {
				t.Fatalf("got %q, %v, verified %d times", v, err, calls)
			}
			q := pick.Asked[0]
			if q.Title != tc.wantTitle {
				t.Errorf("title %q, want %q", q.Title, tc.wantTitle)
			}
			if len(q.Options) != 3 || q.Options[0].Label != "Use the API token from TOKEN" || q.Options[0].Value != app.UseEnvCredentials || q.Default != tc.wantDef {
				t.Errorf("asked %+v; want default %q", q, tc.wantDef)
			}
		})
	}
}

// codedErr is a refusal of a platform that carries its error code.
type codedErr struct{ code string }

func (e codedErr) Error() string     { return "sts GetCallerIdentity: " + e.code + ": the key is unknown" }
func (e codedErr) ErrorCode() string { return e.code }
func (codedErr) Unwrap() error       { return platform.ErrUnauthorized }

// Choosing the credentials after their verification failed ends the login
// with that failure: they are not verified a second time.
func TestAskEnvCredentialsChosenAfterFailure(t *testing.T) {
	failure := fmt.Errorf("verify token: %w: Invalid API Token", platform.ErrUnauthorized)
	pick := prompttest.New(t, app.UseEnvCredentials)
	in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
	calls := 0
	env := app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}, Identify: func() (string, error) { calls++; return "", failure }}
	v, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, "")
	if err != failure || v != "" || calls != 1 {
		t.Fatalf("got %q, %v, verified %d times; want the failure of the verification, verified once", v, err, calls)
	}
}

// A verification that was cancelled or timed out ends the login: nothing
// is asked.
func TestAskEnvCredentialsCancelled(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		pick := prompttest.New(t)
		in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
		env := app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}, Identify: func() (string, error) { return "", fmt.Errorf("verify token: %w", cause) }}
		_, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, "")
		if !errors.Is(err, cause) || len(pick.Asked) != 0 {
			t.Errorf("%v: got %v after %d questions", cause, err, len(pick.Asked))
		}
	}
}

// The options fit a terminal of 60 columns, where the list leaves 55 for a
// label: what tells the credentials apart is in the title, which wraps.
func TestAskEnvCredentialsOptionsAreShort(t *testing.T) {
	for _, env := range []app.EnvCredentials{
		{What: "API token", Vars: []string{"CLOUDFLARE_API_TOKEN"}},
		{What: "access key", Vars: []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}},
		{What: "AccessKey", Vars: []string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET"}},
	} {
		pick := prompttest.New(t, "token")
		in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
		env.Identify = func() (string, error) {
			return "LTAI5tAbCdEfGhIjKlMnOpQr, account 1234567890123456", errors.New(strings.Repeat("x", 200))
		}
		if _, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, ""); err != nil {
			t.Fatal(err)
		}
		for _, o := range pick.Asked[0].Options {
			if len(o.Label) > 55 {
				t.Errorf("option %q is %d columns, more than a 60-column terminal shows", o.Label, len(o.Label))
			}
		}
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

// A note says beside the option that uses the credentials what a login
// with them covers, as the other options say it.
func TestAskEnvCredentialsNote(t *testing.T) {
	pick := prompttest.New(t, "token")
	in := platform.LoginInput{Interactive: true, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Picker: pick}
	env := app.EnvCredentials{What: "API token", Vars: []string{"TOKEN"}, Note: "every account the token sees"}
	if _, err := app.AskEnvCredentials(in, in.IO(context.Background()), env, envOthers, ""); err != nil {
		t.Fatal(err)
	}
	if got, want := pick.Asked[0].Options[0].Label, prompt.Cells("Use the API token from TOKEN", "every account the token sees"); got != want {
		t.Errorf("option %q, want %q", got, want)
	}
}
