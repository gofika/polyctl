package cloudflare

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// envLogin runs an interactive login with CLOUDFLARE_API_TOKEN set to env.
// It returns the result, everything printed and the questions asked.
func envLogin(t *testing.T, p *provider, env string, pick *prompttest.Picker, stdin io.Reader, opts, existing map[string]string) (*platform.LoginResult, string, error) {
	t.Helper()
	t.Setenv(tokenEnv, env)
	var out, stderr bytes.Buffer
	in := platform.LoginInput{
		ProfileName: "cf", Interactive: true, Options: opts, Existing: existing,
		Stdin: stdin, Stdout: &out, Stderr: &stderr, NoBrowser: true,
		OpenBrowser: func(string) error { return nil },
	}
	if pick != nil {
		in.Picker = pick
	}
	res, err := p.Login(context.Background(), in)
	return res, out.String() + stderr.String(), err
}

// On a terminal the token of CLOUDFLARE_API_TOKEN is not used without
// asking: the question shows what it belongs to and no secret, lists the
// token of the variable, the browser login and another token, and is not
// answered by the token's option: at a first login the browser is the
// default. Choosing another token asks for it and stores that one.
func TestLoginEnvTokenAsks(t *testing.T) {
	f, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	pick := prompttest.New(t,
		prompttest.Then{Do: func() { f.token = "typed-token" }, Answer: prompttest.Label("Enter another API token")},
	)
	res, printed, err := envLogin(t, p, "good-token", pick, strings.NewReader("typed-token\n"), map[string]string{"account_id": "acc1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretToken] != "typed-token" {
		t.Errorf("stored token = %q, want the typed one", res.Secret[secretToken])
	}
	if len(pick.Asked) != 1 {
		t.Fatalf("asked %d questions, want 1: %+v", len(pick.Asked), pick.Asked)
	}
	q := pick.Asked[0]
	if want := tokenEnv + " is set (accounts Acme, Beta). How do you want to log in?"; q.Title != want || len(q.Options) != 3 {
		t.Fatalf("question: %+v, want title %q", q, want)
	}
	if want := prompt.Cells("Use the API token from "+tokenEnv, noteToken); q.Options[0].Label != want || q.Options[0].Value != app.UseEnvCredentials {
		t.Errorf("first option = %+v, want %q", q.Options[0], want)
	}
	if o := q.Options[1]; o.Label != prompt.Cells("Log in with the browser", noteOAuth) || o.Value != methodOAuth {
		t.Errorf("second option = %+v, want the browser login", o)
	}
	if o := q.Options[2]; o.Label != prompt.Cells("Enter another API token", noteToken) || o.Value != methodToken {
		t.Errorf("third option = %+v, want another token", o)
	}
	if q.Default != methodOAuth {
		t.Errorf("default %q, want the browser login", q.Default)
	}
	if all := printed + pick.Shown(); strings.Contains(all, "good-token") || strings.Contains(all, "typed-token") {
		t.Errorf("a token is shown: %s", all)
	}
}

// Choosing the variable logs in with it, verified once.
func TestLoginEnvTokenChosen(t *testing.T) {
	f, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envLogin(t, p, " good-token ", pick, refusingReader{t}, map[string]string{"account_id": "acc1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The token lists two accounts: --set account_id is checked, not stored.
	if res.Secret[secretToken] != "good-token" || res.Metadata[metaAccountID] != "" {
		t.Errorf("result: %v %v", res.Secret, res.Metadata)
	}
	if n := f.count("GET /user/tokens/verify"); n != 1 {
		t.Errorf("verified %d times, want once", n)
	}
	if n := f.count("GET /accounts?"); n != 1 {
		t.Errorf("listed the accounts %d times, want once", n)
	}
	if strings.Contains(printed+pick.Shown(), "good-token") {
		t.Errorf("the token is shown: %s", printed)
	}
}

// Enter takes the default, which is not the variable. For an account that
// logged in with a token before it is entering a token: the login asks for
// one. Without a picker the question is a numbered list.
func TestLoginEnvTokenEnterIsNotTheVariable(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	res, printed, err := envLogin(t, p, "good-token", nil, strings.NewReader("\ngood-token\n"), map[string]string{"account_id": "acc1"}, map[string]string{metaMethod: storedToken})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(printed, "Cloudflare authenticates polyctl with an API token.") || !strings.Contains(printed, "API token:") {
		t.Errorf("Enter did not lead to the token question: %s", printed)
	}
	if !strings.Contains(printed, "* 3) Enter another API token") || !strings.Contains(printed, "2) Log in with the browser  "+noteOAuth+"\n") || !strings.Contains(printed, "1) Use the API token from "+tokenEnv+"  "+noteToken+"\n") || !strings.Contains(printed, tokenEnv+" is set (accounts Acme, Beta). How do you want to log in?") {
		t.Errorf("the list: %s", printed)
	}
	if res.Secret[secretToken] != "good-token" || strings.Contains(printed, "good-token") {
		t.Errorf("result %v, printed %s", res.Secret, printed)
	}
}

// At a first login Enter takes the browser login: the variable is set and
// its token is neither used nor stored.
func TestLoginEnvTokenEnterIsTheBrowserAtAFirstLogin(t *testing.T) {
	e := newOAuthEnv(t)
	e.cf.token = "good-token"
	t.Setenv(tokenEnv, "good-token")
	var out, stderr bytes.Buffer
	res, err := e.p.Login(context.Background(), platform.LoginInput{
		ProfileName: "cf", Interactive: true,
		Stdin: strings.NewReader("\n"), Stdout: &out, Stderr: &stderr,
		OpenBrowser: e.browser(t, nil),
	})
	printed := out.String() + stderr.String()
	if err != nil {
		t.Fatalf("login: %v\n%s", err, printed)
	}
	if !strings.Contains(printed, "* 2) Log in with the browser  "+noteOAuth+"\n") || !strings.Contains(printed, "1) Use the API token from "+tokenEnv+"  "+noteToken+"\n") || !strings.Contains(printed, "3) Enter another API token  "+noteToken+"\n") {
		t.Errorf("the list: %s", printed)
	}
	if res.Metadata[metaMethod] != methodOAuth || res.Secret[secretToken] != "" || res.Secret[secretAccessToken] == "" {
		t.Errorf("Enter did not log in with the browser: %v", res.Metadata)
	}
	if strings.Contains(printed, "good-token") {
		t.Errorf("the token is shown: %s", printed)
	}
}

// A token the verification refuses is shown as not valid, and is not the
// default.
func TestLoginEnvTokenInvalid(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	pick := prompttest.New(t, prompttest.Label("Enter another API token"))
	res, printed, err := envLogin(t, p, "stale-token", pick, strings.NewReader("good-token\n"), map[string]string{"account_id": "acc1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := pick.Asked[0]
	if want := tokenEnv + " is set, but the API token is not valid: Authentication error. How do you want to log in?"; q.Title != want || q.Default == app.UseEnvCredentials {
		t.Errorf("title %q, default %q; want title %q", q.Title, q.Default, want)
	}
	if res.Secret[secretToken] != "good-token" || strings.Contains(printed+pick.Shown(), "stale-token") {
		t.Errorf("result %v, printed %s", res.Secret, printed)
	}
}

// The question offers the browser login unless --set method=token decides,
// and preselects the way the login takes without the variable: the browser
// at a first login and for an account authorized in a browser, a token for
// an account that logged in with one. Leaving the question ends the login
// with prompt.ErrAborted, which exits 0, before anything is stored.
func TestLoginEnvTokenBrowserDefault(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	for _, tc := range []struct {
		name     string
		existing map[string]string
		opts     map[string]string
		want     []string
		def      string
	}{
		{name: "first login", want: []string{app.UseEnvCredentials, methodOAuth, methodToken}, def: methodOAuth},
		{name: "token account again", existing: map[string]string{metaMethod: storedToken}, want: []string{app.UseEnvCredentials, methodOAuth, methodToken}, def: methodToken},
		{name: "--set method=token", opts: map[string]string{"method": "token"}, want: []string{app.UseEnvCredentials, methodToken}, def: methodToken},
		{name: "browser account again", existing: map[string]string{metaMethod: methodOAuth}, want: []string{app.UseEnvCredentials, methodOAuth, methodToken}, def: methodOAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pick := prompttest.New(t, prompttest.Abort{})
			_, _, err := envLogin(t, p, "good-token", pick, refusingReader{t}, tc.opts, tc.existing)
			if !errors.Is(err, prompt.ErrAborted) {
				t.Fatalf("err = %v, want prompt.ErrAborted", err)
			}
			q := pick.Asked[0]
			var values []string
			for _, o := range q.Options {
				values = append(values, o.Value)
			}
			if strings.Join(values, ",") != strings.Join(tc.want, ",") || q.Default != tc.def {
				t.Errorf("options %q, default %q; want %q, %q", values, q.Default, tc.want, tc.def)
			}
		})
	}
}

// --set token beside the variable decides: nothing is asked.
func TestLoginEnvTokenBesideSetToken(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	pick := prompttest.New(t)
	res, _, err := envLogin(t, p, "other-token", pick, refusingReader{t}, map[string]string{"token": "good-token", "account_id": "acc1"}, nil)
	if err != nil || res.Secret[secretToken] != "good-token" || len(pick.Asked) != 0 {
		t.Fatalf("err %v, result %+v, asked %+v", err, res, pick.Asked)
	}
}

// The non-interactive flow uses the variable, as before, and says so.
func TestLoginEnvTokenNonInteractive(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	t.Setenv(tokenEnv, "good-token")
	var stderr bytes.Buffer
	res, err := p.Login(context.Background(), platform.LoginInput{
		ProfileName: "cf", Options: map[string]string{"account_id": "acc1"}, Existing: map[string]string{metaMethod: storedToken},
		Stdin: refusingReader{t}, Stdout: &bytes.Buffer{}, Stderr: &stderr,
	})
	if err != nil || res.Secret[secretToken] != "good-token" {
		t.Fatalf("err %v, result %+v", err, res)
	}
	if !strings.Contains(stderr.String(), "using the API token from "+tokenEnv) || strings.Contains(stderr.String(), "good-token") {
		t.Errorf("stderr: %s", stderr.String())
	}
}

// The login help says the variable is offered on a terminal.
func TestLoginHelpOffersEnvToken(t *testing.T) {
	if h := strings.Join(strings.Fields((&provider{}).LoginHelp()), " "); !strings.Contains(h, "Environment: "+tokenEnv+" the API token; on a terminal you are asked before it is used") {
		t.Errorf("help: %s", h)
	}
}

// A token that is not active fails the non-interactive login with exit
// code 3 and the message it always had, without the "verify token: " of a
// failed verification request.
func TestLoginTokenNotActive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/tokens/verify" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":{"id":"tok1","status":"disabled"}}`))
	}))
	defer srv.Close()
	t.Setenv(tokenEnv, "")
	var stderr bytes.Buffer
	in := platform.LoginInput{ProfileName: "cf", Options: map[string]string{"token": "disabled-token"}, Stdin: refusingReader{t}, Stdout: io.Discard, Stderr: &stderr}
	_, err := (&provider{baseURL: srv.URL}).Login(context.Background(), in)
	if !errors.Is(err, platform.ErrUnauthorized) || err.Error() != `unauthorized: token status is "disabled"` {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(stderr.String(), "disabled-token") {
		t.Errorf("the token is shown: %s", stderr.String())
	}
}

// Choosing a token shown as not valid ends the login with the failure of
// its verification, exit code 3, without verifying it again.
func TestLoginEnvTokenInvalidChosen(t *testing.T) {
	f, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envLogin(t, p, "stale-token", pick, refusingReader{t}, map[string]string{"account_id": "acc1"}, nil)
	if res != nil || !errors.Is(err, platform.ErrUnauthorized) || !strings.HasPrefix(err.Error(), "verify token: ") {
		t.Fatalf("result %v, err %v", res, err)
	}
	if n := f.count("GET /user/tokens/verify"); n != 1 {
		t.Errorf("verified %d times, want once", n)
	}
	if strings.Contains(printed+pick.Shown()+err.Error(), "stale-token") {
		t.Errorf("the token is shown: %s", printed)
	}
}
