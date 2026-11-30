package aws

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/platform/helptest"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// stubVerifyKeys replaces the STS check: AKIABAD is refused, every other
// key belongs to account 111122223333. It returns the access key ids it
// was asked to verify.
func stubVerifyKeys(t *testing.T) *[]string {
	t.Helper()
	var seen []string
	old := verifyLogin
	verifyLogin = func(ctx context.Context, cfg awssdk.Config) (*platform.Identity, error) {
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return nil, err
		}
		seen = append(seen, c.AccessKeyID)
		if c.AccessKeyID == "AKIABAD" {
			return nil, fmt.Errorf("verify credentials: %w", mapErr(&fakeAPIError{"InvalidClientTokenId", "The security token included in the request is invalid."}))
		}
		return &platform.Identity{Account: "111122223333", User: "arn:aws:iam::111122223333:user/dev"}, nil
	}
	t.Cleanup(func() { verifyLogin = old })
	return &seen
}

// envKeysLogin runs an interactive keys login with the environment's key
// set to id. It returns the result, everything printed and the error.
func envKeysLogin(t *testing.T, id string, pick *prompttest.Picker, stdin io.Reader, opts map[string]string) (*platform.LoginResult, string, error) {
	t.Helper()
	t.Setenv(envAccessKeyID, id)
	t.Setenv(envSecretAccessKey, "envsecret")
	t.Setenv(envSessionToken, "envtoken")
	o := map[string]string{"method": "keys"}
	for k, v := range opts {
		o[k] = v
	}
	var out, stderr bytes.Buffer
	in := platform.LoginInput{Interactive: true, Options: o, Stdin: stdin, Stdout: &out, Stderr: &stderr}
	if pick != nil {
		in.Picker = pick
	}
	res, err := (&provider{}).Login(context.Background(), in)
	return res, out.String() + stderr.String(), err
}

// noSecret fails the test when s holds a secret of the environment or a
// typed one.
func noSecret(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{"envsecret", "envtoken", "typedsecret"} {
		if strings.Contains(s, secret) {
			t.Errorf("%q is shown: %s", secret, s)
		}
	}
}

// On a terminal the key of AWS_ACCESS_KEY_ID is not used without asking:
// the question names its id and account, and choosing another key asks
// for it, without the session token of the environment.
func TestLoginKeysEnvAsks(t *testing.T) {
	seen := stubVerifyKeys(t)
	pick := prompttest.New(t, prompttest.Label("Enter another access key"))
	res, printed, err := envKeysLogin(t, "AKIAENV", pick, strings.NewReader("AKIATYPED\ntypedsecret\n\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretAccessKeyID] != "AKIATYPED" || res.Secret[secretSecretAccessKey] != "typedsecret" {
		t.Errorf("stored key %+v, want the typed one", res.Secret)
	}
	if _, has := res.Secret[secretSessionToken]; has {
		t.Errorf("the session token of the environment was stored with another key")
	}
	q := pick.Asked[0]
	if want := "Use the access key from " + envAccessKeyID; len(q.Options) != 2 || q.Options[0].Label != want || q.Options[0].Value != app.UseEnvCredentials {
		t.Errorf("options %+v, want first %q", q.Options, want)
	}
	if want := envAccessKeyID + " is set (AKIAENV, account 111122223333). How do you want to log in?"; q.Default != methodKeys || q.Title != want {
		t.Errorf("question %+v, want title %q", q, want)
	}
	if strings.Join(*seen, ",") != "AKIAENV,AKIATYPED" {
		t.Errorf("verified %v", *seen)
	}
	noSecret(t, printed+pick.Shown())
}

// Choosing the environment's key logs in with it and its session token,
// verified once.
func TestLoginKeysEnvChosen(t *testing.T) {
	seen := stubVerifyKeys(t)
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envKeysLogin(t, "AKIAENV", pick, refusingReader{t}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretAccessKeyID] != "AKIAENV" || res.Secret[secretSecretAccessKey] != "envsecret" || res.Secret[secretSessionToken] != "envtoken" {
		t.Errorf("stored %+v", res.Secret)
	}
	if len(*seen) != 1 {
		t.Errorf("verified %v, want once", *seen)
	}
	noSecret(t, printed+pick.Shown())
}

// Enter takes the default, which asks for another key. Without a picker
// the question is a numbered list.
func TestLoginKeysEnvEnterIsNotTheVariable(t *testing.T) {
	stubVerifyKeys(t)
	res, printed, err := envKeysLogin(t, "AKIAENV", nil, strings.NewReader("\nAKIATYPED\ntypedsecret\n\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretAccessKeyID] != "AKIATYPED" {
		t.Errorf("stored %+v", res.Secret)
	}
	if !strings.Contains(printed, "* 2) Enter another access key") || !strings.Contains(printed, "Access key id:") {
		t.Errorf("printed: %s", printed)
	}
	noSecret(t, printed)
}

// A key the verification refuses is shown as not valid.
func TestLoginKeysEnvInvalid(t *testing.T) {
	stubVerifyKeys(t)
	pick := prompttest.New(t, prompttest.Abort{})
	_, printed, err := envKeysLogin(t, "AKIABAD", pick, refusingReader{t}, nil)
	if !errors.Is(err, prompt.ErrAborted) {
		t.Fatalf("err = %v, want prompt.ErrAborted", err)
	}
	q := pick.Asked[0]
	if want := envAccessKeyID + " is set (AKIABAD), but the access key is not valid: InvalidClientTokenId. How do you want to log in?"; q.Title != want || q.Default == app.UseEnvCredentials {
		t.Errorf("title %q, default %q; want title %q", q.Title, q.Default, want)
	}
	noSecret(t, printed+pick.Shown())
}

// A key given with --set beside the environment's asks nothing; a
// session token given with --set does not decide which key is used.
func TestLoginKeysEnvBesideSet(t *testing.T) {
	seen := stubVerifyKeys(t)
	pick := prompttest.New(t)
	res, _, err := envKeysLogin(t, "AKIAENV", pick, refusingReader{t}, map[string]string{"access_key_id": "AKIASET", "secret_access_key": "s"})
	if err != nil || res.Secret[secretAccessKeyID] != "AKIASET" || len(pick.Asked) != 0 {
		t.Fatalf("err %v, result %+v, asked %+v", err, res, pick.Asked)
	}
	pick = prompttest.New(t, app.UseEnvCredentials)
	*seen = nil
	res, _, err = envKeysLogin(t, "AKIAENV", pick, refusingReader{t}, map[string]string{"session_token": "settoken"})
	if err != nil || res.Secret[secretAccessKeyID] != "AKIAENV" || res.Secret[secretSessionToken] != "settoken" || len(pick.Asked) != 1 || len(*seen) != 1 {
		t.Fatalf("--set session_token: err %v, result %+v, asked %d, verified %v", err, res, len(pick.Asked), *seen)
	}
}

// The login help says the variables are offered on a terminal.
func TestLoginHelpOffersEnvKeys(t *testing.T) {
	helptest.CheckLogin(t, &provider{})
	if h := strings.Join(strings.Fields((&provider{}).LoginHelp()), " "); !strings.Contains(h, "Environment: "+envAccessKeyID+", "+envSecretAccessKey+", "+envSessionToken+" used for method=keys when --set gives no key; on a terminal you are asked before they are used") {
		t.Errorf("help: %s", h)
	}
}

// Choosing a key shown as not valid ends the login with the failure of its
// verification, without verifying it again.
func TestLoginKeysEnvInvalidChosen(t *testing.T) {
	seen := stubVerifyKeys(t)
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envKeysLogin(t, "AKIABAD", pick, refusingReader{t}, nil)
	if res != nil || err == nil || !strings.Contains(err.Error(), "InvalidClientTokenId") {
		t.Fatalf("result %v, err %v", res, err)
	}
	if len(*seen) != 1 {
		t.Errorf("verified %v, want once", *seen)
	}
	noSecret(t, printed+pick.Shown()+err.Error())
}
