package aliyun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/platform/helptest"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// envKeyFake is a fake STS that refuses LTAIbad and gives every other key
// account 42. It returns the AccessKey IDs it was asked about.
func envKeyFake(t *testing.T) *[]string {
	t.Helper()
	f := newFakeAPI(t)
	withFakeEndpoint(t, f)
	var seen []string
	f.on("GetCallerIdentity", func(q url.Values) (int, any) {
		seen = append(seen, q.Get("AccessKeyId"))
		if q.Get("AccessKeyId") == "LTAIbad" {
			return 404, map[string]any{"Code": "InvalidAccessKeyId.NotFound", "Message": "Specified access key is not found."}
		}
		return 200, map[string]any{"AccountId": "42", "Arn": "acs:ram::42:user/dev", "IdentityType": "RAMUser"}
	})
	return &seen
}

// envKeyLogin runs an interactive login with the environment's AccessKey
// ID set to id; site and region are given so that only the key is asked.
func envKeyLogin(t *testing.T, id string, pick *prompttest.Picker, stdin io.Reader, opts map[string]string) (*platform.LoginResult, string, error) {
	t.Helper()
	t.Setenv(envKeyID, id)
	t.Setenv(envKeySecret, "envsecret")
	o := map[string]string{"site": "cn", "region": "cn-hangzhou"}
	for k, v := range opts {
		o[k] = v
	}
	var out, stderr bytes.Buffer
	in := platform.LoginInput{Interactive: true, Options: o, Stdin: stdin, Stdout: &out, Stderr: &stderr, NoBrowser: true}
	if pick != nil {
		in.Picker = pick
	}
	res, err := (&provider{}).Login(context.Background(), in)
	return res, out.String() + stderr.String(), err
}

func noKeySecret(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{"envsecret", "typedsecret"} {
		if strings.Contains(s, secret) {
			t.Errorf("%q is shown: %s", secret, s)
		}
	}
}

// On a terminal the AccessKey of the environment is not used without
// asking: the question names its id and account, and choosing another key
// asks for it.
func TestLoginEnvKeyAsks(t *testing.T) {
	seen := envKeyFake(t)
	pick := prompttest.New(t, prompttest.Label("Enter another AccessKey"))
	res, printed, err := envKeyLogin(t, "LTAIenv", pick, strings.NewReader("LTAItyped\ntypedsecret\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretKeyID] != "LTAItyped" || res.Secret[secretKeySecret] != "typedsecret" {
		t.Errorf("stored %+v, want the typed key", res.Secret)
	}
	q := pick.Asked[0]
	if want := "Use the AccessKey from " + envKeyID; len(q.Options) != 2 || q.Options[0].Label != want || q.Options[0].Value != app.UseEnvCredentials {
		t.Errorf("options %+v, want first %q", q.Options, want)
	}
	if want := envKeyID + " is set (LTAIenv, account 42). How do you want to log in?"; q.Default == app.UseEnvCredentials || q.Title != want {
		t.Errorf("question %+v, want title %q", q, want)
	}
	if strings.Join(*seen, ",") != "LTAIenv,LTAItyped" {
		t.Errorf("verified %v", *seen)
	}
	noKeySecret(t, printed+pick.Shown())
}

// Choosing the environment's key logs in with it, verified once.
func TestLoginEnvKeyChosen(t *testing.T) {
	seen := envKeyFake(t)
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envKeyLogin(t, "LTAIenv", pick, refusingReader{t}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretKeyID] != "LTAIenv" || res.Secret[secretKeySecret] != "envsecret" || res.Metadata[metaAccountID] != "42" {
		t.Errorf("result %+v %+v", res.Secret, res.Metadata)
	}
	if len(*seen) != 1 {
		t.Errorf("verified %v, want once", *seen)
	}
	noKeySecret(t, printed+pick.Shown())
}

// Enter takes the default, which asks for another key. Without a picker
// the question is a numbered list.
func TestLoginEnvKeyEnterIsNotTheVariable(t *testing.T) {
	envKeyFake(t)
	res, printed, err := envKeyLogin(t, "LTAIenv", nil, strings.NewReader("\nLTAItyped\ntypedsecret\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secret[secretKeyID] != "LTAItyped" {
		t.Errorf("stored %+v", res.Secret)
	}
	if !strings.Contains(printed, "* 2) Enter another AccessKey") || !strings.Contains(printed, "AccessKey ID:") {
		t.Errorf("printed: %s", printed)
	}
	noKeySecret(t, printed)
}

// A key the verification refuses is shown as not valid; leaving the
// question is prompt.ErrAborted.
func TestLoginEnvKeyInvalid(t *testing.T) {
	envKeyFake(t)
	pick := prompttest.New(t, prompttest.Abort{})
	_, printed, err := envKeyLogin(t, "LTAIbad", pick, refusingReader{t}, nil)
	if !errors.Is(err, prompt.ErrAborted) {
		t.Fatalf("err = %v, want prompt.ErrAborted", err)
	}
	q := pick.Asked[0]
	if want := envKeyID + " is set (LTAIbad), but the AccessKey is not valid: InvalidAccessKeyId.NotFound. How do you want to log in?"; q.Title != want || q.Default == app.UseEnvCredentials {
		t.Errorf("title %q, default %q; want title %q", q.Title, q.Default, want)
	}
	noKeySecret(t, printed+pick.Shown())
}

// A key given with --set beside the environment's asks nothing.
func TestLoginEnvKeyBesideSet(t *testing.T) {
	envKeyFake(t)
	pick := prompttest.New(t)
	res, _, err := envKeyLogin(t, "LTAIenv", pick, refusingReader{t}, map[string]string{"access_key_id": "LTAIset", "access_key_secret": "s"})
	if err != nil || res.Secret[secretKeyID] != "LTAIset" || len(pick.Asked) != 0 {
		t.Fatalf("err %v, result %+v, asked %+v", err, res, pick.Asked)
	}
}

// The login help says the variables are offered on a terminal.
func TestLoginHelpOffersEnvKey(t *testing.T) {
	helptest.CheckLogin(t, &provider{})
	if h := strings.Join(strings.Fields((&provider{}).LoginHelp()), " "); !strings.Contains(h, "Environment: "+envKeyID+", "+envKeySecret+" the AccessKey when --set gives none; on a terminal you are asked before it is used") {
		t.Errorf("help: %s", h)
	}
}

// Choosing a key shown as not valid ends the login with the failure of its
// verification, exit code 3, without verifying it again.
func TestLoginEnvKeyInvalidChosen(t *testing.T) {
	seen := envKeyFake(t)
	pick := prompttest.New(t, app.UseEnvCredentials)
	res, printed, err := envKeyLogin(t, "LTAIbad", pick, refusingReader{t}, nil)
	if res != nil || !errors.Is(err, platform.ErrUnauthorized) || !strings.HasPrefix(err.Error(), "verify AccessKey: ") {
		t.Fatalf("result %v, err %v", res, err)
	}
	if len(*seen) != 1 {
		t.Errorf("verified %v, want once", *seen)
	}
	noKeySecret(t, printed+pick.Shown()+err.Error())
}
