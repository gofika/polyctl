package spaceship

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/platform/helptest"
)

func TestProviderRegistered(t *testing.T) {
	p, err := platform.Get(platform.Spaceship)
	if err != nil {
		t.Fatal(err)
	}
	if p.DisplayName() != "Spaceship" || !slices.Equal(p.ResourceTypes(), []platform.ResourceType{platform.ResDomain, platform.ResZone, platform.ResDNSRecord}) {
		t.Errorf("provider: %s %v", p.DisplayName(), p.ResourceTypes())
	}
	helptest.CheckLogin(t, p)
	for _, want := range append([]string{keysURL, "--set api_key=<key>", "--set api_secret=-"}, allScopes...) {
		if !strings.Contains(p.LoginHelp(), want) {
			t.Errorf("the login help lacks %q", want)
		}
	}
	for _, typ := range p.(platform.RecordTyper).RecordTypes() {
		if _, ok := platform.RecordType(typ); !ok {
			t.Errorf("polyctl does not know the type %s", typ)
		}
	}
}

// refusingReader fails the test when the login reads stdin.
type refusingReader struct{ t *testing.T }

func (r refusingReader) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// loginInput is a login in a script with the options given.
func loginInput(t *testing.T, opts map[string]string) (platform.LoginInput, *bytes.Buffer, *int) {
	var stderr bytes.Buffer
	opened := 0
	return platform.LoginInput{
		ProfileName: "sp", Options: opts, Stdin: refusingReader{t}, Stdout: &bytes.Buffer{}, Stderr: &stderr,
		OpenBrowser: func(string) error { opened++; return nil },
	}, &stderr, &opened
}

func TestLoginInAScript(t *testing.T) {
	f, srv := newFake(t)
	f.addDomain("example.com")
	in, stderr, opened := loginInput(t, map[string]string{optKey: " " + testKey + " ", optSecret: testSecret + "\n", metaBaseURL: srv.URL + "/"})
	res, err := (&provider{}).Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Secret) != 2 || res.Secret[optKey] != testKey || res.Secret[optSecret] != testSecret {
		t.Error("the secret must hold the key and its secret")
	}
	if len(res.Metadata) != 2 || res.Metadata[metaKeyPref] != "abc123" || res.Metadata[metaBaseURL] != srv.URL {
		t.Errorf("metadata: %+v", res.Metadata)
	}
	if res.Label != "Spaceship, API key abc123... (1 domain)" {
		t.Errorf("label: %q", res.Label)
	}
	if *opened != 0 || stderr.Len() != 0 {
		t.Errorf("browser opened %d times, stderr %q", *opened, stderr)
	}

	// A key that does not work is not stored.
	in.Options = map[string]string{optKey: testKey, optSecret: "wrong", metaBaseURL: srv.URL}
	if _, err := (&provider{}).Login(context.Background(), in); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "verify Spaceship credentials") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a wrong secret: %v", err)
	}
	f.scopes = []string{scopeRecordsRead}
	in.Options[optSecret] = testSecret
	if _, err := (&provider{}).Login(context.Background(), in); !errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "needs the scope "+scopeDomainsRead) {
		t.Errorf("a key without the scope: %v", err)
	}
	// The default endpoint is not recorded, the one of the account is kept.
	in.Existing = map[string]string{metaBaseURL: srv.URL}
	delete(in.Options, metaBaseURL)
	f.scopes = allScopes
	if res, err := (&provider{}).Login(context.Background(), in); err != nil || res.Metadata[metaBaseURL] != srv.URL {
		t.Errorf("a second login: %+v, %v", res, err)
	}
}

// In a script nothing is asked and nothing is read: what is missing is a
// usage error that names its --set key.
func TestLoginInAScriptNeverAsks(t *testing.T) {
	for _, tc := range []struct {
		opts      map[string]string
		want, not string
	}{
		{nil, "pass --set api_key=<key> and --set api_secret=- (the API secret on stdin)", "\x00"},
		{map[string]string{optKey: testKey}, "pass --set api_secret=-", "--set api_key"},
		{map[string]string{optSecret: testSecret}, "pass --set api_key=<key>", "--set api_secret"},
	} {
		in, stderr, opened := loginInput(t, tc.opts)
		_, err := (&provider{}).Login(context.Background(), in)
		if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.not) || !strings.Contains(err.Error(), keysURL) {
			t.Errorf("%v: %v", tc.opts, err)
		}
		if *opened != 0 || stderr.Len() != 0 {
			t.Errorf("%v: browser opened %d times, stderr %q", tc.opts, *opened, stderr)
		}
	}
	p := &provider{}
	for _, k := range p.LoginOptions() {
		if err := platform.CheckLoginOption(p, k); err != nil {
			t.Errorf("--set %s: %v", k, err)
		}
	}
	if err := platform.CheckLoginOption(p, "token"); err == nil || !strings.Contains(err.Error(), "valid: api_key, api_secret, base_url") {
		t.Errorf("--set token: %v", err)
	}
}

// On a terminal the login says where the key is made and which scopes it
// needs, opens the page, and asks for the key and the secret.
func TestLoginOnATerminal(t *testing.T) {
	f, srv := newFake(t)
	f.addDomain("example.com")
	var stdout, stderr bytes.Buffer
	var opened []string
	in := platform.LoginInput{
		Options: map[string]string{metaBaseURL: srv.URL}, Interactive: true,
		Stdin: strings.NewReader(testKey + "\n" + testSecret + "\n"), Stdout: &stdout, Stderr: &stderr,
		OpenBrowser: func(u string) error { opened = append(opened, u); return errors.New("no browser here") },
	}
	res, err := (&provider{}).Login(context.Background(), in)
	if err != nil || res.Secret[optKey] != testKey || res.Secret[optSecret] != testSecret {
		t.Fatalf("Login: %v (%s)", err, stderr.String())
	}
	for _, want := range append([]string{keysURL, "could not open a browser", "API key", "API secret"}, allScopes...) {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, stderr.String())
		}
	}
	if !slices.Equal(opened, []string{keysURL}) || stdout.Len() != 0 {
		t.Errorf("opened %v, stdout %q", opened, stdout.String())
	}

	// --no-browser prints the URL only, and what is given is not asked for.
	stderr.Reset()
	opened = nil
	in.NoBrowser = true
	in.Options[optKey] = testKey
	in.Stdin = strings.NewReader(testSecret + "\n")
	if _, err := (&provider{}).Login(context.Background(), in); err != nil || len(opened) != 0 || !strings.Contains(stderr.String(), keysURL) || strings.Contains(stderr.String(), "API key:") {
		t.Errorf("--no-browser: %v, opened %v, stderr %s", err, opened, stderr.String())
	}
}

func TestOpen(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{}
	prof := platform.Profile{Name: "sp", Platform: platform.Spaceship}
	for _, secret := range []map[string]string{nil, {optKey: testKey}, {optSecret: testSecret}} {
		prof.Secret = secret
		if _, err := p.Open(context.Background(), prof); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "polyctl auth login spaceship --profile sp") {
			t.Errorf("with %d of the secrets: %v", len(secret), err)
		}
	}
	prof.Secret = map[string]string{optKey: testKey, optSecret: testSecret}
	pc, err := p.Open(context.Background(), prof)
	if err != nil || pc.(*client).api.http.BaseURL != defaultBaseURL {
		t.Errorf("without base_url: %v, %+v", err, pc)
	}
	prof.Metadata = map[string]string{metaBaseURL: srv.URL}
	if pc, err = p.Open(context.Background(), prof); err != nil {
		t.Fatal(err)
	}
	if id, err := pc.Verify(context.Background()); err != nil || id.Account != "API key abc123..." {
		t.Errorf("Verify = %+v, %v", id, err)
	}
}

// The account of a login is named by its key: Spaceship does not say whose
// key it is.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	for want, meta := range map[string]map[string]string{"key abc123": {metaKeyPref: "abc123"}, "": nil} {
		if got := p.OwnerAccount(meta, platform.ResDomain, "example.com", "", nil).ID; got != want {
			t.Errorf("OwnerAccount(%v) = %q, want %q", meta, got, want)
		}
	}
	if got := (credentials{key: "abc"}).label(); got != "API key abc..." {
		t.Errorf("a short key: %q", got)
	}
}

func TestCommandTree(t *testing.T) {
	cmd := Command(nil)
	for path, use := range map[string]string{
		"whoami":           "whoami",
		"domain list":      "list",
		"domain get":       "get <domain>",
		"domain ns get":    "get <domain>",
		"domain ns set":    "set <domain> <nameserver>...",
		"domain lock":      "lock <domain>",
		"domain unlock":    "unlock <domain>",
		"domain autorenew": "autorenew <domain> on|off",
		"domain check":     "check <name>...",
		"dns list":         "list <domain> [<name>]",
		"dns add":          "add <domain> <name> <type> <value>",
		"dns upsert":       "upsert <domain> <name> <type> <value>...",
		"dns delete":       "delete <domain> [<name> [<type> [<value>]]]",
	} {
		c, _, err := cmd.Find(strings.Fields(path))
		if err != nil || c.Use != use {
			t.Errorf("%s: %v, %v; want %q", path, c, err, use)
		}
	}
	// The record is given by its arguments: the flags GoDaddy had before
	// them are not here.
	for _, verb := range []string{"add", "upsert", "delete"} {
		c, _, _ := cmd.Find([]string{"dns", verb})
		for _, flag := range []string{"type", "name", "value"} {
			if c.Flags().Lookup(flag) != nil {
				t.Errorf("dns %s has --%s", verb, flag)
			}
		}
	}
}
