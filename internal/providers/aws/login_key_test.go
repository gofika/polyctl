package aws

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// keyLogin is a key login whose console sign-in is caller (an ARN), with
// IAM f and new keys that work after failing fails times.
type keyLogin struct {
	t        *testing.T
	f        *fakeIAM
	caller   string
	fails    int
	verified []string // access key ids verify saw
	signedIn int
	yes      bool          // --yes
	stderr   *bytes.Buffer // of the last run
}

func newKeyLogin(t *testing.T, caller string) *keyLogin {
	t.Helper()
	k := &keyLogin{t: t, f: newFakeIAM(), caller: caller}
	k.f.install(t)
	oldSignIn, oldVerify, oldWait := consoleSignInFor, verifyLogin, keyPropagation
	consoleSignInFor = func(_ context.Context, in platform.LoginInput, _ *prompt.IO, region string) (consoleSignedIn, error) {
		k.signedIn++
		return consoleSignedIn{tok: consoleToken{accessKeyID: "ASIACONSOLE", secretAccessKey: "s", sessionToken: "t"},
			id: &platform.Identity{Account: "111122223333", User: k.caller}, signinRegion: region, apiRegion: region, account: "111122223333"}, nil
	}
	verifyLogin = func(ctx context.Context, cfg awssdk.Config) (*platform.Identity, error) {
		c, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return nil, err
		}
		k.verified = append(k.verified, c.AccessKeyID)
		if k.fails > 0 {
			k.fails--
			return nil, fmt.Errorf("verify credentials: %w", mapErr(&fakeAPIError{"InvalidClientTokenId", "The security token included in the request is invalid."}))
		}
		return &platform.Identity{Account: "111122223333", User: "arn:aws:iam::111122223333:user/" + k.userOf(c.AccessKeyID)}, nil
	}
	keyPropagation.tries, keyPropagation.delay = 4, time.Millisecond
	t.Cleanup(func() { consoleSignInFor, verifyLogin, keyPropagation = oldSignIn, oldVerify, oldWait })
	return k
}

func (k *keyLogin) userOf(keyID string) string {
	for n, u := range k.f.users {
		for _, key := range u.keys {
			if key.id == keyID {
				return n
			}
		}
	}
	return "unknown"
}

// run logs in with --create-key.
func (k *keyLogin) run(interactive bool, pick *prompttest.Picker, existing map[string]string) (*platform.LoginResult, string, error) {
	k.t.Helper()
	var stderr bytes.Buffer
	k.stderr = &stderr
	in := platform.LoginInput{Interactive: interactive, Options: map[string]string{"method": methodConsoleKey}, Existing: existing,
		Stdin: refusingReader{k.t}, Stdout: &bytes.Buffer{}, Stderr: &stderr, NoBrowser: !interactive,
		Owner: func() string { return "akira@dev box" }, Yes: k.yes}
	if pick != nil {
		in.Picker = pick
	}
	res, err := (&provider{}).Login(context.Background(), in)
	return res, stderr.String(), err
}

// An IAM user gets a key of its own: nothing else is created, the key is
// waited for until it works, and the login is stored as a key polyctl
// created, without the console sign-in.
func TestCreateKeyIAMUser(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:user/ops/dev")
	k.f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}}
	k.fails = 2
	res, stderr, err := k.run(false, nil, nil)
	if err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr)
	}
	if slices.Contains(k.f.writes, "CreateUser") || slices.Contains(k.f.writes, "AttachUserPolicy") {
		t.Errorf("writes %v", k.f.writes)
	}
	if got := k.f.keyIDs("dev"); len(got) != 1 || got[0] != "AKIANEW1" {
		t.Errorf("keys of dev %v", got)
	}
	if len(k.verified) != 3 || k.verified[2] != "AKIANEW1" {
		t.Errorf("verified %v", k.verified)
	}
	want := map[string]string{metaMethod: methodKeys, metaRegion: defaultRegion, metaAccountID: "111122223333",
		metaKeyID: "AKIANEW1", metaIAMUser: "dev", metaKeyCreatedBy: keyCreatedByConsole}
	for key, v := range want {
		if res.Metadata[key] != v {
			t.Errorf("metadata %s = %q, want %q", key, res.Metadata[key], v)
		}
	}
	if len(res.Secret) != 2 || res.Secret[secretAccessKeyID] != "AKIANEW1" || res.Secret[secretSecretAccessKey] != "secret-AKIANEW1" {
		t.Errorf("secret %v", res.Secret)
	}
	if res.Label != "arn:aws:iam::111122223333:user/dev" || !strings.Contains(stderr, "created the access key AKIANEW1 of IAM user dev") {
		t.Errorf("label %q, stderr %q", res.Label, stderr)
	}
	if k.f.creds[0] != "ASIACONSOLE" {
		t.Errorf("IAM called with %v", k.f.creds)
	}
	// The stored login is opened as keys.
	prof := platform.Profile{Name: "acme", Platform: platform.AWS, Metadata: res.Metadata, Secret: res.Secret}
	if _, err := (&provider{}).Open(context.Background(), prof); err != nil {
		t.Errorf("open: %v", err)
	}
}

// A role gets the IAM user polyctl-login-<owner>, tagged, with the
// policies, inline policies and permissions boundary of the role.
func TestCreateKeyRole(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123/akira")
	doc := `{"Version": "2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::logs/ops+ci/*"}]}`
	k.f.roles["AWSReservedSSO_Admin_0123"] = &fakeIAMRole{
		attached: []string{"arn:aws:iam::aws:policy/PowerUserAccess", "arn:aws:iam::aws:policy/IAMFullAccess"},
		inline:   map[string]string{"AwsSSOInlinePolicy": doc},
		boundary: "arn:aws:iam::111122223333:policy/Boundary",
	}
	// The account allows iam:CreateUser only with the role's boundary.
	k.f.createBoundary = "arn:aws:iam::111122223333:policy/Boundary"
	res, stderr, err := k.run(true, prompttest.New(t), nil)
	if err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr)
	}
	const name = "polyctl-login-akira@dev-box"
	u := k.f.users[name]
	if u == nil {
		t.Fatalf("no user %s: %v", name, k.f.users)
	}
	if u.tags[managedTag] != "true" || len(u.attached) != 2 || u.inline["AwsSSOInlinePolicy"] != doc || u.boundary != "arn:aws:iam::111122223333:policy/Boundary" {
		t.Errorf("user %+v", u)
	}
	if slices.Contains(k.f.writes, "PutUserPermissionsBoundary") {
		t.Errorf("boundary set apart from CreateUser: writes %v", k.f.writes)
	}
	if res.Metadata[metaIAMUser] != name || res.Metadata[metaKeyID] != "AKIANEW1" {
		t.Errorf("metadata %v", res.Metadata)
	}
	for _, w := range []string{"created IAM user " + name, "policy PowerUserAccess, policy IAMFullAccess, inline policy AwsSSOInlinePolicy, permissions boundary Boundary"} {
		if !strings.Contains(stderr, w) {
			t.Errorf("stderr %q lacks %q", stderr, w)
		}
	}
	// A later login reuses the user and gives it the rights again.
	k.f.writes = nil
	if _, _, err := k.run(true, prompttest.New(t), res.Metadata); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(k.f.writes, "CreateUser") || len(k.f.users) != 1 {
		t.Errorf("writes %v", k.f.writes)
	}
}

// A reused IAM user gets exactly the rights of the new sign-in: what an
// earlier sign-in gave it is removed and reported. When access keys of
// other logins change with it, a script needs --yes.
func TestCreateKeyReusedUserRights(t *testing.T) {
	const name = "polyctl-login-akira@dev-box"
	k := newKeyLogin(t, "arn:aws:iam::111122223333:root")
	admin, _, err := k.run(false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	k.f.roles["AWSReservedSSO_ReadOnly_0123"] = &fakeIAMRole{attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		boundary: "arn:aws:iam::111122223333:policy/Boundary"}
	k.caller = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ReadOnly_0123/akira"
	// Another profile: the key of the root login is another login's.
	k.f.writes = nil
	_, _, err = k.run(false, nil, nil)
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--yes") || !strings.Contains(err.Error(), admin.Metadata[metaKeyID]) || len(k.f.writes) != 0 {
		t.Fatalf("script without --yes: %v, writes %v", err, k.f.writes)
	}
	// No on a terminal changes nothing.
	if _, _, err := k.run(true, prompttest.New(t, false), nil); !errors.Is(err, platform.ErrLoginCancelled) || len(k.f.writes) != 0 {
		t.Fatalf("declined: %v, writes %v", err, k.f.writes)
	}
	k.yes = true
	ro, stderr, err := k.run(false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	u := k.f.users[name]
	if !slices.Equal(u.attached, []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}) || u.boundary != "arn:aws:iam::111122223333:policy/Boundary" {
		t.Errorf("user %+v", u)
	}
	if !strings.Contains(stderr, "removed from IAM user "+name+" what an earlier sign-in gave it: policy AdministratorAccess") {
		t.Errorf("stderr %q", stderr)
	}
	// Back to the root user: the boundary of the role goes too.
	k.caller = "arn:aws:iam::111122223333:root"
	k.f.users[name].keys = k.f.users[name].keys[1:] // the root login's key is gone: only the replaced one is left
	k.yes = false
	if _, stderr, err = k.run(false, nil, ro.Metadata); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(u.attached, []string{"arn:aws:iam::aws:policy/AdministratorAccess"}) || u.boundary != "" ||
		!strings.Contains(stderr, "policy ReadOnlyAccess, permissions boundary Boundary") {
		t.Errorf("user %+v, stderr %q", u, stderr)
	}
}

// The root user gets polyctl's IAM user with AdministratorAccess.
func TestCreateKeyRoot(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:root")
	if _, stderr, err := k.run(false, nil, nil); err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr)
	}
	u := k.f.users["polyctl-login-akira@dev-box"]
	if u == nil || len(u.attached) != 1 || u.attached[0] != "arn:aws:iam::aws:policy/AdministratorAccess" {
		t.Errorf("user %+v", u)
	}
}

// A user of polyctl's name without the managed tag is someone else's:
// refused before anything is written (exit code 1).
func TestCreateKeyForeignUser(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:root")
	k.f.users["polyctl-login-akira@dev-box"] = &fakeIAMUser{tags: map[string]string{"team": "x"}, inline: map[string]string{}}
	_, _, err := k.run(false, nil, nil)
	if err == nil || errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "not polyctl's") {
		t.Errorf("error %v", err)
	}
	if len(k.f.writes) != 0 {
		t.Errorf("writes %v", k.f.writes)
	}
}

// IAM refusing a call is exit code 3, naming the actions the key needs.
func TestCreateKeyAccessDenied(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:user/dev")
	k.f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}}
	k.f.deny["CreateAccessKey"] = true
	_, _, err := k.run(false, nil, nil)
	if !errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "iam:CreateAccessKey") {
		t.Errorf("error %v", err)
	}
	k = newKeyLogin(t, "arn:aws:sts::111122223333:assumed-role/Admin/akira")
	k.f.roles["Admin"] = &fakeIAMRole{attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}}
	k.f.deny["ListAttachedRolePolicies"] = true
	_, _, err = k.run(false, nil, nil)
	if !errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "iam:ListAttachedRolePolicies") || len(k.f.writes) != 0 {
		t.Errorf("error %v, writes %v", err, k.f.writes)
	}
}

// Inline policies larger than IAM allows a user are refused before
// anything is written; a quota IAM answers with is named (exit code 1).
func TestCreateKeyUserLimits(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Dev_0123/akira")
	big := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + strings.Repeat("b", 3000) + `"}]}`
	k.f.roles["AWSReservedSSO_Dev_0123"] = &fakeIAMRole{attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}, inline: map[string]string{"AwsSSOInlinePolicy": big}}
	_, _, err := k.run(false, nil, nil)
	if err == nil || errors.Is(err, platform.ErrForbidden) || errors.Is(err, platform.ErrInvalidInput) || !strings.Contains(err.Error(), "2048") || len(k.f.writes) != 0 {
		t.Errorf("inline: %v, writes %v", err, k.f.writes)
	}

	k = newKeyLogin(t, "arn:aws:sts::111122223333:assumed-role/Many/akira")
	var many []string
	for i := range 11 {
		many = append(many, fmt.Sprintf("arn:aws:iam::aws:policy/P%d", i))
	}
	k.f.roles["Many"] = &fakeIAMRole{attached: many}
	_, _, err = k.run(false, nil, nil)
	if err == nil || errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "quota") {
		t.Errorf("managed: %v", err)
	}
}

// A user with two keys: a script is refused naming them; on a terminal
// the person picks the key to delete and confirms.
func TestCreateKeyTwoKeys(t *testing.T) {
	setup := func() *keyLogin {
		k := newKeyLogin(t, "arn:aws:iam::111122223333:user/dev")
		day := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
		k.f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{},
			keys: []fakeIAMKey{{id: "AKIAOLD1", created: day, lastUsed: day.AddDate(0, 1, 0)}, {id: "AKIAOLD2", created: day}}}
		return k
	}
	k := setup()
	_, _, err := k.run(false, nil, nil)
	if err == nil || errors.Is(err, platform.ErrInvalidInput) || !strings.Contains(err.Error(), "AKIAOLD1, AKIAOLD2") || len(k.f.writes) != 0 {
		t.Errorf("script: %v, writes %v", err, k.f.writes)
	}

	k = setup()
	pick := prompttest.New(t, "AKIAOLD2", true)
	if _, stderr, err := k.run(true, pick, nil); err != nil {
		t.Fatalf("terminal: %v (stderr %q)", err, stderr)
	}
	if got := k.f.keyIDs("dev"); !slices.Equal(got, []string{"AKIAOLD1", "AKIANEW1"}) {
		t.Errorf("keys %v", got)
	}
	if opts := pick.Asked[0].Options; len(opts) != 2 || opts[0].Label != prompt.Cells("AKIAOLD1", "created 2026-01-02", "last used 2026-02-02") ||
		opts[1].Label != prompt.Cells("AKIAOLD2", "created 2026-01-02", "last used never") {
		t.Errorf("options %v", opts)
	}

	// No at the confirmation deletes nothing.
	k = setup()
	if _, _, err := k.run(true, prompttest.New(t, "AKIAOLD1", false), nil); !errors.Is(err, platform.ErrLoginCancelled) || len(k.f.writes) != 0 {
		t.Errorf("declined: %v, writes %v", err, k.f.writes)
	}
}

// A new login with --create-key deletes the key polyctl created before,
// once the new one works; a key of another user is kept with a note.
func TestCreateKeyRotates(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:user/dev")
	k.f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}, keys: []fakeIAMKey{{id: "AKIAPOLY", created: time.Now()}}}
	existing := map[string]string{metaMethod: methodKeys, metaAccountID: "111122223333", metaKeyID: "AKIAPOLY", metaIAMUser: "dev", metaKeyCreatedBy: keyCreatedByConsole}
	res, _, err := k.run(false, nil, existing)
	if err != nil {
		t.Fatal(err)
	}
	// Not before the login is stored: the old key stays until AfterStore.
	if got := k.f.keyIDs("dev"); !slices.Equal(got, []string{"AKIAPOLY", "AKIANEW1"}) || res.AfterStore == nil {
		t.Fatalf("keys before the login is stored %v", got)
	}
	stderr := afterStore(t, k, res)
	if got := k.f.keyIDs("dev"); !slices.Equal(got, []string{"AKIANEW1"}) || !strings.Contains(stderr, "deleted the access key AKIAPOLY") {
		t.Errorf("keys %v, stderr %q", got, stderr)
	}

	existing[metaIAMUser] = "other"
	res, _, err = k.run(false, nil, existing)
	if err != nil {
		t.Fatal(err)
	}
	if stderr := afterStore(t, k, res); !strings.Contains(stderr, "AKIAPOLY polyctl created earlier for IAM user other") {
		t.Errorf("other user: stderr %q", stderr)
	}
	// A key the person entered is never deleted.
	k.f.users["dev"].keys, k.f.writes = nil, nil
	if _, _, err := k.run(false, nil, map[string]string{metaMethod: methodKeys, metaAccountID: "111122223333"}); err != nil || slices.Contains(k.f.writes, "DeleteAccessKey") {
		t.Errorf("entered key: %v, writes %v", err, k.f.writes)
	}
}

// At the limit of two keys, the key polyctl created at the stored login
// makes room without asking, in a script too: rotation deletes it anyway.
// A failure after that says that the stored login lost its key.
func TestCreateKeyRotatesAtLimit(t *testing.T) {
	setup := func() (*keyLogin, map[string]string) {
		k := newKeyLogin(t, "arn:aws:iam::111122223333:user/alice")
		k.f.users["alice"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{},
			keys: []fakeIAMKey{{id: "AKIAOWN", created: time.Now()}, {id: "AKIAPOLY", created: time.Now()}}}
		return k, map[string]string{metaMethod: methodKeys, metaAccountID: "111122223333", metaKeyID: "AKIAPOLY", metaIAMUser: "alice", metaKeyCreatedBy: keyCreatedByConsole}
	}
	k, existing := setup()
	_, stderr, err := k.run(false, nil, existing)
	if err != nil {
		t.Fatalf("script: %v (stderr %q)", err, stderr)
	}
	if got := k.f.keyIDs("alice"); !slices.Equal(got, []string{"AKIAOWN", "AKIANEW1"}) || !strings.Contains(stderr, "deleted the access key AKIAPOLY polyctl created at the earlier login, to make room") {
		t.Errorf("keys %v, stderr %q", got, stderr)
	}

	k, existing = setup()
	k.f.deny["CreateAccessKey"] = true
	if _, _, err := k.run(false, nil, existing); !errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "AKIAPOLY of the stored login was deleted to make room: log in again") {
		t.Errorf("create refused: %v", err)
	}
}

// afterStore runs what the login runs once it is stored, and returns what
// it wrote.
func afterStore(t *testing.T, k *keyLogin, res *platform.LoginResult) string {
	t.Helper()
	n := k.stderr.Len()
	res.AfterStore(context.Background())
	return k.stderr.String()[n:]
}

// A key that never works is deleted, and the login fails.
func TestCreateKeyNeverWorks(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:iam::111122223333:user/dev")
	k.f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}}
	k.fails = 100
	_, _, err := k.run(false, nil, nil)
	if !errors.Is(err, platform.ErrUnauthorized) || len(k.f.keyIDs("dev")) != 0 || len(k.verified) != keyPropagation.tries {
		t.Errorf("error %v, keys %v, verified %v", err, k.f.keyIDs("dev"), k.verified)
	}
}

// An identity polyctl cannot give a key is refused before IAM is called.
func TestCreateKeyUnsupportedCaller(t *testing.T) {
	k := newKeyLogin(t, "arn:aws:sts::111122223333:federated-user/bob")
	if _, _, err := k.run(false, nil, nil); err == nil || len(k.f.calls) != 0 {
		t.Errorf("error %v, calls %v", err, k.f.calls)
	}
}

func TestLoginUserName(t *testing.T) {
	for in, want := range map[string]string{
		"akira@mac":             "polyctl-login-akira@mac",
		"a b/c@h:1":             "polyctl-login-a-b-c@h-1",
		strings.Repeat("x", 80): "polyctl-login-" + strings.Repeat("x", 50),
	} {
		if got := loginUserName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Removing the account deletes the key polyctl created, with the key
// itself; a key that is gone already is no failure, and the IAM user
// stays.
func TestRevokeCreatedKey(t *testing.T) {
	f := newFakeIAM()
	f.install(t)
	f.users["dev"] = &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}, keys: []fakeIAMKey{{id: "AKIAPOLY"}}}
	p := &provider{}
	prof := platform.Profile{Name: "acme", Platform: platform.AWS,
		Metadata: map[string]string{metaMethod: methodKeys, metaKeyID: "AKIAPOLY", metaIAMUser: "dev", metaKeyCreatedBy: keyCreatedByConsole},
		Secret:   map[string]string{secretAccessKeyID: "AKIAPOLY", secretSecretAccessKey: "s"}}
	if !p.CanRevoke(prof) || p.RevokeWhat(prof) != "the access key AKIAPOLY polyctl created for IAM user dev" {
		t.Fatalf("can revoke %v, %q", p.CanRevoke(prof), p.RevokeWhat(prof))
	}
	if err := p.Revoke(context.Background(), prof); err != nil || len(f.keyIDs("dev")) != 0 || f.creds[0] != "AKIAPOLY" || f.users["dev"] == nil {
		t.Errorf("revoke: %v, keys %v, creds %v", err, f.keyIDs("dev"), f.creds)
	}
	if err := p.Revoke(context.Background(), prof); err != nil {
		t.Errorf("revoke a deleted key: %v", err)
	}
	for _, meta := range []map[string]string{{metaMethod: methodKeys}, {metaMethod: methodConsole, metaKeyCreatedBy: keyCreatedByConsole, metaIAMUser: "dev"}} {
		if p.CanRevoke(platform.Profile{Metadata: meta, Secret: prof.Secret}) {
			t.Errorf("%v can revoke", meta)
		}
	}
}

// --create-key stands for the method option of the key login.
func TestCreateKeyFlag(t *testing.T) {
	fl := (&provider{}).LoginFlags()
	if len(fl) != 1 || fl[0].Name != "create-key" || fl[0].Option != "method" || fl[0].Value != methodConsoleKey {
		t.Errorf("flags %+v", fl)
	}
}
