package aws

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The console login with --create-key: the person signs in to the AWS
// console once, and polyctl uses that sign-in to create an IAM access key,
// which the login stores and uses from then on (method keys). The key has
// the rights of the console identity: an IAM user gets a key of its own;
// for a role or the root user polyctl creates (or reuses) the IAM user
// polyctl-login-<user>@<hostname> with the rights of the sign-in.
const (
	// methodConsoleKey is the value of the method option --create-key
	// stands for. The login it makes is stored as method keys.
	methodConsoleKey = "console-key"
	// createKeyFlag is the flag of auth login that asks for it.
	createKeyFlag = "create-key"

	// Metadata of a key polyctl created (method keys).
	metaKeyID        = "access_key_id"
	metaIAMUser      = "iam_user"
	metaKeyCreatedBy = "key_created_by"
	// keyCreatedByConsole is the value of metaKeyCreatedBy: polyctl created
	// the key with a console sign-in.
	keyCreatedByConsole = "console"

	// loginUserScope is the scope of the name of the IAM user polyctl
	// creates (platform.ManagedName).
	loginUserScope = "login"
	// iamUserNameMax is the longest name of an IAM user.
	iamUserNameMax = 64
	// iamKeysMax is the number of access keys IAM keeps per user.
	iamKeysMax = 2
	// iamUserInlineMax is how many characters of inline policy IAM allows
	// a user in all, white space not counted (a role may have 10,240).
	iamUserInlineMax = 2048
)

// iamAPI is the part of IAM the key login uses; tests replace it.
type iamAPI interface {
	GetUser(ctx context.Context, in *iam.GetUserInput, optFns ...func(*iam.Options)) (*iam.GetUserOutput, error)
	CreateUser(ctx context.Context, in *iam.CreateUserInput, optFns ...func(*iam.Options)) (*iam.CreateUserOutput, error)
	GetRole(ctx context.Context, in *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListAttachedRolePolicies(ctx context.Context, in *iam.ListAttachedRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
	ListRolePolicies(ctx context.Context, in *iam.ListRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, optFns ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	AttachUserPolicy(ctx context.Context, in *iam.AttachUserPolicyInput, optFns ...func(*iam.Options)) (*iam.AttachUserPolicyOutput, error)
	PutUserPolicy(ctx context.Context, in *iam.PutUserPolicyInput, optFns ...func(*iam.Options)) (*iam.PutUserPolicyOutput, error)
	PutUserPermissionsBoundary(ctx context.Context, in *iam.PutUserPermissionsBoundaryInput, optFns ...func(*iam.Options)) (*iam.PutUserPermissionsBoundaryOutput, error)
	ListAttachedUserPolicies(ctx context.Context, in *iam.ListAttachedUserPoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error)
	ListUserPolicies(ctx context.Context, in *iam.ListUserPoliciesInput, optFns ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error)
	DetachUserPolicy(ctx context.Context, in *iam.DetachUserPolicyInput, optFns ...func(*iam.Options)) (*iam.DetachUserPolicyOutput, error)
	DeleteUserPolicy(ctx context.Context, in *iam.DeleteUserPolicyInput, optFns ...func(*iam.Options)) (*iam.DeleteUserPolicyOutput, error)
	DeleteUserPermissionsBoundary(ctx context.Context, in *iam.DeleteUserPermissionsBoundaryInput, optFns ...func(*iam.Options)) (*iam.DeleteUserPermissionsBoundaryOutput, error)
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, optFns ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	GetAccessKeyLastUsed(ctx context.Context, in *iam.GetAccessKeyLastUsedInput, optFns ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error)
	CreateAccessKey(ctx context.Context, in *iam.CreateAccessKeyInput, optFns ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error)
	DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, optFns ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error)
}

// newIAM is the IAM client of a configuration; tests replace it.
var newIAM = func(cfg awssdk.Config) iamAPI { return iam.NewFromConfig(cfg) }

// consoleSignInFor runs the console sign-in of the key login; tests
// replace it.
var consoleSignInFor = consoleSignIn

// keyPropagation is how a new access key is waited for: IAM takes some
// seconds before a new key signs requests. Tests make it fast.
var keyPropagation = struct {
	tries int
	delay time.Duration
}{tries: 15, delay: 2 * time.Second}

// The IAM actions each step needs, named when IAM refuses one.
var (
	iamActionsUser = []string{"iam:GetUser", "iam:CreateUser", "iam:TagUser"}
	iamActionsRole = []string{"iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRolePolicy"}
	iamActionsCopy = []string{"iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:PutUserPermissionsBoundary",
		"iam:ListAttachedUserPolicies", "iam:ListUserPolicies", "iam:DetachUserPolicy", "iam:DeleteUserPolicy", "iam:DeleteUserPermissionsBoundary"}
	iamActionsKeys = []string{"iam:ListAccessKeys", "iam:GetAccessKeyLastUsed", "iam:CreateAccessKey", "iam:DeleteAccessKey"}
)

// iamErr is the error of an IAM call that failed: a refusal (AccessDenied)
// is exit code 3 and names the actions the console identity needs.
func iamErr(err error, what string, actions []string) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if platform.HasErrorCode(err, "AccessDenied", "AccessDeniedException", "UnauthorizedOperation") {
		return fmt.Errorf("%w: %s: the console identity is not allowed to (an access key needs the IAM actions %s): %v",
			platform.ErrForbidden, what, strings.Join(actions, ", "), err)
	}
	return fmt.Errorf("%s: %w", what, mapErr(err))
}

// noSuchEntity reports whether IAM answered that the user, role or key
// does not exist.
func noSuchEntity(err error) bool {
	var nse *iamtypes.NoSuchEntityException
	return errors.As(err, &nse) || platform.HasErrorCode(err, "NoSuchEntity")
}

// callerKind is what the console sign-in is.
type callerKind int

const (
	callerUser callerKind = iota
	callerRole
	callerRoot
)

// consoleCaller is the identity of the sign-in, from its ARN.
type consoleCaller struct {
	kind      callerKind
	name      string // the IAM user, or the role
	partition string
	account   string
}

// parseCaller reads the ARN sts GetCallerIdentity returned.
func parseCaller(raw string) (consoleCaller, error) {
	a, err := arn.Parse(raw)
	if err != nil {
		return consoleCaller{}, fmt.Errorf("the console sign-in names no identity polyctl knows (%q)", raw)
	}
	c := consoleCaller{partition: a.Partition, account: a.AccountID}
	switch {
	case a.Service == "iam" && a.Resource == "root":
		c.kind = callerRoot
	case a.Service == "iam" && strings.HasPrefix(a.Resource, "user/"):
		parts := strings.Split(a.Resource, "/")
		c.kind, c.name = callerUser, parts[len(parts)-1]
	case a.Service == "sts" && strings.HasPrefix(a.Resource, "assumed-role/"):
		parts := strings.Split(a.Resource, "/")
		if len(parts) < 3 || parts[1] == "" {
			return consoleCaller{}, fmt.Errorf("the console sign-in names no role polyctl knows (%q)", raw)
		}
		c.kind, c.name = callerRole, parts[1]
	default:
		return consoleCaller{}, fmt.Errorf("polyctl cannot create an access key for the console identity %s: sign in as the root user, an IAM user or a role", raw)
	}
	return c, nil
}

// loginUserName is the name of the IAM user polyctl creates for owner
// ("<user>@<hostname>"): polyctl-login-<owner>, the characters IAM does
// not take replaced with "-", at most 64 characters.
func loginUserName(owner string) string {
	var b strings.Builder
	for _, r := range owner {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_+=,.@-", r):
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := platform.ManagedName(loginUserScope, b.String())
	if len(name) > iamUserNameMax {
		name = name[:iamUserNameMax]
	}
	return name
}

// loginConsoleKey signs in to the console and creates the access key the
// login stores.
func loginConsoleKey(ctx context.Context, in platform.LoginInput, io *prompt.IO, region string) (*platform.LoginResult, error) {
	s, err := consoleSignInFor(ctx, in, io, region)
	if err != nil {
		return nil, err
	}
	caller, err := parseCaller(s.id.User)
	if err != nil {
		return nil, err
	}
	if caller.account == "" {
		caller.account = s.account
	}
	k := keyMaker{iam: newIAM(s.config()), in: in, io: io, caller: caller}
	user := caller.name
	if caller.kind != callerUser {
		if user, err = k.ensureLoginUser(ctx, loginUserName(in.MachineOwner())); err != nil {
			return nil, err
		}
	}
	freed, err := k.makeRoom(ctx, user)
	if err != nil {
		return nil, err
	}
	// lost says that the stored login lost its key to makeRoom.
	lost := func(err error) error {
		if freed == "" {
			return err
		}
		return fmt.Errorf("%w (the access key %s of the stored login was deleted to make room: log in again)", err, freed)
	}
	out, err := k.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: awssdk.String(user)})
	if err != nil {
		return nil, lost(iamErr(err, "create an access key of IAM user "+user, iamActionsKeys))
	}
	if out.AccessKey == nil || out.AccessKey.AccessKeyId == nil || out.AccessKey.SecretAccessKey == nil {
		return nil, lost(errors.New("IAM returned no access key"))
	}
	keyID, secret := awssdk.ToString(out.AccessKey.AccessKeyId), awssdk.ToString(out.AccessKey.SecretAccessKey)
	id, err := waitForKey(ctx, s.apiRegion, keyID, secret)
	if err != nil {
		// The key is of no use to anyone: nobody else has its secret.
		if _, derr := k.iam.DeleteAccessKey(context.WithoutCancel(ctx), &iam.DeleteAccessKeyInput{UserName: awssdk.String(user), AccessKeyId: awssdk.String(keyID)}); derr != nil {
			warnf("the access key %s of IAM user %s could not be deleted (%v): delete it in the IAM console", keyID, user, derr)
		}
		return nil, lost(fmt.Errorf("the new access key %s of IAM user %s does not work: %w", keyID, user, err))
	}
	fmt.Fprintf(io.Err, "created the access key %s of IAM user %s; the console sign-in is not stored\n", keyID, user)
	// The key of the stored login goes once this login is stored
	// (rotation); makeRoom may have deleted it already.
	after := func(context.Context) {}
	if freed == "" {
		after = func(ctx context.Context) { k.rotate(ctx, user, keyID) }
	}
	return &platform.LoginResult{
		AfterStore: after,
		Secret:     map[string]string{secretAccessKeyID: keyID, secretSecretAccessKey: secret},
		Metadata: map[string]string{
			metaMethod:       methodKeys,
			metaRegion:       s.apiRegion,
			metaAccountID:    caller.account,
			metaKeyID:        keyID,
			metaIAMUser:      user,
			metaKeyCreatedBy: keyCreatedByConsole,
		},
		Label: identityLabel(id),
	}, nil
}

// waitForKey verifies a new access key, retrying while IAM has not
// spread it yet (the key is refused as invalid).
func waitForKey(ctx context.Context, region, keyID, secret string) (*platform.Identity, error) {
	for i := 1; ; i++ {
		id, err := verifyLogin(ctx, keysConfig(region, keyID, secret, ""))
		if err == nil || !errors.Is(err, platform.ErrUnauthorized) || i >= keyPropagation.tries {
			return id, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(keyPropagation.delay):
		}
	}
}

// keyMaker makes the access key of a key login with the credentials of
// the console sign-in.
type keyMaker struct {
	iam    iamAPI
	in     platform.LoginInput
	io     *prompt.IO
	caller consoleCaller
}

// ensureLoginUser creates the IAM user name, or reuses the one polyctl
// created, and gives it the rights of the console sign-in, exactly: what a
// reused user has beyond them (from an earlier sign-in) is removed. A user
// of that name that polyctl did not create is refused before anything is
// written.
func (k keyMaker) ensureLoginUser(ctx context.Context, name string) (string, error) {
	got, err := k.iam.GetUser(ctx, &iam.GetUserInput{UserName: awssdk.String(name)})
	exists := err == nil
	switch {
	case exists:
		if got.User == nil || !slices.ContainsFunc(got.User.Tags, func(t iamtypes.Tag) bool {
			return awssdk.ToString(t.Key) == managedTag && awssdk.ToString(t.Value) == "true"
		}) {
			return "", fmt.Errorf("IAM user %s is not polyctl's (no tag %s=true), so polyctl leaves it alone: rename it, or log in without --%s",
				name, managedTag, createKeyFlag)
		}
	case !noSuchEntity(err):
		return "", iamErr(err, "read IAM user "+name, iamActionsUser)
	}
	// What the sign-in may do, read before anything is written.
	rights, err := k.rights(ctx)
	if err != nil {
		return "", err
	}
	var stale userRights
	if exists {
		have, err := userRightsOf(ctx, k.iam, name, got.User)
		if err != nil {
			return "", err
		}
		if !have.same(rights) {
			if err := k.confirmRightsChange(ctx, name, have, rights); err != nil {
				return "", err
			}
		}
		stale = have.beyond(rights)
	} else {
		// The boundary goes with the user: an account may allow
		// iam:CreateUser only with a permissions boundary
		// (iam:PermissionsBoundary condition).
		in := &iam.CreateUserInput{UserName: awssdk.String(name),
			Tags: []iamtypes.Tag{{Key: awssdk.String(managedTag), Value: awssdk.String("true")}}}
		if rights.boundary != "" {
			in.PermissionsBoundary = awssdk.String(rights.boundary)
		}
		_, err := k.iam.CreateUser(ctx, in)
		if err != nil {
			return "", iamErr(err, "create IAM user "+name, iamActionsUser)
		}
		fmt.Fprintf(k.io.Err, "created IAM user %s, tagged %s=true\n", name, managedTag)
	}
	// Stale policies go first: they count toward the quotas of the user.
	if err := stale.revokePolicies(ctx, k.iam, name); err != nil {
		return "", err
	}
	if err := rights.grant(ctx, k.iam, name, !exists); err != nil {
		return "", err
	}
	if err := stale.revokeBoundary(ctx, k.iam, name); err != nil {
		return "", err
	}
	fmt.Fprintf(k.io.Err, "IAM user %s has the rights of %s: %s\n", name, k.callerWords(), rights)
	if !stale.empty() {
		fmt.Fprintf(k.io.Err, "removed from IAM user %s what an earlier sign-in gave it: %s\n", name, stale)
	}
	return name, nil
}

// confirmRightsChange asks before the rights of a reused IAM user change
// while it has access keys of other logins (another profile, another
// sign-in), which change with it: on a terminal, or with --yes; a script
// without --yes is refused before anything is written.
func (k keyMaker) confirmRightsChange(ctx context.Context, name string, have, want userRights) error {
	out, err := k.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: awssdk.String(name)})
	if err != nil {
		return iamErr(err, "list the access keys of IAM user "+name, iamActionsKeys)
	}
	replaced := k.replacedKey(name)
	var others []string
	for _, m := range out.AccessKeyMetadata {
		if id := awssdk.ToString(m.AccessKeyId); id != replaced {
			others = append(others, id)
		}
	}
	if len(others) == 0 {
		return nil
	}
	what := fmt.Sprintf("IAM user %s has the rights of an earlier sign-in (%s), and its access keys %s (of other logins) change with it to the rights of %s (%s)",
		name, orNone(have.String()), strings.Join(others, ", "), k.callerWords(), want)
	switch {
	case k.in.Yes:
		return nil
	case !k.in.Interactive:
		return app.UsageErrf("confirmation required: pass --yes to proceed (%s)", what)
	}
	fmt.Fprintln(k.io.Err, what+".")
	ok, err := k.confirm("Change the rights of IAM user " + name + "?")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: the rights of IAM user %s are unchanged", platform.ErrLoginCancelled, name)
	}
	return nil
}

func (k keyMaker) callerWords() string {
	if k.caller.kind == callerRoot {
		return "the root user"
	}
	return "role " + k.caller.name
}

// userRights are the rights polyctl gives its IAM user.
type userRights struct {
	managed  []string          // ARNs of managed policies
	inline   map[string]string // name: document
	names    []string          // the inline names, in order
	boundary string            // ARN of the permissions boundary
}

// rights are the rights of the console sign-in: those of its role, or
// AdministratorAccess for the root user.
func (k keyMaker) rights(ctx context.Context) (userRights, error) {
	if k.caller.kind == callerRoot {
		return userRights{managed: []string{"arn:" + k.caller.partition + ":iam::aws:policy/AdministratorAccess"}}, nil
	}
	role := awssdk.String(k.caller.name)
	what := "read the policies of role " + k.caller.name
	r := userRights{inline: map[string]string{}}
	attached := iam.NewListAttachedRolePoliciesPaginator(k.iam, &iam.ListAttachedRolePoliciesInput{RoleName: role})
	for attached.HasMorePages() {
		page, err := attached.NextPage(ctx)
		if err != nil {
			return userRights{}, iamErr(err, what, iamActionsRole)
		}
		for _, p := range page.AttachedPolicies {
			r.managed = append(r.managed, awssdk.ToString(p.PolicyArn))
		}
	}
	inline := iam.NewListRolePoliciesPaginator(k.iam, &iam.ListRolePoliciesInput{RoleName: role})
	for inline.HasMorePages() {
		page, err := inline.NextPage(ctx)
		if err != nil {
			return userRights{}, iamErr(err, what, iamActionsRole)
		}
		r.names = append(r.names, page.PolicyNames...)
	}
	for _, n := range r.names {
		out, err := k.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: role, PolicyName: awssdk.String(n)})
		if err != nil {
			return userRights{}, iamErr(err, what, iamActionsRole)
		}
		// IAM returns the document URL-encoded (RFC 3986): "+" is a
		// plus, not a space, as the AWS SDKs decode it.
		doc := awssdk.ToString(out.PolicyDocument)
		if d, err := url.PathUnescape(doc); err == nil {
			doc = d
		}
		r.inline[n] = doc
	}
	out, err := k.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: role})
	if err != nil {
		return userRights{}, iamErr(err, what, iamActionsRole)
	}
	if out.Role != nil && out.Role.PermissionsBoundary != nil {
		r.boundary = awssdk.ToString(out.Role.PermissionsBoundary.PermissionsBoundaryArn)
	}
	if len(r.managed) == 0 && len(r.names) == 0 {
		return userRights{}, fmt.Errorf("role %s has no policy polyctl can copy to an IAM user: give the console identity a policy, or log in without --%s", k.caller.name, createKeyFlag)
	}
	if n := r.inlineSize(); n > iamUserInlineMax {
		return userRights{}, fmt.Errorf("the inline policies of role %s have %d characters, and IAM allows an IAM user %d in all: polyctl cannot give its IAM user the rights of the role. Log in with --set method=console, or sign in with a role whose rights are in managed policies",
			k.caller.name, n, iamUserInlineMax)
	}
	return r, nil
}

// inlineSize is the size of the inline policies as IAM counts it against
// a user's limit: characters without white space.
func (r userRights) inlineSize() int {
	n := 0
	for _, doc := range r.inline {
		for _, c := range doc {
			if !unicode.IsSpace(c) {
				n++
			}
		}
	}
	return n
}

// grantErr is the error of a call that gives the IAM user its rights. A
// quota of IAM (LimitExceeded) is named: the user keeps the rights given
// so far, and the next login gives it the rights again.
func grantErr(err error, what, name string) error {
	if platform.HasErrorCode(err, "LimitExceeded") {
		return fmt.Errorf("%s: IAM refuses for a quota of IAM users (at most 10 managed policies attached by default, %d characters of inline policy in all): %v. IAM user %s keeps the rights given so far; log in with --set method=console, or raise the quota and log in again",
			what, iamUserInlineMax, err, name)
	}
	return iamErr(err, what, iamActionsCopy)
}

// grant gives the rights to IAM user name. created is a user CreateUser
// made just now, with the boundary.
func (r userRights) grant(ctx context.Context, c iamAPI, name string, created bool) error {
	user := awssdk.String(name)
	what := "give IAM user " + name + " the rights of the console sign-in"
	for _, p := range r.managed {
		if _, err := c.AttachUserPolicy(ctx, &iam.AttachUserPolicyInput{UserName: user, PolicyArn: awssdk.String(p)}); err != nil {
			return grantErr(err, what, name)
		}
	}
	for _, n := range r.names {
		if _, err := c.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: user, PolicyName: awssdk.String(n), PolicyDocument: awssdk.String(r.inline[n])}); err != nil {
			return grantErr(err, what, name)
		}
	}
	if r.boundary != "" && !created {
		if _, err := c.PutUserPermissionsBoundary(ctx, &iam.PutUserPermissionsBoundaryInput{UserName: user, PermissionsBoundary: awssdk.String(r.boundary)}); err != nil {
			return grantErr(err, what, name)
		}
	}
	return nil
}

// String names what grant attaches.
func (r userRights) String() string {
	var parts []string
	for _, p := range r.managed {
		parts = append(parts, "policy "+policyName(p))
	}
	for _, n := range r.names {
		parts = append(parts, "inline policy "+n)
	}
	if r.boundary != "" {
		parts = append(parts, "permissions boundary "+policyName(r.boundary))
	}
	return strings.Join(parts, ", ")
}

func (r userRights) empty() bool {
	return len(r.managed) == 0 && len(r.names) == 0 && r.boundary == ""
}

// same reports whether r and o are the same rights: the same managed
// policies, inline policies of the same names and the same boundary.
func (r userRights) same(o userRights) bool {
	if r.boundary != o.boundary || len(r.managed) != len(o.managed) || len(r.names) != len(o.names) {
		return false
	}
	for _, p := range r.managed {
		if !slices.Contains(o.managed, p) {
			return false
		}
	}
	for _, n := range r.names {
		if !slices.Contains(o.names, n) {
			return false
		}
	}
	return true
}

// beyond is what r has that want does not: managed and inline policies
// want lacks, and a boundary when want has none (one of want replaces it).
func (r userRights) beyond(want userRights) userRights {
	var out userRights
	for _, p := range r.managed {
		if !slices.Contains(want.managed, p) {
			out.managed = append(out.managed, p)
		}
	}
	for _, n := range r.names {
		if _, ok := want.inline[n]; !ok {
			out.names = append(out.names, n)
		}
	}
	if want.boundary == "" {
		out.boundary = r.boundary
	}
	return out
}

// revokePolicies takes the managed and inline policies of r from IAM user
// name.
func (r userRights) revokePolicies(ctx context.Context, c iamAPI, name string) error {
	user := awssdk.String(name)
	what := "remove from IAM user " + name + " the rights of an earlier sign-in"
	for _, n := range r.names {
		if _, err := c.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: user, PolicyName: awssdk.String(n)}); err != nil && !noSuchEntity(err) {
			return iamErr(err, what, iamActionsCopy)
		}
	}
	for _, p := range r.managed {
		if _, err := c.DetachUserPolicy(ctx, &iam.DetachUserPolicyInput{UserName: user, PolicyArn: awssdk.String(p)}); err != nil && !noSuchEntity(err) {
			return iamErr(err, what, iamActionsCopy)
		}
	}
	return nil
}

// revokeBoundary takes the permissions boundary of r from IAM user name.
func (r userRights) revokeBoundary(ctx context.Context, c iamAPI, name string) error {
	if r.boundary == "" {
		return nil
	}
	if _, err := c.DeleteUserPermissionsBoundary(ctx, &iam.DeleteUserPermissionsBoundaryInput{UserName: awssdk.String(name)}); err != nil && !noSuchEntity(err) {
		return iamErr(err, "remove the permissions boundary of IAM user "+name, iamActionsCopy)
	}
	return nil
}

// userRightsOf are the rights IAM user name has (u is what GetUser
// returned).
func userRightsOf(ctx context.Context, c iamAPI, name string, u *iamtypes.User) (userRights, error) {
	user := awssdk.String(name)
	what := "read the policies of IAM user " + name
	r := userRights{inline: map[string]string{}}
	attached := iam.NewListAttachedUserPoliciesPaginator(c, &iam.ListAttachedUserPoliciesInput{UserName: user})
	for attached.HasMorePages() {
		page, err := attached.NextPage(ctx)
		if err != nil {
			return userRights{}, iamErr(err, what, iamActionsCopy)
		}
		for _, p := range page.AttachedPolicies {
			r.managed = append(r.managed, awssdk.ToString(p.PolicyArn))
		}
	}
	inline := iam.NewListUserPoliciesPaginator(c, &iam.ListUserPoliciesInput{UserName: user})
	for inline.HasMorePages() {
		page, err := inline.NextPage(ctx)
		if err != nil {
			return userRights{}, iamErr(err, what, iamActionsCopy)
		}
		r.names = append(r.names, page.PolicyNames...)
	}
	// The documents are not read: an inline policy of the same name is
	// put again anyway, so its name decides what is stale.
	if u != nil && u.PermissionsBoundary != nil {
		r.boundary = awssdk.ToString(u.PermissionsBoundary.PermissionsBoundaryArn)
	}
	return r, nil
}

// policyName is the name of a policy ARN.
func policyName(a string) string {
	return a[strings.LastIndex(a, "/")+1:]
}

// accessKey is an access key of an IAM user.
type accessKey struct {
	id       string
	created  time.Time
	lastUsed time.Time
}

// makeRoom deletes an access key of user when it has as many as IAM keeps,
// and returns the key of the stored login it deleted. That key, which
// polyctl created at the login this one replaces, goes without asking:
// rotation deletes it anyway. Otherwise a terminal lists the keys to pick
// the one to delete, with a confirmation; a script is refused, naming them.
func (k keyMaker) makeRoom(ctx context.Context, user string) (string, error) {
	out, err := k.iam.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: awssdk.String(user)})
	if err != nil {
		return "", iamErr(err, "list the access keys of IAM user "+user, iamActionsKeys)
	}
	if len(out.AccessKeyMetadata) < iamKeysMax {
		return "", nil
	}
	keys := make([]accessKey, 0, len(out.AccessKeyMetadata))
	ids := make([]string, 0, len(out.AccessKeyMetadata))
	for _, m := range out.AccessKeyMetadata {
		key := accessKey{id: awssdk.ToString(m.AccessKeyId), created: awssdk.ToTime(m.CreateDate)}
		keys = append(keys, key)
		ids = append(ids, key.id)
	}
	if old := k.replacedKey(user); old != "" && slices.Contains(ids, old) {
		if err := k.deleteKey(ctx, user, old); err != nil {
			return "", err
		}
		fmt.Fprintf(k.io.Err, "deleted the access key %s polyctl created at the earlier login, to make room for the new one\n", old)
		return old, nil
	}
	full := fmt.Sprintf("IAM user %s has %d access keys (%s), as many as IAM keeps", user, len(keys), strings.Join(ids, ", "))
	if !k.in.Interactive {
		return "", fmt.Errorf("%s: delete one in the IAM console, or log in on a terminal to choose one to delete", full)
	}
	opts := make([]prompt.Option, 0, len(keys))
	for _, key := range keys {
		if lu, err := k.iam.GetAccessKeyLastUsed(ctx, &iam.GetAccessKeyLastUsedInput{AccessKeyId: awssdk.String(key.id)}); err == nil && lu.AccessKeyLastUsed != nil {
			key.lastUsed = awssdk.ToTime(lu.AccessKeyLastUsed.LastUsedDate)
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(key.id, "created "+dateOrNever(key.created), "last used "+dateOrNever(key.lastUsed)), Value: key.id})
	}
	fmt.Fprintln(k.io.Err, full+".")
	victim, err := k.in.Select(k.io, "Delete which access key to make room for the new one?", opts, "")
	if err != nil {
		return "", err
	}
	ok, err := k.confirm(fmt.Sprintf("Delete the access key %s of IAM user %s? Whatever uses it stops working", victim, user))
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: no access key was deleted", platform.ErrLoginCancelled)
	}
	if err := k.deleteKey(ctx, user, victim); err != nil {
		return "", err
	}
	fmt.Fprintf(k.io.Err, "deleted the access key %s of IAM user %s\n", victim, user)
	return "", nil
}

func (k keyMaker) deleteKey(ctx context.Context, user, id string) error {
	if _, err := k.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: awssdk.String(user), AccessKeyId: awssdk.String(id)}); err != nil && !noSuchEntity(err) {
		return iamErr(err, "delete the access key "+id+" of IAM user "+user, iamActionsKeys)
	}
	return nil
}

// replacedKey is the access key polyctl created for IAM user user at the
// login this one replaces (same account), or "".
func (k keyMaker) replacedKey(user string) string {
	old := k.in.Existing
	if old[metaKeyCreatedBy] != keyCreatedByConsole || old[metaIAMUser] != user || old[metaAccountID] != k.caller.account {
		return ""
	}
	return old[metaKeyID]
}

// confirm asks a yes/no question of the login, no by default.
func (k keyMaker) confirm(question string) (bool, error) {
	if k.in.Picker != nil {
		return k.in.Picker.Confirm(question, false)
	}
	return k.io.Confirm(question, false)
}

func dateOrNever(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02")
}

// rotate deletes the access key polyctl created at the login before this
// one, now that the new key works and the login is stored. A key of another IAM user or account is
// left, with a note.
func (k keyMaker) rotate(ctx context.Context, user, newID string) {
	old := k.in.Existing
	oldID := old[metaKeyID]
	if old[metaKeyCreatedBy] != keyCreatedByConsole || oldID == "" || oldID == newID {
		return
	}
	oldUser := old[metaIAMUser]
	if oldUser != user || old[metaAccountID] != k.caller.account {
		fmt.Fprintf(k.io.Err, "note: the access key %s polyctl created earlier for IAM user %s (account %s) is kept: delete it in the IAM console when nothing uses it\n",
			oldID, oldUser, old[metaAccountID])
		return
	}
	_, err := k.iam.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: awssdk.String(user), AccessKeyId: awssdk.String(oldID)})
	switch {
	case err == nil:
		fmt.Fprintf(k.io.Err, "deleted the access key %s polyctl created at the earlier login\n", oldID)
	case noSuchEntity(err):
	default:
		warnf("the access key %s polyctl created at the earlier login could not be deleted (%v): delete it in the IAM console", oldID, err)
	}
}

var _ platform.Revoker = (*provider)(nil)
var _ platform.RevokeAsker = (*provider)(nil)

// CanRevoke reports whether the login holds an access key polyctl created,
// which removing the account may delete.
func (*provider) CanRevoke(p platform.Profile) bool {
	return p.Meta(metaMethod) == methodKeys && p.Meta(metaKeyCreatedBy) == keyCreatedByConsole && p.Meta(metaIAMUser) != "" &&
		p.Secret[secretAccessKeyID] != "" && p.Secret[secretSecretAccessKey] != ""
}

// RevokeWhat names the access key polyctl created.
func (*provider) RevokeWhat(p platform.Profile) string {
	return fmt.Sprintf("the access key %s polyctl created for IAM user %s", p.Secret[secretAccessKeyID], p.Meta(metaIAMUser))
}

// Revoke deletes the access key polyctl created, with the key itself. The
// IAM user stays.
func (*provider) Revoke(ctx context.Context, p platform.Profile) error {
	c := newIAM(keysConfig(regionOrDefault(p.Meta(metaRegion)), p.Secret[secretAccessKeyID], p.Secret[secretSecretAccessKey], ""))
	_, err := c.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: awssdk.String(p.Meta(metaIAMUser)), AccessKeyId: awssdk.String(p.Secret[secretAccessKeyID])})
	if err != nil && !noSuchEntity(err) {
		return fmt.Errorf("delete the access key (it needs iam:DeleteAccessKey): %w", mapErr(err))
	}
	return nil
}

var _ platform.LoginFlagger = (*provider)(nil)

// LoginFlags is --create-key.
func (*provider) LoginFlags() []platform.LoginFlag {
	return []platform.LoginFlag{{Name: createKeyFlag, Option: "method", Value: methodConsoleKey,
		Usage: "aws: sign in to the AWS console once, then create and use an access key (recommended)"}}
}
