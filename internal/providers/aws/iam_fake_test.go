package aws

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// fakeIAMUser is an IAM user of fakeIAM.
type fakeIAMUser struct {
	tags     map[string]string
	attached []string
	inline   map[string]string
	boundary string
	keys     []fakeIAMKey
}

type fakeIAMKey struct {
	id       string
	created  time.Time
	lastUsed time.Time
}

// fakeIAMRole is a role of fakeIAM.
type fakeIAMRole struct {
	attached []string
	inline   map[string]string // name: document, returned URL-encoded as IAM does ("+" left as it is)
	boundary string
}

// fakeIAM is IAM: users, roles, their policies and access keys. deny names
// the calls refused with AccessDenied; calls records every call, writes
// the calls that change something.
type fakeIAM struct {
	users map[string]*fakeIAMUser
	roles map[string]*fakeIAMRole
	deny  map[string]bool
	// createBoundary, when set, is the permissions boundary CreateUser
	// must be given (an iam:PermissionsBoundary condition).
	createBoundary string
	calls          []string
	writes         []string
	next           int
	// creds are the access key ids of the clients newIAM made.
	creds []string
}

func newFakeIAM() *fakeIAM {
	return &fakeIAM{users: map[string]*fakeIAMUser{}, roles: map[string]*fakeIAMRole{}, deny: map[string]bool{}}
}

// install makes newIAM return f for the test.
func (f *fakeIAM) install(t interface{ Cleanup(func()) }) {
	old := newIAM
	newIAM = func(cfg awssdk.Config) iamAPI {
		if c, err := cfg.Credentials.Retrieve(context.Background()); err == nil {
			f.creds = append(f.creds, c.AccessKeyID)
		}
		return f
	}
	t.Cleanup(func() { newIAM = old })
}

func (f *fakeIAM) call(name string, write bool) error {
	f.calls = append(f.calls, name)
	if f.deny[name] {
		return &fakeAPIError{"AccessDenied", "User is not authorized to perform: iam:" + name}
	}
	if write {
		f.writes = append(f.writes, name)
	}
	return nil
}

func noEntity(what string) error {
	return &fakeAPIError{"NoSuchEntity", what + " cannot be found."}
}

func (f *fakeIAM) user(name *string) (*fakeIAMUser, error) {
	u := f.users[awssdk.ToString(name)]
	if u == nil {
		return nil, noEntity("The user with name " + awssdk.ToString(name))
	}
	return u, nil
}

func (f *fakeIAM) role(name *string) (*fakeIAMRole, error) {
	r := f.roles[awssdk.ToString(name)]
	if r == nil {
		return nil, noEntity("The role with name " + awssdk.ToString(name))
	}
	return r, nil
}

func (f *fakeIAM) GetUser(_ context.Context, in *iam.GetUserInput, _ ...func(*iam.Options)) (*iam.GetUserOutput, error) {
	if err := f.call("GetUser", false); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	out := &iamtypes.User{UserName: in.UserName}
	if u.boundary != "" {
		out.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: awssdk.String(u.boundary)}
	}
	keys := make([]string, 0, len(u.tags))
	for k := range u.tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.Tags = append(out.Tags, iamtypes.Tag{Key: awssdk.String(k), Value: awssdk.String(u.tags[k])})
	}
	return &iam.GetUserOutput{User: out}, nil
}

func (f *fakeIAM) CreateUser(_ context.Context, in *iam.CreateUserInput, _ ...func(*iam.Options)) (*iam.CreateUserOutput, error) {
	if err := f.call("CreateUser", true); err != nil {
		return nil, err
	}
	name := awssdk.ToString(in.UserName)
	if f.createBoundary != "" && awssdk.ToString(in.PermissionsBoundary) != f.createBoundary {
		return nil, &fakeAPIError{"AccessDenied", "User is not authorized to perform: iam:CreateUser"}
	}
	if f.users[name] != nil {
		return nil, &fakeAPIError{"EntityAlreadyExists", "User with name " + name + " already exists."}
	}
	u := &fakeIAMUser{tags: map[string]string{}, inline: map[string]string{}, boundary: awssdk.ToString(in.PermissionsBoundary)}
	for _, t := range in.Tags {
		u.tags[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
	}
	f.users[name] = u
	return &iam.CreateUserOutput{User: &iamtypes.User{UserName: in.UserName}}, nil
}

func (f *fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	if err := f.call("GetRole", false); err != nil {
		return nil, err
	}
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	role := &iamtypes.Role{RoleName: in.RoleName}
	if r.boundary != "" {
		role.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: awssdk.String(r.boundary)}
	}
	return &iam.GetRoleOutput{Role: role}, nil
}

func (f *fakeIAM) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	if err := f.call("ListAttachedRolePolicies", false); err != nil {
		return nil, err
	}
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	// One policy per page, to go through the pages.
	i := 0
	if in.Marker != nil {
		fmt.Sscan(*in.Marker, &i)
	}
	out := &iam.ListAttachedRolePoliciesOutput{}
	if i < len(r.attached) {
		out.AttachedPolicies = []iamtypes.AttachedPolicy{{PolicyArn: awssdk.String(r.attached[i])}}
	}
	if i+1 < len(r.attached) {
		out.IsTruncated, out.Marker = true, awssdk.String(fmt.Sprint(i+1))
	}
	return out, nil
}

func (f *fakeIAM) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	if err := f.call("ListRolePolicies", false); err != nil {
		return nil, err
	}
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListRolePoliciesOutput{}
	for n := range r.inline {
		out.PolicyNames = append(out.PolicyNames, n)
	}
	sort.Strings(out.PolicyNames)
	return out, nil
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	if err := f.call("GetRolePolicy", false); err != nil {
		return nil, err
	}
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	doc, ok := r.inline[awssdk.ToString(in.PolicyName)]
	if !ok {
		return nil, noEntity("The role policy")
	}
	return &iam.GetRolePolicyOutput{PolicyName: in.PolicyName, PolicyDocument: awssdk.String(url.PathEscape(doc))}, nil
}

func (f *fakeIAM) AttachUserPolicy(_ context.Context, in *iam.AttachUserPolicyInput, _ ...func(*iam.Options)) (*iam.AttachUserPolicyOutput, error) {
	if err := f.call("AttachUserPolicy", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	p := awssdk.ToString(in.PolicyArn)
	for _, have := range u.attached {
		if have == p {
			return &iam.AttachUserPolicyOutput{}, nil
		}
	}
	if len(u.attached) >= 10 {
		return nil, &fakeAPIError{"LimitExceeded", "Cannot exceed quota for PoliciesPerUser: 10"}
	}
	u.attached = append(u.attached, p)
	return &iam.AttachUserPolicyOutput{}, nil
}

func (f *fakeIAM) PutUserPolicy(_ context.Context, in *iam.PutUserPolicyInput, _ ...func(*iam.Options)) (*iam.PutUserPolicyOutput, error) {
	if err := f.call("PutUserPolicy", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	size := 0
	for n, doc := range u.inline {
		if n != awssdk.ToString(in.PolicyName) {
			size += len(doc)
		}
	}
	if size+len(awssdk.ToString(in.PolicyDocument)) > 2048 {
		return nil, &fakeAPIError{"LimitExceeded", "Maximum policy size of 2048 bytes exceeded for user"}
	}
	u.inline[awssdk.ToString(in.PolicyName)] = awssdk.ToString(in.PolicyDocument)
	return &iam.PutUserPolicyOutput{}, nil
}

func (f *fakeIAM) PutUserPermissionsBoundary(_ context.Context, in *iam.PutUserPermissionsBoundaryInput, _ ...func(*iam.Options)) (*iam.PutUserPermissionsBoundaryOutput, error) {
	if err := f.call("PutUserPermissionsBoundary", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	u.boundary = awssdk.ToString(in.PermissionsBoundary)
	return &iam.PutUserPermissionsBoundaryOutput{}, nil
}

func (f *fakeIAM) ListAttachedUserPolicies(_ context.Context, in *iam.ListAttachedUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error) {
	if err := f.call("ListAttachedUserPolicies", false); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListAttachedUserPoliciesOutput{}
	for _, p := range u.attached {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: awssdk.String(p)})
	}
	return out, nil
}

func (f *fakeIAM) ListUserPolicies(_ context.Context, in *iam.ListUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error) {
	if err := f.call("ListUserPolicies", false); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListUserPoliciesOutput{}
	for n := range u.inline {
		out.PolicyNames = append(out.PolicyNames, n)
	}
	sort.Strings(out.PolicyNames)
	return out, nil
}

func (f *fakeIAM) DetachUserPolicy(_ context.Context, in *iam.DetachUserPolicyInput, _ ...func(*iam.Options)) (*iam.DetachUserPolicyOutput, error) {
	if err := f.call("DetachUserPolicy", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	i := slices.Index(u.attached, awssdk.ToString(in.PolicyArn))
	if i < 0 {
		return nil, noEntity("The policy")
	}
	u.attached = slices.Delete(u.attached, i, i+1)
	return &iam.DetachUserPolicyOutput{}, nil
}

func (f *fakeIAM) DeleteUserPolicy(_ context.Context, in *iam.DeleteUserPolicyInput, _ ...func(*iam.Options)) (*iam.DeleteUserPolicyOutput, error) {
	if err := f.call("DeleteUserPolicy", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	if _, ok := u.inline[awssdk.ToString(in.PolicyName)]; !ok {
		return nil, noEntity("The user policy")
	}
	delete(u.inline, awssdk.ToString(in.PolicyName))
	return &iam.DeleteUserPolicyOutput{}, nil
}

func (f *fakeIAM) DeleteUserPermissionsBoundary(_ context.Context, in *iam.DeleteUserPermissionsBoundaryInput, _ ...func(*iam.Options)) (*iam.DeleteUserPermissionsBoundaryOutput, error) {
	if err := f.call("DeleteUserPermissionsBoundary", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	u.boundary = ""
	return &iam.DeleteUserPermissionsBoundaryOutput{}, nil
}

func (f *fakeIAM) ListAccessKeys(_ context.Context, in *iam.ListAccessKeysInput, _ ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	if err := f.call("ListAccessKeys", false); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListAccessKeysOutput{}
	for _, k := range u.keys {
		out.AccessKeyMetadata = append(out.AccessKeyMetadata, iamtypes.AccessKeyMetadata{AccessKeyId: awssdk.String(k.id), CreateDate: awssdk.Time(k.created),
			UserName: in.UserName, Status: iamtypes.StatusTypeActive})
	}
	return out, nil
}

func (f *fakeIAM) GetAccessKeyLastUsed(_ context.Context, in *iam.GetAccessKeyLastUsedInput, _ ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error) {
	if err := f.call("GetAccessKeyLastUsed", false); err != nil {
		return nil, err
	}
	for _, u := range f.users {
		for _, k := range u.keys {
			if k.id == awssdk.ToString(in.AccessKeyId) {
				out := &iam.GetAccessKeyLastUsedOutput{AccessKeyLastUsed: &iamtypes.AccessKeyLastUsed{}}
				if !k.lastUsed.IsZero() {
					out.AccessKeyLastUsed.LastUsedDate = awssdk.Time(k.lastUsed)
				}
				return out, nil
			}
		}
	}
	return nil, noEntity("The access key")
}

func (f *fakeIAM) CreateAccessKey(_ context.Context, in *iam.CreateAccessKeyInput, _ ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error) {
	if err := f.call("CreateAccessKey", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	if len(u.keys) >= iamKeysMax {
		return nil, &fakeAPIError{"LimitExceeded", "Cannot exceed quota for AccessKeysPerUser: 2"}
	}
	f.next++
	id := fmt.Sprintf("AKIANEW%d", f.next)
	u.keys = append(u.keys, fakeIAMKey{id: id, created: time.Now()})
	return &iam.CreateAccessKeyOutput{AccessKey: &iamtypes.AccessKey{AccessKeyId: awssdk.String(id), SecretAccessKey: awssdk.String("secret-" + id), UserName: in.UserName}}, nil
}

func (f *fakeIAM) DeleteAccessKey(_ context.Context, in *iam.DeleteAccessKeyInput, _ ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	if err := f.call("DeleteAccessKey", true); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	for i, k := range u.keys {
		if k.id == awssdk.ToString(in.AccessKeyId) {
			u.keys = append(u.keys[:i], u.keys[i+1:]...)
			return &iam.DeleteAccessKeyOutput{}, nil
		}
	}
	return nil, noEntity("The Access Key with id " + awssdk.ToString(in.AccessKeyId))
}

// keyIDs are the access key ids of user name.
func (f *fakeIAM) keyIDs(name string) []string {
	var out []string
	if u := f.users[name]; u != nil {
		for _, k := range u.keys {
			out = append(out, k.id)
		}
	}
	return out
}
