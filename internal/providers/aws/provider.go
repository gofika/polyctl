// Package aws implements the Amazon Web Services provider: IAM Identity
// Center (SSO), access-key and shared-profile authentication, Route 53
// hosted zones and records, Route 53 Domains, EC2 instances, Elastic Load
// Balancing v2, EBS volumes and snapshots, AWS Certificate Manager
// certificates and RDS instances.
//
// Profile metadata keys (stored in plaintext in config.yaml, never sensitive):
//
//	method       "sso" | "keys" | "profile"
//	region       default region for regional API calls; only written when
//	             given explicitly for method=profile, whose region otherwise
//	             comes from ~/.aws/config (default us-east-1)
//	start_url    (sso) IAM Identity Center start URL
//	sso_region   (sso) region of the Identity Center instance
//	account_id   (sso) selected AWS account id
//	role_name    (sso) selected permission set / role name
//	aws_profile  (profile) the home profile: the profile of the shared
//	             files the login checked the credentials with, which
//	             opens the client. It is no default: a new resource goes
//	             to the account --account names, else the only enabled
//	             one, else the one picked on a terminal
//
// Secret keys (stored in the credential store):
//
//	sso:      client_id, client_secret, access_token, refresh_token (optional),
//	          token_expires_at (RFC3339)
//	keys:     access_key_id, secret_access_key, session_token (optional)
//	profile:  none (credentials are resolved from the shared AWS files)
package aws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func init() { platform.Register(&provider{}) }

const (
	methodSSO     = "sso"
	methodKeys    = "keys"
	methodProfile = "profile"

	defaultRegion = "us-east-1"

	metaMethod     = "method"
	metaRegion     = "region"
	metaStartURL   = "start_url"
	metaSSORegion  = "sso_region"
	metaAccountID  = "account_id"
	metaRoleName   = "role_name"
	metaAWSProfile = "aws_profile"

	secretClientID        = "client_id"
	secretClientSecret    = "client_secret"
	secretAccessToken     = "access_token"
	secretRefreshToken    = "refresh_token"
	secretTokenExpiresAt  = "token_expires_at"
	secretAccessKeyID     = "access_key_id"
	secretSecretAccessKey = "secret_access_key"
	secretSessionToken    = "session_token"
)

type provider struct{}

func (*provider) ID() platform.ID     { return platform.AWS }
func (*provider) DisplayName() string { return "Amazon Web Services" }
func (*provider) LoginSummary() string {
	return "IAM Identity Center, access keys or an ~/.aws/config profile"
}

func (*provider) LoginHelp() string {
	return `Methods:
  sso      IAM Identity Center: you approve a code in the browser.
  keys     An access key id and secret, with an optional session token.
  profile  The profiles of ~/.aws/config: every account they reach.

Options (--set key=value):
  method=sso|keys|profile  how to log in
  region=<region>          default region (default ` + defaultRegion + `)
  start_url=<url>          sso: the start URL of IAM Identity Center
  sso_region=<region>      sso: the region of IAM Identity Center
  account_id=<id>          sso: the AWS account
  role_name=<name>         sso: the role in that account
  access_key_id=<id>       keys: the access key id
  secret_access_key=-      keys: read the secret access key from stdin
  session_token=-          keys: read the session token from stdin
  aws_profile=<name>       profile: the profile that checks the credentials
  disabled_accounts=<ids>  profile: account ids left out, comma-separated

On a terminal:
  The login asks how to log in, listing every method and what it covers:
  sso is preselected at a first login, the method of the account at a
  later one. --set method, or an option only one method takes, answers
  the question. Then it asks what the method needs.

In scripts:
  - A first login needs --set method=<method>.
  - sso needs start_url. It prints a URL and a code, then waits until
    you approve the code in a browser.
  - sso needs account_id and role_name when the login reaches several
    accounts or roles.
  - keys needs access_key_id and secret_access_key.

Environment:
  ` + envAccessKeyID + `, ` + envSecretAccessKey + `, ` + envSessionToken + `
      used for method=keys when --set gives no key; on a terminal you are
      asked before they are used`
}

// LoginExample is the Example of `auth login aws --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: choose the method and answer the questions
  polyctl auth login aws

  # IAM Identity Center over SSH: print the URL, open no browser
  polyctl auth login aws --set method=sso --no-browser

  # in a script: access keys, the secret on stdin
  echo "$SECRET" | polyctl auth login aws --set method=keys \
    --set access_key_id=AKIA... --set secret_access_key=-`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{"method", metaRegion, metaStartURL, metaSSORegion, metaAccountID, metaRoleName, metaAWSProfile, metaDisabledAccounts, secretAccessKeyID, secretSecretAccessKey, secretSessionToken}
}

// RecordTypes are the record types Route 53 can write: the types of its
// record sets but SOA. DNSKEY is published by Route 53 DNSSEC signing, and
// an alias is a record set with an alias target, not a type.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SPF", "SRV", "CAA", "PTR", "NAPTR", "HTTPS", "SVCB", "TLSA", "SSHFP", "DS"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the id of the AWS account that holds a hosted zone or a
// registered domain: the parent of the row, which a sync sets from sts
// GetCallerIdentity, else the account of an SSO login.
func (*provider) OwnerAccount(meta map[string]string, _ platform.ResourceType, _, parentID string, _ []byte) string {
	if parentID != "" {
		return parentID
	}
	return meta[metaAccountID]
}

var _ platform.CoverageChanger = (*provider)(nil)

// CoverageChange tells, after a re-login, the accounts newly disabled (the
// trees of their rows) and whether what the login covers changed: its
// method, its home profile or its disabled accounts.
func (*provider) CoverageChange(before, after map[string]string) (dropped []string, changed bool) {
	if after[metaMethod] != methodProfile {
		return nil, before[metaMethod] != after[metaMethod]
	}
	was, is := disabledAccounts(before), disabledAccounts(after)
	for _, a := range is {
		if !slices.Contains(was, a) {
			dropped = append(dropped, a)
		}
	}
	changed = len(dropped) > 0 || len(was) != len(is) || before[metaMethod] != after[metaMethod] ||
		strings.TrimSpace(before[metaAWSProfile]) != strings.TrimSpace(after[metaAWSProfile])
	return dropped, changed
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResZone, platform.ResDNSRecord, platform.ResDomain, platform.ResInstance, platform.ResKeyPair, platform.ResSecurityGroup,
		platform.ResLoadBalancer, platform.ResEIP, platform.ResDBInstance, platform.ResCertificate, platform.ResVolume}
}

// Environment variables read by the keys method, the names the AWS SDKs and
// CLI use.
const (
	envAccessKeyID     = "AWS_ACCESS_KEY_ID"
	envSecretAccessKey = "AWS_SECRET_ACCESS_KEY"
	envSessionToken    = "AWS_SESSION_TOKEN"
)

// Login runs one of the authentication flows. The interactive flow asks for
// what --set did not give. The non-interactive flow (in.Interactive false)
// asks nothing: a missing value or an open choice is a usage error naming
// the --set key.
//
// On a terminal the method is asked for before Login (LoginMethods). When
// nothing was asked, the interactive flow takes the method the options
// leave, else the stored one, else sso, the answer the question
// preselects. The non-interactive flow takes --set method, else the stored
// method.
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	io := in.IO(ctx)
	method := in.Opt("method", "")
	if method == "" && in.Interactive {
		method = impliedMethod(in.Options)
	}
	if method == "" && in.Existing != nil {
		method = in.Existing[metaMethod]
	}
	if method == "" && !in.Interactive {
		return nil, app.UsageErrf("aws login needs a method: pass --set method=sso, --set method=keys or --set method=profile")
	}
	if method == "" {
		method = methodSSO
	}
	region := in.Opt(metaRegion, existingOr(in.Existing, metaRegion, defaultRegion))
	switch strings.ToLower(method) {
	case methodSSO:
		return loginSSO(ctx, in, io, region)
	case methodKeys:
		return loginKeys(ctx, in, io, region)
	case methodProfile:
		return loginProfile(ctx, in, io, region)
	}
	return nil, fmt.Errorf("unknown login method %q (expected sso, keys or profile)", method)
}

var _ platform.LoginMethodChooser = (*provider)(nil)

// LoginMethods are the ways to log in, asked for on a terminal: sso is
// preselected at a first login, and an account that is logged in again has
// its method preselected. Every method is listed whatever the machine
// holds, each with what one login of it covers: a profile chosen without a
// profile in the shared files says so then (homeCandidates). Nothing is
// asked when --set method decides, or when the options give values that
// only one method takes.
func (*provider) LoginMethods(existing, given map[string]string) (key string, opts []prompt.Option, def string) {
	if strings.TrimSpace(given["method"]) != "" || impliedMethod(given) != "" {
		return "", nil, ""
	}
	def = methodSSO
	switch m := strings.ToLower(strings.TrimSpace(existing[metaMethod])); m {
	case methodSSO, methodKeys, methodProfile:
		def = m
	}
	return metaMethod, []prompt.Option{
		{Label: prompt.Cells("Log in with IAM Identity Center in the browser", "one account"), Value: methodSSO},
		{Label: prompt.Cells("Enter an access key", "one account"), Value: methodKeys},
		{Label: prompt.Cells("Use a profile of ~/.aws/config", "every account the ~/.aws profiles reach"), Value: methodProfile},
	}, def
}

// methodOptions are the --set keys that only one method takes.
var methodOptions = map[string]string{
	metaStartURL:          methodSSO,
	metaSSORegion:         methodSSO,
	metaAccountID:         methodSSO,
	metaRoleName:          methodSSO,
	secretAccessKeyID:     methodKeys,
	secretSecretAccessKey: methodKeys,
	secretSessionToken:    methodKeys,
	metaAWSProfile:        methodProfile,
	metaDisabledAccounts:  methodProfile,
}

// impliedMethod is the method that the options leave: the one method that
// takes the values given. It is empty when they give no such value, or
// values of several methods. An option given empty is no value.
func impliedMethod(given map[string]string) string {
	method := ""
	for k, v := range given {
		m := methodOptions[k]
		if m == "" || strings.TrimSpace(v) == "" {
			continue
		}
		if method != "" && method != m {
			return ""
		}
		method = m
	}
	return method
}

func existingOr(m map[string]string, key, def string) string {
	if v, ok := m[key]; ok && v != "" {
		return v
	}
	return def
}

func loginKeys(ctx context.Context, in platform.LoginInput, io *prompt.IO, region string) (*platform.LoginResult, error) {
	// --set first; then the environment, as a whole and only when --set gave
	// none of the pair, so that halves of two key pairs are never mixed.
	keyID := strings.TrimSpace(in.Opt(secretAccessKeyID, ""))
	secret := strings.TrimSpace(in.Opt(secretSecretAccessKey, ""))
	session := strings.TrimSpace(in.Opt(secretSessionToken, ""))
	_, sessionSet := in.Options[secretSessionToken]
	// verified is the identity of the environment's key, when the person
	// chose it after seeing it.
	var verified *platform.Identity
	if keyID == "" && secret == "" {
		envID, envSecret := strings.TrimSpace(os.Getenv(envAccessKeyID)), strings.TrimSpace(os.Getenv(envSecretAccessKey))
		if envID != "" && envSecret != "" {
			envSession := session
			if !sessionSet {
				envSession = strings.TrimSpace(os.Getenv(envSessionToken))
			}
			var envIdentity *platform.Identity
			v, err := app.AskEnvCredentials(in, io, app.EnvCredentials{
				What: "access key",
				Vars: []string{envAccessKeyID, envSecretAccessKey},
				// The access key id is no secret: it names the key.
				Identify: func() (string, error) {
					id, err := verifyLogin(ctx, keysConfig(region, envID, envSecret, envSession))
					if err != nil {
						return envID, err
					}
					envIdentity = id
					if id.Account == "" {
						return envID, nil
					}
					return envID + ", account " + id.Account, nil
				},
			}, []prompt.Option{{Label: "Enter another access key", Value: methodKeys}}, "")
			if err != nil {
				return nil, err
			}
			if v == app.UseEnvCredentials {
				keyID, secret, verified = envID, envSecret, envIdentity
				session, sessionSet = envSession, true
			}
		}
	}
	if keyID == "" || secret == "" {
		if !in.Interactive {
			var missing []string
			if keyID == "" {
				missing = append(missing, "--set access_key_id=<id>")
			}
			if secret == "" {
				missing = append(missing, "--set secret_access_key=- (the secret on stdin)")
			}
			return nil, app.UsageErrf("aws login with method=keys needs an access key: pass %s, or set %s and %s (and %s for temporary credentials)",
				strings.Join(missing, " and "), envAccessKeyID, envSecretAccessKey, envSessionToken)
		}
		fmt.Fprintln(io.Err, "Create an access key in the IAM console: https://console.aws.amazon.com/iam/home#/security_credentials")
		var err error
		if keyID == "" {
			if keyID, err = io.Required("Access key id"); err != nil {
				return nil, err
			}
		}
		if secret == "" {
			if secret, err = io.RequiredSecret("Secret access key"); err != nil {
				return nil, err
			}
		}
		// The optional token is asked for only along with the key itself,
		// and never in the non-interactive flow.
		if !sessionSet {
			if session, err = io.Secret("Session token (optional, for temporary credentials)"); err != nil {
				return nil, err
			}
		}
	}
	id := verified
	if id == nil {
		var err error
		if id, err = verifyLogin(ctx, keysConfig(region, keyID, secret, session)); err != nil {
			return nil, err
		}
	}
	sec := map[string]string{secretAccessKeyID: keyID, secretSecretAccessKey: secret}
	if session != "" {
		sec[secretSessionToken] = session
	}
	return &platform.LoginResult{
		Secret:   sec,
		Metadata: map[string]string{metaMethod: methodKeys, metaRegion: region},
		Label:    identityLabel(id),
	}, nil
}

// keysConfig is the configuration of a static access key.
func keysConfig(region, keyID, secret, session string) awssdk.Config {
	return awssdk.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider(keyID, secret, session)}
}

func loginProfile(ctx context.Context, in platform.LoginInput, io *prompt.IO, region string) (*platform.LoginResult, error) {
	// The region of the shared profile wins unless --set region was given;
	// the metadata records only an explicit choice.
	_, regionSet := in.Options[metaRegion]
	// The login checks the credentials with one profile, its home profile,
	// which opens its client: the one --set aws_profile names, else the
	// first that works of the one an earlier login stored, "default" and
	// the others by name. Nothing is asked: no profile is a default.
	var (
		name string
		id   *platform.Identity
	)
	if v, set := in.Options[metaAWSProfile]; set && strings.TrimSpace(v) != "" {
		name = strings.TrimSpace(v)
		cfg, err := loadSharedConfig(ctx, name, region, regionSet)
		if err != nil {
			return nil, err
		}
		if id, err = verifyLogin(ctx, cfg); err != nil {
			return nil, err
		}
	} else {
		names, err := homeCandidates(strings.TrimSpace(in.Existing[metaAWSProfile]))
		if err != nil {
			return nil, err
		}
		var first error
		for _, n := range names {
			cfg, err := loadSharedConfig(ctx, n, region, regionSet)
			if err == nil {
				id, err = verifyLogin(ctx, cfg)
			}
			if err == nil {
				name = n
				break
			}
			if first == nil {
				first = fmt.Errorf("AWS profile %s: %w", n, err)
			}
		}
		if name == "" {
			return nil, first
		}
	}
	meta := map[string]string{metaMethod: methodProfile, metaAWSProfile: name}
	if regionSet {
		meta[metaRegion] = region
	}
	// The disabled accounts of a re-login stay, unless --set replaces them.
	profiles := len(sharedProfiles())
	ids := splitAccounts(existingOr(in.Existing, metaDisabledAccounts, ""))
	if v, set := in.Options[metaDisabledAccounts]; set {
		ids = splitAccounts(v)
		for _, a := range ids {
			if !isAccountID(a) {
				return nil, app.UsageErrf("--set disabled_accounts: %q is not an AWS account id (12 digits)", a)
			}
		}
		if slices.Contains(ids, id.Account) && !reachesEnabled(ctx, name, region, regionSet, ids) {
			return nil, app.UsageErrf("--set disabled_accounts disables every account the AWS profiles reach: a login needs one enabled")
		}
	}
	if len(ids) > 0 {
		sort.Strings(ids)
		meta[metaDisabledAccounts] = strings.Join(ids, ",")
	}
	// The login works on every account the profiles of the shared files
	// reach: which ones is asked of AWS at first use, not here.
	if profiles > 1 {
		note := fmt.Sprintf("this login works on every AWS account the %d profiles of the shared AWS files reach", profiles)
		if len(ids) > 0 {
			note += "; disabled: " + strings.Join(ids, ", ")
		}
		fmt.Fprintln(io.Err, note+" (polyctl aws account list shows them)")
	}
	return &platform.LoginResult{
		Secret:   map[string]string{},
		Metadata: meta,
		Label:    identityLabel(id),
	}, nil
}

// reachesEnabled reports whether a profile of the shared files other than
// home reaches an account that is not in disabled. The profiles whose
// credentials do not work are passed over.
func reachesEnabled(ctx context.Context, home, region string, regionSet bool, disabled []string) bool {
	for _, p := range sharedProfiles() {
		if p.name == home {
			continue
		}
		cfg, err := loadSharedConfig(ctx, p.name, region, regionSet)
		if err != nil {
			continue
		}
		if id, err := verifyLogin(ctx, cfg); err == nil && id.Account != "" && !slices.Contains(disabled, id.Account) {
			return true
		}
	}
	return false
}

// loadSharedConfig loads the named profile from the shared AWS files. The
// region is forced to region only when override is set; otherwise the
// profile's own region is used, falling back to defaultRegion when the
// profile has none.
func loadSharedConfig(ctx context.Context, name, region string, override bool) (awssdk.Config, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithSharedConfigProfile(name)}
	if override && region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return awssdk.Config{}, fmt.Errorf("load AWS profile %q: %w", name, err)
	}
	if cfg.Region == "" {
		cfg.Region = defaultRegion
	}
	return cfg, nil
}

// verifyLogin checks the credentials a login flow ended up with. Tests
// replace it: the flows themselves need no network up to this point.
var verifyLogin = verifyIdentity

// verifyIdentity calls sts GetCallerIdentity with cfg.
func verifyIdentity(ctx context.Context, cfg awssdk.Config) (*platform.Identity, error) {
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("verify credentials: %w", mapErr(err))
	}
	return identityFromCaller(awssdk.ToString(out.Account), awssdk.ToString(out.Arn), awssdk.ToString(out.UserId)), nil
}

func identityFromCaller(account, arn, userID string) *platform.Identity {
	id := &platform.Identity{Account: account, User: arn}
	if userID != "" {
		id.Extra = map[string]string{"user_id": userID}
	}
	return id
}

func identityLabel(id *platform.Identity) string {
	if id.User != "" {
		return id.User
	}
	return id.Account
}

// Open creates an authenticated client for the profile.
func (p *provider) Open(ctx context.Context, prof platform.Profile) (platform.Client, error) {
	region := prof.Meta(metaRegion)
	var cfg awssdk.Config
	switch prof.Meta(metaMethod) {
	case methodKeys:
		region = regionOrDefault(region)
		keyID, secret := prof.Secret[secretAccessKeyID], prof.Secret[secretSecretAccessKey]
		if keyID == "" || secret == "" {
			return nil, fmt.Errorf("%w: stored access keys are incomplete; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, prof.Name)
		}
		cfg = awssdk.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider(keyID, secret, prof.Secret[secretSessionToken])}
	case methodProfile:
		name := prof.Meta(metaAWSProfile)
		if name == "" {
			name = "default"
		}
		var err error
		// Without an explicit region in the metadata the profile's own
		// region (from ~/.aws/config) applies, like the aws CLI.
		cfg, err = loadSharedConfig(ctx, name, region, region != "")
		if err != nil {
			return nil, err
		}
		// The login covers every account the profiles of the shared files
		// reach; the client returned works in the account of the home
		// profile.
		c := newClient(cfg, cfg.Region)
		c.awsProfile = name
		c.cov = &coverage{profile: prof.Name, src: profileSource{region: region, override: region != ""}, def: name,
			disabled: disabledAccounts(prof.Metadata), region: region, defClient: c}
		return c, nil
	case methodSSO:
		region = regionOrDefault(region)
		creds, err := ssoRoleCredentials(ctx, prof)
		if err != nil {
			return nil, err
		}
		cfg = awssdk.Config{Region: region, Credentials: creds}
	default:
		return nil, fmt.Errorf("%w: profile %q has no AWS login method recorded; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, prof.Name, prof.Name)
	}
	c := newClient(cfg, region)
	// One account: the one of the credentials.
	c.cov = &coverage{profile: prof.Name, src: singleSource{r: reach{account: prof.Meta(metaAccountID)}}, defClient: c}
	if prof.Meta(metaMethod) == methodSSO {
		c.account = prof.Meta(metaAccountID)
	}
	return c, nil
}

var _ platform.MemoAware = (*client)(nil)

// SetMemo hands the client the memo of its login, where a profile login
// remembers which account each profile reaches.
func (c *client) SetMemo(m platform.Memo) {
	if c.cov != nil {
		c.cov.memo = m
	}
}

func regionOrDefault(region string) string {
	if region == "" {
		return defaultRegion
	}
	return region
}

// ssoRoleAPI and ssoTokenAPI are the Identity Center calls the SSO
// credentials need; tests replace the clients.
type ssoRoleAPI interface {
	GetRoleCredentials(ctx context.Context, in *sso.GetRoleCredentialsInput, opts ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error)
}

type ssoTokenAPI interface {
	CreateToken(ctx context.Context, in *ssooidc.CreateTokenInput, opts ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error)
}

var (
	newSSORoleClient  = func(cfg awssdk.Config) ssoRoleAPI { return sso.NewFromConfig(cfg) }
	newSSOTokenClient = func(cfg awssdk.Config) ssoTokenAPI { return ssooidc.NewFromConfig(cfg) }
)

// ssoCredentialsExpiryWindow is how long before they expire role
// credentials are exchanged again.
const ssoCredentialsExpiryWindow = 5 * time.Minute

// ssoRoleCredentials returns the role credentials of the stored Identity
// Center session as a provider that exchanges the access token again once
// they are about to expire, so a long wait outlives the role session. When
// the access token has expired and a refresh token is present, a fresh
// token is obtained and persisted through Profile.UpdateSecret when
// available; the user must run `polyctl auth login` again once the refresh
// token itself expires. The first credentials are fetched here, so a
// broken session fails before any API call.
func ssoRoleCredentials(ctx context.Context, prof platform.Profile) (awssdk.CredentialsProvider, error) {
	ssoRegion := prof.Meta(metaSSORegion)
	if ssoRegion == "" {
		ssoRegion = defaultRegion
	}
	accountID, roleName := prof.Meta(metaAccountID), prof.Meta(metaRoleName)
	if prof.Secret[secretAccessToken] == "" || accountID == "" || roleName == "" {
		return nil, fmt.Errorf("%w: SSO session is incomplete; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, prof.Name)
	}
	secret := make(map[string]string, len(prof.Secret))
	for k, v := range prof.Secret {
		secret[k] = v
	}
	sess := &ssoSession{prof: prof, secret: secret, accountID: accountID, roleName: roleName,
		anon: awssdk.Config{Region: ssoRegion, Credentials: awssdk.AnonymousCredentials{}}}
	cache := awssdk.NewCredentialsCache(awssdk.CredentialsProviderFunc(sess.retrieve), func(o *awssdk.CredentialsCacheOptions) {
		o.ExpiryWindow = ssoCredentialsExpiryWindow
	})
	if _, err := cache.Retrieve(ctx); err != nil {
		// The cache puts "failed to refresh cached credentials" in front
		// of the error of retrieve, which says what failed on its own.
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return nil, err
	}
	return cache, nil
}

// ssoSession is the Identity Center session behind SSO role credentials.
// The credentials cache calls retrieve one at a time.
type ssoSession struct {
	prof                platform.Profile
	secret              map[string]string
	accountID, roleName string
	anon                awssdk.Config
}

// retrieve exchanges the access token (refreshed first when it has
// expired) for role credentials that expire when the role session does.
func (s *ssoSession) retrieve(ctx context.Context) (awssdk.Credentials, error) {
	name := s.prof.Name
	token := s.secret[secretAccessToken]
	expired := false
	if exp := s.secret[secretTokenExpiresAt]; exp != "" {
		if t, err := time.Parse(time.RFC3339, exp); err == nil && time.Now().After(t.Add(-time.Minute)) {
			expired = true
		}
	}
	if expired {
		rt, cid, csec := s.secret[secretRefreshToken], s.secret[secretClientID], s.secret[secretClientSecret]
		if rt == "" || cid == "" || csec == "" {
			return awssdk.Credentials{}, fmt.Errorf("%w: the SSO session has expired; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, name)
		}
		out, err := newSSOTokenClient(s.anon).CreateToken(ctx, &ssooidc.CreateTokenInput{
			ClientId:     awssdk.String(cid),
			ClientSecret: awssdk.String(csec),
			GrantType:    awssdk.String("refresh_token"),
			RefreshToken: awssdk.String(rt),
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return awssdk.Credentials{}, err
			}
			// An answer of Identity Center means the session is over:
			// its code is enough, the request id and the HTTP status of
			// the SDK text say nothing more. Anything else (no network,
			// an outage) says nothing about the session.
			var ae apiError
			if errors.As(err, &ae) {
				return awssdk.Credentials{}, fmt.Errorf("%w: the SSO session has expired (%s); run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, ae.ErrorCode(), name)
			}
			return awssdk.Credentials{}, fmt.Errorf("refresh the SSO session: %w", err)
		}
		token = awssdk.ToString(out.AccessToken)
		s.secret[secretAccessToken] = token
		if out.RefreshToken != nil && *out.RefreshToken != "" {
			s.secret[secretRefreshToken] = *out.RefreshToken
		}
		s.secret[secretTokenExpiresAt] = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)
		if s.prof.UpdateSecret != nil {
			saved := make(map[string]string, len(s.secret))
			for k, v := range s.secret {
				saved[k] = v
			}
			_ = s.prof.UpdateSecret(saved) // best effort: a failure only means re-login sooner
		}
	}
	out, err := newSSORoleClient(s.anon).GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: awssdk.String(token),
		AccountId:   awssdk.String(s.accountID),
		RoleName:    awssdk.String(s.roleName),
	})
	if err != nil {
		err = mapErr(err)
		if errors.Is(err, platform.ErrUnauthorized) {
			return awssdk.Credentials{}, fmt.Errorf("%w; run `polyctl auth login aws --profile %s`", err, name)
		}
		return awssdk.Credentials{}, fmt.Errorf("get SSO role credentials: %w", err)
	}
	rc := out.RoleCredentials
	if rc == nil || rc.AccessKeyId == nil {
		return awssdk.Credentials{}, fmt.Errorf("%w: Identity Center returned no role credentials", platform.ErrUnauthorized)
	}
	creds := awssdk.Credentials{AccessKeyID: awssdk.ToString(rc.AccessKeyId), SecretAccessKey: awssdk.ToString(rc.SecretAccessKey),
		SessionToken: awssdk.ToString(rc.SessionToken), Source: "polyctl SSO"}
	if rc.Expiration > 0 {
		creds.CanExpire, creds.Expires = true, time.UnixMilli(rc.Expiration)
	}
	return creds, nil
}
