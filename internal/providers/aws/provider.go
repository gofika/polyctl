// Package aws implements the Amazon Web Services provider: console
// (`aws login`), console then a created access key (--create-key),
// access-key and shared-profile authentication, Route 53
// hosted zones and records, Route 53 Domains, EC2 instances, Elastic Load
// Balancing v2, EBS volumes and snapshots, AWS Certificate Manager
// certificates, RDS instances and CloudFront distributions.
//
// Profile metadata keys (stored in plaintext in config.yaml, never sensitive):
//
//	method        "console" | "keys" | "profile"
//	region        default region for regional API calls; only written when
//	              given explicitly for method=profile, whose region otherwise
//	              comes from ~/.aws/config (default us-east-1)
//	signin_region (console) region of AWS Sign-In the login was made in,
//	              where its refresh token is renewed
//	account_id    (console, and keys polyctl created) the AWS account of
//	              the login
//	access_key_id, iam_user, key_created_by=console
//	              (keys polyctl created with --create-key) the key, its IAM
//	              user, and that polyctl created it from a console sign-in
//	aws_profile  (profile) the home profile: the profile of the shared
//	             files the login checked the credentials with, which
//	             opens the client. It is no default: a new resource goes
//	             to the account --account names, else the only enabled
//	             one, else the one picked on a terminal
//
// Secret keys (stored in the credential store):
//
//	console:  access_key_id, secret_access_key, session_token, expires_at
//	          (RFC3339), refresh_token, client_id, dpop_key (PEM)
//	keys:     access_key_id, secret_access_key, session_token (optional)
//	profile:  none (credentials are resolved from the shared AWS files)
package aws

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func init() { platform.Register(&provider{}) }

const (
	methodConsole = "console"
	methodKeys    = "keys"
	methodProfile = "profile"
	// methodSSO is the IAM Identity Center login of releases before the
	// console login replaced it: a stored one has to log in again.
	methodSSO = "sso"

	defaultRegion = "us-east-1"

	metaMethod       = "method"
	metaRegion       = "region"
	metaSigninRegion = "signin_region"
	metaAccountID    = "account_id"
	metaAWSProfile   = "aws_profile"

	secretAccessKeyID     = "access_key_id"
	secretSecretAccessKey = "secret_access_key"
	secretSessionToken    = "session_token"
)

type provider struct{}

func (*provider) ID() platform.ID     { return platform.AWS }
func (*provider) DisplayName() string { return "Amazon Web Services" }
func (*provider) LoginSummary() string {
	return "the AWS console (recommended: --create-key), keys or profile"
}

func (*provider) LoginHelp() string {
	return `Methods:
  console  Sign in to the AWS Management Console in the browser, as
           ` + "`aws login`" + ` does; it ends with the sign-in session (12 h).
  console with --create-key (recommended): sign in once, then polyctl
           creates an IAM access key that does not expire and uses it.
  keys     An access key id and secret, with an optional session token.
  profile  The profiles of ~/.aws/config: every account they reach.

Options (--set key=value):
  method=<method>          console, keys or profile: how to log in
  region=<region>          default region (default ` + defaultRegion + `, or the
                           home region of the account for console)
  access_key_id=<id>       keys: the access key id
  secret_access_key=-      keys: read the secret access key from stdin
  session_token=-          keys: read the session token from stdin
  aws_profile=<name>       profile: the profile that checks the credentials
  disabled_accounts=<ids>  profile: account ids left out, comma-separated

On a terminal:
  The login lists every way to log in and what it covers: --create-key
  is preselected at a first login, the way of the account at a later one.
  --set method, --create-key or an option only one method takes answers
  the question. console opens the browser and takes the sign-in back on
  127.0.0.1; with --no-browser it prints the URL to open on any device
  and asks for the authorization code the browser shows (over SSH).

In scripts:
  - A first login needs --set method=<method>, --create-key or a key.
  - console and --create-key print the URL and wait up to 10 minutes
    for the sign-in in a browser on this machine.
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

  # sign in to the AWS console once, then log in with an access key
  polyctl auth login aws --create-key

  # the AWS console over SSH: open the URL on any device, paste the code
  polyctl auth login aws --create-key --no-browser

  # in a script: access keys, the secret on stdin
  echo "$SECRET" | polyctl auth login aws --set method=keys \
    --set access_key_id=AKIA... --set secret_access_key=-`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{"method", metaRegion, metaAWSProfile, metaDisabledAccounts, secretAccessKeyID, secretSecretAccessKey, secretSessionToken}
}

// RecordTypes are the record types Route 53 can write: the types of its
// record sets but SOA. DNSKEY is published by Route 53 DNSSEC signing, and
// an alias is a record set with an alias target, not a type.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SPF", "SRV", "CAA", "PTR", "NAPTR", "HTTPS", "SVCB", "TLSA", "SSHFP", "DS"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the id of the AWS account that holds a resource: the
// parent of the row names it, which a sync sets from sts GetCallerIdentity, else the account of a login that reaches one (console,
// keys).
func (*provider) OwnerAccount(meta map[string]string, _ platform.ResourceType, _, parentID string, _ []byte) platform.Owner {
	if account, _ := locationOf(parentID); account != "" || meta[metaMethod] == methodProfile {
		return platform.Owner{ID: account}
	}
	return platform.Owner{ID: meta[metaAccountID]}
}

var _ platform.LoginHolder = (*provider)(nil)

// LoginHolder is the account of a login that reaches one.
func (p *provider) LoginHolder(meta map[string]string) (kind, name string) {
	return "account", p.OwnerAccount(meta, "", "", "", nil).ID
}

var _ app.AccountNamer = (*provider)(nil)

// AccountNames gives the profile of the AWS files used for an account id, as
// the login last found it. It names a profile, not the account, so the id is
// always said with it.
func (*provider) AccountNames(ctx context.Context, rt *app.Runtime, profile string) func(id string) (name string, showID bool) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return func(string) (string, bool) { return "", true }
	}
	return func(id string) (string, bool) { return l.ProfileOf(id), true }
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
		platform.ResLoadBalancer, platform.ResEIP, platform.ResDBInstance, platform.ResCertificate, platform.ResVolume,
		platform.ResDistribution}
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
// nothing was asked, both flows take the method the options leave, else the
// stored one. Without either, the interactive flow takes the console sign-in
// with a key (--create-key), the answer the question preselects, and a
// script has to name a method. A stored IAM Identity Center login (sso,
// removed) is no method.
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	io := in.IO(ctx)
	method := in.Opt("method", "")
	if method == "" {
		method = impliedMethod(in.Options)
	}
	if method == "" && in.Existing != nil && !strings.EqualFold(in.Existing[metaMethod], methodSSO) {
		method = storedMethod(in.Existing)
	}
	if method == "" && !in.Interactive {
		return nil, app.UsageErrf("aws login needs a method: pass --create-key (recommended), --set method=console, --set method=keys or --set method=profile")
	}
	if method == "" {
		method = methodConsoleKey
	}
	region := in.Opt(metaRegion, existingOr(in.Existing, metaRegion, defaultRegion))
	switch strings.ToLower(method) {
	case methodConsole:
		return loginConsole(ctx, in, io, region)
	case methodConsoleKey:
		return loginConsoleKey(ctx, in, io, region)
	case methodSSO:
		return nil, app.UsageErrf("the IAM Identity Center login (method=sso) was replaced by the AWS console login: pass --set method=console, or method=profile for a profile of ~/.aws/config made with `aws configure sso`")
	case methodKeys, "access_key": // what the Alibaba Cloud login calls it
		return loginKeys(ctx, in, io, region)
	case methodProfile, metaAWSProfile:
		return loginProfile(ctx, in, io, region)
	}
	return nil, app.UsageErrf("unknown login method %q (expected console, keys or profile, or --create-key)", method)
}

var _ platform.LoginMethodChooser = (*provider)(nil)

// LoginMethods are the ways to log in, asked for on a terminal: the
// console sign-in that creates an access key (--create-key) is preselected
// at a first login, and an account that is logged in again has its way
// preselected. Every method is listed whatever the machine
// holds, each with what one login of it covers: a profile chosen without a
// profile in the shared files says so then (homeCandidates). Nothing is
// asked when --set method decides, or when the options give values that
// only one method takes.
func (*provider) LoginMethods(existing, given map[string]string) (key string, opts []prompt.Option, def string) {
	if strings.TrimSpace(given["method"]) != "" || impliedMethod(given) != "" {
		return "", nil, ""
	}
	def = methodConsoleKey
	switch m := storedMethod(existing); m {
	case methodConsole, methodConsoleKey, methodKeys, methodProfile:
		def = m
	}
	return metaMethod, []prompt.Option{
		{Label: prompt.Cells("Sign in to the AWS console, then create an access key", "one account, no expiry"), Value: methodConsoleKey},
		{Label: prompt.Cells("Sign in to the AWS console in the browser", "one account, ends with the sign-in session"), Value: methodConsole},
		{Label: prompt.Cells("Enter an access key", "one account"), Value: methodKeys},
		{Label: prompt.Cells("Use a profile of ~/.aws/config", "every account the ~/.aws profiles reach"), Value: methodProfile},
	}, def
}

// storedMethod is the way an account was logged in, from its metadata: a
// key polyctl created with a console sign-in is the way of --create-key.
func storedMethod(existing map[string]string) string {
	m := strings.ToLower(strings.TrimSpace(existing[metaMethod]))
	if m == methodKeys && existing[metaKeyCreatedBy] == keyCreatedByConsole {
		return methodConsoleKey
	}
	return m
}

// methodOptions are the --set keys that only one method takes.
var methodOptions = map[string]string{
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
			if keyID, err = io.RequiredSecret("Access key id"); err != nil {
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
	// The account tells the login apart from the others in `auth list`.
	meta := map[string]string{metaMethod: methodKeys, metaRegion: region}
	if id.Account != "" {
		meta[metaAccountID] = id.Account
	}
	return &platform.LoginResult{Secret: sec, Metadata: meta, Label: identityLabel(id)}, nil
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
	case methodConsole:
		region = regionOrDefault(region)
		creds, err := consoleCredentials(ctx, prof)
		if err != nil {
			return nil, err
		}
		cfg = awssdk.Config{Region: region, Credentials: creds}
	case methodSSO:
		return nil, fmt.Errorf("%w: the IAM Identity Center login of profile %q is no longer supported; log in again with `polyctl auth login aws --profile %s` (the AWS console in the browser, an access key or a profile of ~/.aws/config)", platform.ErrUnauthorized, prof.Name, prof.Name)
	default:
		return nil, fmt.Errorf("%w: profile %q has no AWS login method recorded; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, prof.Name, prof.Name)
	}
	c := newClient(cfg, region)
	// One account: the one of the credentials.
	c.cov = &coverage{profile: prof.Name, src: singleSource{r: reach{account: prof.Meta(metaAccountID)}}, defClient: c}
	if prof.Meta(metaMethod) == methodConsole {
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
