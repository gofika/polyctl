// Package aliyun implements the Alibaba Cloud provider: Alibaba Cloud DNS
// (alidns) zones and records, the domain registrar, ECS instances,
// security groups and key pairs, VPCs, vSwitches and EIPs, ALB load
// balancers (read) and the certificates uploaded to Certificate Management
// Service (CAS), authenticated with a RAM AccessKey.
//
// Profile metadata keys (persisted in config.yaml, never sensitive):
//
//	method      "access_key" (an AccessKey typed, passed or from the
//	            environment) or "aliyun_profile" (every account the profiles
//	            of the aliyun CLI config reach, see accounts.go); configs
//	            written before the method question hold "access_key"
//	            whatever the source of the key
//	aliyun_profile
//	            the aliyun CLI profile an earlier version copied the key
//	            of, with method "aliyun_profile": such a login keeps its
//	            key and its one account until it is logged in again
//	disabled_accounts
//	            method aliyun_profile: the account ids left out,
//	            comma-separated
//	region      default region id used for ECS and signing (e.g.
//	            cn-hangzhou); for method aliyun_profile only when given,
//	            else each account uses the region of its CLI profile
//	site        the account's site, "cn" (China site, aliyun.com) or "intl"
//	            (international site, alibabacloud.com); chosen at login, and
//	            kept by every later login. Accounts added before it was
//	            required may lack it: the registrar site is then derived
//	            from the region (cn-* = cn)
//	account_id  the Alibaba Cloud account id returned by STS
//	principal   the caller ARN (acs:ram::<account>:user/<name>)
//	key_prefix  first 8 characters of the AccessKey ID, to tell keys apart
//
// Secret keys (stored in the credential store; none for method
// aliyun_profile, whose credentials are read from the aliyun CLI config):
//
//	access_key_id      the RAM AccessKey ID
//	access_key_secret  the RAM AccessKey Secret
package aliyun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func init() { platform.Register(&provider{}) }

const (
	// DefaultRegion is used when a profile does not name a region.
	DefaultRegion = "cn-hangzhou"
	accessKeyURL  = "https://ram.console.aliyun.com/manage/ak"

	metaMethod = "method"
	// metaCLIProfile is the aliyun CLI profile an imported key came from.
	metaCLIProfile = optCLIProfile
	metaRegion     = "region"
	metaSite       = "site"
	metaAccountID  = "account_id"
	metaPrincipal  = "principal"
	metaKeyPrefix  = "key_prefix"

	secretKeyID     = "access_key_id"
	secretKeySecret = "access_key_secret"

	methodAccessKey  = "access_key"
	methodCLIProfile = "aliyun_profile"
)

type provider struct{}

func (*provider) ID() platform.ID     { return platform.Aliyun }
func (*provider) DisplayName() string { return "Alibaba Cloud" }

func (*provider) LoginSummary() string {
	return "RAM AccessKey, or the profiles of the aliyun CLI"
}

func (*provider) LoginHelp() string {
	return `Methods:
  access_key      A RAM AccessKey, typed or passed with --set. Create one
                  at ` + accessKeyURL + `
  aliyun_profile  The profiles of the aliyun CLI (~/.aliyun/config.json):
                  every account they reach, read when used; no key is
                  copied

Options (--set key=value):
  method=<method>          access_key or aliyun_profile
  site=cn|intl             the site of the account: cn is aliyun.com, intl
                           is alibabacloud.com; a later login keeps it
  region=<id>              default region (default ` + DefaultRegion + `); for
                           aliyun_profile it replaces the region of every
                           CLI profile
  access_key_id=<id>       the AccessKey ID
  access_key_secret=-      read the AccessKey Secret from stdin
  disabled_accounts=<ids>  aliyun_profile: account ids left out,
                           comma-separated
  aliyun_profile=<name>    as method=aliyun_profile; the name is unused

On a terminal:
  The login asks the method (--set method or a key answers it), the
  site, and for an AccessKey the key and the region. The aliyun CLI
  method asks nothing more: it says which accounts the profiles reach.

In scripts:
  Pass --set site=cn|intl and either the AccessKey (with --set or in the
  environment) or --set method=aliyun_profile.

Environment:
  ` + envKeyID + `, ` + envKeySecret + `
      the AccessKey when --set gives none; on a terminal you are asked
      before it is used
  ALIBABA_CLOUD_CLI_CONFIG  the aliyun CLI config to read instead`
}

// LoginExample is the Example of `auth login aliyun --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: the login asks how to log in, the site, the key, the region
  polyctl auth login aliyun

  # in a script: the AccessKey Secret on stdin
  echo "$SECRET" | polyctl auth login aliyun --set site=intl \
    --set access_key_id=LTAI... --set access_key_secret=-

  # every account the profiles of the aliyun CLI reach
  polyctl auth login aliyun --set site=cn --set method=aliyun_profile`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{metaMethod, secretKeyID, secretKeySecret, metaRegion, metaSite, app.MetaDisabledAccounts, optCLIProfile}
}

// RecordTypes are the record types Alidns can write: the DNS types of its
// record types page (URL forwarding is not a DNS type; PTR is not created
// in a zone there). ALIAS needs the Ultimate or Premium edition.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "ALIAS", "MX", "NS", "TXT", "SRV", "CAA", "HTTPS", "SVCB", "TLSA"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the id of the Alibaba Cloud account that holds a zone or
// a registered domain: the account of its parent in a login of several
// accounts, else the account of the login when it reaches one.
func (*provider) OwnerAccount(meta map[string]string, _ platform.ResourceType, _, parentID string, _ []byte) platform.Owner {
	if a, _ := locationOf(parentID); a != "" || coversCLIConfig(meta) {
		return platform.Owner{ID: a}
	}
	return platform.Owner{ID: meta[metaAccountID]}
}

var _ platform.LoginHolder = (*provider)(nil)

// LoginHolder is the account of a login that reaches one.
func (p *provider) LoginHolder(meta map[string]string) (kind, name string) {
	return "account", p.OwnerAccount(meta, "", "", "", nil).ID
}

var _ app.AccountNamer = (*provider)(nil)

// AccountNames gives the profile of the aliyun CLI used for an account id, as
// the login last found it. It names a profile, not the account, so the id is
// always said with it.
func (*provider) AccountNames(ctx context.Context, rt *app.Runtime, profile string) func(id string) (name string, showID bool) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return func(string) (string, bool) { return "", true }
	}
	return func(id string) (string, bool) { return l.ProfileOf(id), true }
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResZone, platform.ResDNSRecord, platform.ResDomain, platform.ResInstance, platform.ResSecurityGroup, platform.ResKeyPair, platform.ResEIP, platform.ResLoadBalancer, platform.ResCertificate}
}

// optCLIProfile is the login option that named the aliyun CLI profile an
// earlier version copied the key of. It still chooses method
// aliyun_profile, which covers every profile now.
const optCLIProfile = "aliyun_profile"

// Environment variables read for the AccessKey, the names the Alibaba Cloud
// SDKs and CLI use.
const (
	envKeyID     = "ALIBABA_CLOUD_ACCESS_KEY_ID"
	envKeySecret = "ALIBABA_CLOUD_ACCESS_KEY_SECRET"
)

// Login runs the AccessKey flow, or imports the key of an aliyun CLI
// profile (method aliyun_profile, see loginMethod). The AccessKey comes
// from --set access_key_id / access_key_secret, then from the environment,
// which the interactive flow uses only when the person chooses it
// (askEnvKey). After that the interactive flow asks for what is missing;
// the non-interactive flow asks nothing: a missing value is a usage error,
// and the region falls back to its default.
//
// On a terminal the method is asked for before Login (LoginMethods).
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	io := in.IO(ctx)
	method, err := loginMethod(in)
	if err != nil {
		return nil, err
	}
	// The site comes first: it is the account's identity, asked before
	// anything else and required up front in the non-interactive flow.
	site, err := loginSite(in, io)
	region := in.Opt("region", "")
	keyID := strings.TrimSpace(in.Opt(secretKeyID, ""))
	keySecret := strings.TrimSpace(in.Opt(secretKeySecret, ""))
	if errors.Is(err, errSiteMissing) {
		// Name everything that is missing at once, before anything is
		// read or printed.
		envPair := strings.TrimSpace(os.Getenv(envKeyID)) != "" && strings.TrimSpace(os.Getenv(envKeySecret)) != ""
		if method != methodCLIProfile && (keyID == "" || keySecret == "") && !(keyID == "" && keySecret == "" && envPair) {
			return nil, app.UsageErrf("%v; it also needs an AccessKey: %s", err, keyHint(keyID, keySecret))
		}
		return nil, app.UsageErrf("%v", err)
	}
	if err != nil {
		return nil, err
	}

	if method == methodCLIProfile {
		return loginCLIConfig(ctx, in, io, site)
	}
	// verified is the identity of the environment's AccessKey, when the
	// person chose it after seeing it.
	var verified *platform.Identity
	if envID, envSecret := strings.TrimSpace(os.Getenv(envKeyID)), strings.TrimSpace(os.Getenv(envKeySecret)); keyID == "" && keySecret == "" && envID != "" && envSecret != "" {
		// As a whole only, so that halves of two keys are never mixed.
		use, identity, err := askEnvKey(ctx, in, io, site, envID, envSecret)
		if err != nil {
			return nil, err
		}
		if use {
			keyID, keySecret, verified = envID, envSecret, identity
		}
	}
	if (keyID == "" || keySecret == "") && !in.Interactive {
		return nil, app.UsageErrf("aliyun login needs an AccessKey: %s", keyHint(keyID, keySecret))
	}
	if keyID == "" || keySecret == "" {
		fmt.Fprintln(io.Err, "Alibaba Cloud has no browser login for third-party tools; a RAM AccessKey is used instead.")
		fmt.Fprintln(io.Err, "Create one (RAM user with AliyunDNSFullAccess, AliyunDomainFullAccess and/or AliyunECSReadOnlyAccess) at:")
		fmt.Fprintln(io.Err, "  "+accessKeyURL)
		if in.MayOpenBrowser() {
			if err := in.OpenBrowser(accessKeyURL); err != nil {
				fmt.Fprintf(io.Err, "(could not open the browser: %v)\n", err)
			}
		}
		if keyID == "" {
			if keyID, err = io.RequiredSecret("AccessKey ID"); err != nil {
				return nil, err
			}
		}
		if keySecret == "" {
			if keySecret, err = io.RequiredSecret("AccessKey Secret"); err != nil {
				return nil, err
			}
		}
	}
	// With the arrow-key picker the region is chosen from the regions of
	// the account once the AccessKey is verified (below).
	pickRegion := region == "" && in.Interactive && in.Picker != nil
	regionDef := in.Existing[metaRegion]
	if regionDef == "" {
		regionDef = DefaultRegion
	}
	if pickRegion {
		region = regionDef
	}
	if region == "" {
		def := regionDef
		if in.Interactive {
			if region, err = io.Line("Region id", def); err != nil {
				return nil, err
			}
		} else {
			// The default of the question, taken without asking.
			region = def
			fmt.Fprintf(io.Err, "using region %s (pass --set region=<id> to choose another)\n", region)
		}
	}
	region = strings.TrimSpace(region)

	c := newClient(region, keyID, keySecret)
	c.site = site
	id := verified
	if id == nil {
		if id, err = c.Verify(ctx); err != nil {
			return nil, fmt.Errorf("verify AccessKey: %w", err)
		}
	}
	c.checkSite(ctx, id.Extra["identity_type"], site, in.ProfileName, io.Err)
	if pickRegion {
		if region, err = c.chooseRegion(ctx, in, io, regionDef); err != nil {
			return nil, err
		}
		c.region = region
	}
	meta := map[string]string{
		metaMethod:    method,
		metaRegion:    region,
		metaAccountID: id.Account,
		metaPrincipal: id.User,
		metaKeyPrefix: keyPrefix(keyID),
	}
	meta[metaSite] = site
	return &platform.LoginResult{
		Secret:   map[string]string{secretKeyID: keyID, secretKeySecret: keySecret},
		Metadata: meta,
		Label:    fmt.Sprintf("%s (account %s, region %s)", id.User, id.Account, region),
	}, nil
}

// loginMethod is the method of the login: --set method; else the one the
// options leave (aliyun_profile wins over a key, as it always did;
// disabled_accounts is taken by aliyun_profile alone); else, on a
// terminal, the method of the account at a re-login, the answer
// LoginMethods preselects; else access_key. A --set method that the
// options contradict, and disabled_accounts with a key, are usage errors.
func loginMethod(in platform.LoginInput) (string, error) {
	disabled := strings.TrimSpace(in.Opt(app.MetaDisabledAccounts, "")) != ""
	fromCLI := strings.TrimSpace(in.Opt(optCLIProfile, "")) != "" || disabled
	key := strings.TrimSpace(in.Opt(secretKeyID, "")) != "" || strings.TrimSpace(in.Opt(secretKeySecret, "")) != ""
	if disabled && key {
		return "", app.UsageErrf("--set %s is taken by --set method=%s, which takes no access_key_id or access_key_secret: drop one of them", app.MetaDisabledAccounts, methodCLIProfile)
	}
	switch m := strings.ToLower(strings.TrimSpace(in.Opt(metaMethod, ""))); m {
	case "":
	case methodAccessKey, "keys": // what the AWS login calls it
		if fromCLI {
			return "", app.UsageErrf("--set method=%s takes no aliyun_profile or %s: drop one of them", methodAccessKey, app.MetaDisabledAccounts)
		}
		return methodAccessKey, nil
	case methodCLIProfile, "profile":
		if key {
			return "", app.UsageErrf("--set method=%s takes no access_key_id or access_key_secret: drop one of them", methodCLIProfile)
		}
		return methodCLIProfile, nil
	default:
		return "", app.UsageErrf("unknown login method %q (expected %s or %s)", m, methodAccessKey, methodCLIProfile)
	}
	switch {
	case fromCLI:
		return methodCLIProfile, nil
	case !key && in.Interactive && storedMethod(in.Existing) == methodCLIProfile:
		return methodCLIProfile, nil
	}
	return methodAccessKey, nil
}

// storedMethod is the method of a stored account: access_key unless the
// key was imported from the aliyun CLI. Accounts logged in before the
// method question hold access_key (or nothing) whatever the source.
func storedMethod(existing map[string]string) string {
	if strings.ToLower(strings.TrimSpace(existing[metaMethod])) == methodCLIProfile {
		return methodCLIProfile
	}
	return methodAccessKey
}

var _ platform.LoginMethodChooser = (*provider)(nil)

// LoginMethods are the two ways to log in, asked for on a terminal, each
// with what one login of it covers: the account of the AccessKey, or every
// account the profiles of the aliyun CLI reach. Both are listed whatever
// the machine holds: the CLI method without an aliyun CLI config says so
// then. An AccessKey is preselected at a first login, the method of the
// account at a re-login, as Login takes it. Nothing is asked when --set
// method, the AccessKey, aliyun_profile or disabled_accounts decides.
func (*provider) LoginMethods(existing, given map[string]string) (key string, opts []prompt.Option, def string) {
	for _, k := range []string{metaMethod, secretKeyID, secretKeySecret, optCLIProfile, app.MetaDisabledAccounts} {
		if strings.TrimSpace(given[k]) != "" {
			return "", nil, ""
		}
	}
	return metaMethod, []prompt.Option{
		{Label: prompt.Cells("Enter an AccessKey", "one account"), Value: methodAccessKey},
		{Label: prompt.Cells("Use the profiles of the aliyun CLI", "every account the ~/.aliyun profiles reach"), Value: methodCLIProfile},
	}, storedMethod(existing)
}

// askEnvKey decides whether the login uses the AccessKey of the environment
// (see app.AskEnvCredentials): the non-interactive flow does; the
// interactive flow verifies it, shows its id and account and asks, entering
// another AccessKey being the default. use says the key of the environment
// is used; identity is what its verification found, when it ran and
// succeeded. Choosing a key whose verification failed is that failure, as
// "verify AccessKey: ...", the key verified once.
func askEnvKey(ctx context.Context, in platform.LoginInput, io *prompt.IO, site, keyID, keySecret string) (use bool, identity *platform.Identity, err error) {
	v, err := app.AskEnvCredentials(in, io, app.EnvCredentials{
		What: "AccessKey",
		Vars: []string{envKeyID, envKeySecret},
		// The AccessKey ID is no secret: it names the key.
		Identify: func() (string, error) {
			region := in.Opt("region", in.Existing[metaRegion])
			if region == "" {
				region = DefaultRegion
			}
			c := newClient(region, keyID, keySecret)
			c.site = site
			id, err := c.Verify(ctx)
			if err != nil {
				return keyID, fmt.Errorf("verify AccessKey: %w", err)
			}
			identity = id
			return keyID + ", account " + id.Account, nil
		},
	}, []prompt.Option{{Label: "Enter another AccessKey", Value: "another"}}, "")
	if err != nil || v != app.UseEnvCredentials {
		return false, nil, err
	}
	return true, identity, nil
}

// keyHint names the ways to pass the parts of the AccessKey that are
// missing.
func keyHint(keyID, keySecret string) string {
	var missing []string
	if keyID == "" {
		missing = append(missing, "--set access_key_id=<id>")
	}
	if keySecret == "" {
		missing = append(missing, "--set access_key_secret=- (the secret on stdin)")
	}
	return fmt.Sprintf("pass %s, or set %s and %s, or use the aliyun CLI with --set method=%s", strings.Join(missing, " and "), envKeyID, envKeySecret, methodCLIProfile)
}

// parseSite validates the registrar site option ("" keeps the default).
func parseSite(v string) (string, error) {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", siteCN, siteIntl:
		return v, nil
	}
	return "", fmt.Errorf("site must be %q or %q, got %q", siteCN, siteIntl, v)
}

// coversCLIConfig reports whether a stored login covers the accounts of
// the aliyun CLI config: method aliyun_profile without the CLI profile a
// key was copied from (a login of an earlier version copied the key of one
// profile and stays a login of one account until it is logged in again).
func coversCLIConfig(meta map[string]string) bool {
	return storedMethod(meta) == methodCLIProfile && strings.TrimSpace(meta[metaCLIProfile]) == ""
}

// Open creates a client for a stored profile.
func (*provider) Open(ctx context.Context, p platform.Profile) (platform.Client, error) {
	keyID, keySecret := p.Secret[secretKeyID], p.Secret[secretKeySecret]
	if coversCLIConfig(p.Metadata) {
		site, err := parseSite(p.Meta(metaSite))
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", p.Name, err)
		}
		region := strings.TrimSpace(p.Meta(metaRegion))
		c := newClient(region, "", "")
		if c.region == "" {
			c.region = DefaultRegion
		}
		c.site = site
		c.cov = &coverage{profile: p.Name, disabled: app.DisabledAccounts(p.Metadata), region: region, site: site, path: cliConfigPath()}
		return c, nil
	}
	if keyID == "" || keySecret == "" {
		return nil, fmt.Errorf("%w: profile %q has no AccessKey stored (run `polyctl auth login aliyun --profile %s`)", platform.ErrUnauthorized, p.Name, p.Name)
	}
	region := p.Meta(metaRegion)
	if region == "" {
		region = DefaultRegion
	}
	site, err := parseSite(p.Meta(metaSite))
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", p.Name, err)
	}
	c := newClient(region, keyID, keySecret)
	c.site = site
	c.account = p.Meta(metaAccountID)
	return c, nil
}

var _ platform.MemoAware = (*client)(nil)

// SetMemo hands the client the memo of its login, where a login of several
// accounts remembers which account each CLI profile reaches.
func (c *client) SetMemo(m platform.Memo) {
	if c.cov != nil {
		c.cov.memo = m
	}
}

func keyPrefix(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// cliProfile is one entry of the aliyun CLI configuration file: the
// fields of the modes polyctl can use (see cliCredential).
type cliProfile struct {
	Name            string `json:"name"`
	Mode            string `json:"mode"`
	AccessKeyID     string `json:"access_key_id"`
	AccessKeySecret string `json:"access_key_secret"`
	StsToken        string `json:"sts_token"`
	RegionID        string `json:"region_id"`
	RoleArn         string `json:"ram_role_arn"`
	RoleSessionName string `json:"ram_session_name"`
	ExpiredSeconds  int    `json:"expired_seconds"`
	StsRegion       string `json:"sts_region"`
	SourceProfile   string `json:"source_profile"`
	RoleName        string `json:"ram_role_name"`
	OIDCTokenFile   string `json:"oidc_token_file"`
	OIDCProviderARN string `json:"oidc_provider_arn"`
	Policy          string `json:"policy"`
	ExternalID      string `json:"external_id"`
}

type cliConfig struct {
	Current  string       `json:"current"`
	Profiles []cliProfile `json:"profiles"`
}

func cliConfigPath() string {
	if p := os.Getenv("ALIBABA_CLOUD_CLI_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".aliyun", "config.json")
}

// cliConfigHint is what to do when the aliyun CLI has no profile to import.
const cliConfigHint = "create one with `aliyun configure`, or log in with an AccessKey"

// readCLIConfig reads the aliyun CLI configuration file. A missing file, or
// one without a profile, is platform.ErrNotFound.
func readCLIConfig(path string) (*cliConfig, error) {
	if path == "" {
		return nil, errors.New("aliyun CLI config path is unknown")
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: no aliyun CLI config at %s: %s", platform.ErrNotFound, path, cliConfigHint)
	}
	if err != nil {
		return nil, fmt.Errorf("read aliyun CLI config: %w", err)
	}
	var cfg cliConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(cfg.Profiles) == 0 {
		return nil, fmt.Errorf("%w: no profile in the aliyun CLI config %s: %s", platform.ErrNotFound, path, cliConfigHint)
	}
	return &cfg, nil
}

// chooseRegion asks for the default region of the profile among the
// regions of the account (ECS DescribeRegions), labelled with their local
// names, def preselected. When they cannot be listed the region id is
// asked as a line.
func (c *client) chooseRegion(ctx context.Context, in platform.LoginInput, io *prompt.IO, def string) (string, error) {
	opts, err := c.regionOptions(ctx)
	if err != nil || len(opts) == 0 {
		if err != nil {
			fmt.Fprintf(io.Err, "note: could not list the regions (%v); enter the region id\n", err)
		}
		r, err := io.Line("Region id", def)
		return strings.TrimSpace(r), err
	}
	return in.Select(io, "Default region of the profile", opts, def)
}

// regionOptions lists the regions of the account as picker options
// ("cn-hangzhou  China (Hangzhou)"), sorted by id.
func (c *client) regionOptions(ctx context.Context) ([]prompt.Option, error) {
	cl, err := c.ecsClient(ctx, c.region)
	if err != nil {
		return nil, err
	}
	req := ecs.CreateDescribeRegionsRequest()
	c.route(req, endpointECS)
	req.RegionId = c.region
	resp, err := cl.DescribeRegions(req)
	if err != nil {
		return nil, wrapErr("ecs DescribeRegions", err)
	}
	var opts []prompt.Option
	for _, r := range resp.Regions.Region {
		if r.RegionId == "" || (r.Status != "" && r.Status != "available") {
			continue
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(r.RegionId, r.LocalName), Value: r.RegionId})
	}
	sort.Slice(opts, func(i, j int) bool { return opts[i].Value < opts[j].Value })
	return opts, nil
}
