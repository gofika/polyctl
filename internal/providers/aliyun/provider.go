// Package aliyun implements the Alibaba Cloud provider: Alibaba Cloud DNS
// (alidns) zones and records, the domain registrar, ECS instances,
// security groups and key pairs, VPCs, vSwitches and EIPs, ALB load
// balancers (read) and the certificates uploaded to Certificate Management
// Service (CAS), authenticated with a RAM AccessKey.
//
// Profile metadata keys (persisted in config.yaml, never sensitive):
//
//	method      "access_key" (an AccessKey typed, passed or from the
//	            environment) or "aliyun_profile" (imported from a profile of
//	            the aliyun CLI); configs written before the method question
//	            hold "access_key" whatever the source of the key
//	aliyun_profile
//	            the aliyun CLI profile the key was imported from, with
//	            method "aliyun_profile"
//	region      default region id used for ECS and signing (e.g. cn-hangzhou)
//	site        the account's site, "cn" (China site, aliyun.com) or "intl"
//	            (international site, alibabacloud.com); chosen at login, and
//	            kept by every later login. Accounts added before it was
//	            required may lack it: the registrar site is then derived
//	            from the region (cn-* = cn)
//	account_id  the Alibaba Cloud account id returned by STS
//	principal   the caller ARN (acs:ram::<account>:user/<name>)
//	key_prefix  first 8 characters of the AccessKey ID, to tell keys apart
//
// Secret keys (stored in the credential store):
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
	return "RAM AccessKey, typed or from an aliyun CLI profile"
}

func (*provider) LoginHelp() string {
	return `Methods:
  access_key      A RAM AccessKey, typed or passed with --set. Create one
                  at ` + accessKeyURL + `
  aliyun_profile  The AccessKey of a profile of the aliyun CLI
                  (~/.aliyun/config.json); the key is copied

Options (--set key=value):
  method=<method>           access_key or aliyun_profile
  site=cn|intl              the site of the account: cn is aliyun.com, intl
                            is alibabacloud.com; a later login keeps it
  region=<id>               default region (default ` + DefaultRegion + `)
  access_key_id=<id>        the AccessKey ID
  access_key_secret=-       read the AccessKey Secret from stdin
  aliyun_profile=<profile>  import the AccessKey of this aliyun CLI profile

On a terminal:
  The login asks how to log in, listing both methods (each covers one
  account): an AccessKey at a first login, the method of the account at a
  re-login. --set method, access_key_id, access_key_secret or
  aliyun_profile answers it. Then it asks for the site, the AccessKey or
  the CLI profile (from a list), then the region (a CLI profile's region
  is taken without asking).

In scripts:
  Pass --set site=cn|intl and the AccessKey: with --set, in the
  environment, or from the aliyun CLI with --set aliyun_profile=<profile>
  (--set method=aliyun_profile alone takes its current profile).

Environment:
  ` + envKeyID + `, ` + envKeySecret + `
      the AccessKey when --set gives none; on a terminal you are asked
      before it is used`
}

// LoginExample is the Example of `auth login aliyun --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: the login asks how to log in, the site, the key, the region
  polyctl auth login aliyun

  # in a script: the AccessKey Secret on stdin
  echo "$SECRET" | polyctl auth login aliyun --set site=intl \
    --set access_key_id=LTAI... --set access_key_secret=-

  # import the AccessKey of a profile of the aliyun CLI
  polyctl auth login aliyun --set site=cn --set aliyun_profile=default`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{metaMethod, secretKeyID, secretKeySecret, metaRegion, metaSite, optCLIProfile}
}

// RecordTypes are the record types Alidns can write: the DNS types of its
// record types page (URL forwarding is not a DNS type; PTR is not created
// in a zone there). ALIAS needs the Ultimate or Premium edition.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "ALIAS", "MX", "NS", "TXT", "SRV", "CAA", "HTTPS", "SVCB", "TLSA"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the id of the Alibaba Cloud account of the login, which
// holds every zone and domain it lists.
func (*provider) OwnerAccount(meta map[string]string, _ platform.ResourceType, _, _ string, _ []byte) string {
	return meta[metaAccountID]
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResZone, platform.ResDNSRecord, platform.ResDomain, platform.ResInstance, platform.ResSecurityGroup, platform.ResKeyPair, platform.ResEIP, platform.ResLoadBalancer, platform.ResCertificate}
}

// optCLIProfile is the login option that names an aliyun CLI profile to
// import the AccessKey from. It mirrors aws_profile of the aws login, with
// one difference the help spells out: the key is copied, not referenced.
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

	// verified is the identity of the environment's AccessKey, when the
	// person chose it after seeing it.
	var verified *platform.Identity
	// imported is the aliyun CLI profile the key comes from.
	imported := ""
	if method == methodCLIProfile {
		name := strings.TrimSpace(in.Opt(optCLIProfile, ""))
		if name == "" && in.Interactive {
			def := ""
			if storedMethod(in.Existing) == methodCLIProfile {
				def = in.Existing[metaCLIProfile]
			}
			if name, err = askCLIProfile(in, io, cliConfigPath(), def); err != nil {
				return nil, err
			}
		}
		cp, err := loadCLIProfile(cliConfigPath(), name)
		if err != nil {
			return nil, err
		}
		keyID, keySecret, imported = cp.AccessKeyID, cp.AccessKeySecret, cp.Name
		if region == "" {
			region = cp.RegionID
		}
		fmt.Fprintf(io.Err, "Imported AccessKey %s... from aliyun CLI profile %q.\n", keyPrefix(keyID), cp.Name)
	} else if envID, envSecret := strings.TrimSpace(os.Getenv(envKeyID)), strings.TrimSpace(os.Getenv(envKeySecret)); keyID == "" && keySecret == "" && envID != "" && envSecret != "" {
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
			if keyID, err = io.Required("AccessKey ID"); err != nil {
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
	c.checkSite(ctx, id.Extra["identity_type"], site, io.Err)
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
	if imported != "" {
		meta[metaCLIProfile] = imported
	}
	meta[metaSite] = site
	return &platform.LoginResult{
		Secret:   map[string]string{secretKeyID: keyID, secretKeySecret: keySecret},
		Metadata: meta,
		Label:    fmt.Sprintf("%s (account %s, region %s)", id.User, id.Account, region),
	}, nil
}

// loginMethod is the method of the login: --set method; else the one the
// options leave (aliyun_profile wins over a key, as it always did); else,
// on a terminal, the method of the account at a re-login, the answer
// LoginMethods preselects; else access_key. A --set method that the
// options contradict is a usage error.
func loginMethod(in platform.LoginInput) (string, error) {
	fromCLI := strings.TrimSpace(in.Opt(optCLIProfile, "")) != ""
	key := strings.TrimSpace(in.Opt(secretKeyID, "")) != "" || strings.TrimSpace(in.Opt(secretKeySecret, "")) != ""
	switch m := strings.ToLower(strings.TrimSpace(in.Opt(metaMethod, ""))); m {
	case "":
	case methodAccessKey:
		if fromCLI {
			return "", app.UsageErrf("--set method=%s takes no aliyun_profile: drop one of them", methodAccessKey)
		}
		return m, nil
	case methodCLIProfile:
		if key {
			return "", app.UsageErrf("--set method=%s takes no access_key_id or access_key_secret: drop one of them", methodCLIProfile)
		}
		return m, nil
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
// with what one login of it covers (the Alibaba Cloud account the
// AccessKey belongs to). Both are listed whatever the machine holds: a
// CLI profile chosen without an aliyun CLI config says so then
// (askCLIProfile). An AccessKey is preselected at a first login, the
// method of the account at a re-login, as Login takes it. Nothing is
// asked when --set method, the AccessKey or aliyun_profile decides.
func (*provider) LoginMethods(existing, given map[string]string) (key string, opts []prompt.Option, def string) {
	for _, k := range []string{metaMethod, secretKeyID, secretKeySecret, optCLIProfile} {
		if strings.TrimSpace(given[k]) != "" {
			return "", nil, ""
		}
	}
	return metaMethod, []prompt.Option{
		{Label: prompt.Cells("Enter an AccessKey", "one account"), Value: methodAccessKey},
		{Label: prompt.Cells("Import the AccessKey of an aliyun CLI profile", "one account"), Value: methodCLIProfile},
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
	return fmt.Sprintf("pass %s, or set %s and %s, or import one with --set aliyun_profile=<profile>", strings.Join(missing, " and "), envKeyID, envKeySecret)
}

// parseSite validates the registrar site option ("" keeps the default).
func parseSite(v string) (string, error) {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", siteCN, siteIntl:
		return v, nil
	}
	return "", fmt.Errorf("site must be %q or %q, got %q", siteCN, siteIntl, v)
}

// Open creates a client for a stored profile.
func (*provider) Open(ctx context.Context, p platform.Profile) (platform.Client, error) {
	keyID, keySecret := p.Secret[secretKeyID], p.Secret[secretKeySecret]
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

func keyPrefix(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// cliProfile is one entry of the aliyun CLI configuration file.
type cliProfile struct {
	Name            string `json:"name"`
	Mode            string `json:"mode"`
	AccessKeyID     string `json:"access_key_id"`
	AccessKeySecret string `json:"access_key_secret"`
	RegionID        string `json:"region_id"`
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

// askCLIProfile asks for a profile of the aliyun CLI config at path, every
// profile listed with its mode and region: def preselected when it is
// there, else the CLI's current profile. A profile that cannot be imported
// (not AK mode) is listed, and refused once chosen (loadCLIProfile).
func askCLIProfile(in platform.LoginInput, io *prompt.IO, path, def string) (string, error) {
	cfg, err := readCLIConfig(path)
	if err != nil {
		return "", err
	}
	known := false
	var opts []prompt.Option
	for _, cp := range cfg.Profiles {
		mode := cp.Mode
		if mode == "" {
			mode = "AK"
		}
		known = known || (def != "" && cp.Name == def)
		opts = append(opts, prompt.Option{Label: prompt.Cells(cp.Name, mode, cp.RegionID), Value: cp.Name})
	}
	if !known {
		def = cfg.Current
	}
	return in.Select(io, "aliyun CLI profile (from "+path+")", opts, def)
}

// loadCLIProfile reads an AccessKey profile from the aliyun CLI config.
// name "current" (or "") selects the CLI's current profile.
func loadCLIProfile(path, name string) (*cliProfile, error) {
	cfg, err := readCLIConfig(path)
	if err != nil {
		return nil, err
	}
	if name == "" || name == "current" {
		name = cfg.Current
	}
	var names []string
	for _, cp := range cfg.Profiles {
		names = append(names, cp.Name)
	}
	if name == "" {
		return nil, fmt.Errorf("%w: the aliyun CLI config %s has no current profile: pass --set %s=<profile> (available: %s)", platform.ErrNotFound, path, optCLIProfile, strings.Join(names, ", "))
	}
	for i := range cfg.Profiles {
		cp := &cfg.Profiles[i]
		if cp.Name != name {
			continue
		}
		if cp.Mode != "" && cp.Mode != "AK" {
			return nil, fmt.Errorf("aliyun CLI profile %q uses mode %s; only AK (AccessKey) profiles can be imported", name, cp.Mode)
		}
		if cp.AccessKeyID == "" || cp.AccessKeySecret == "" {
			return nil, fmt.Errorf("aliyun CLI profile %q has no access_key_id/access_key_secret", name)
		}
		return cp, nil
	}
	return nil, fmt.Errorf("%w: aliyun CLI profile %q in %s (available: %s)", platform.ErrNotFound, name, path, strings.Join(names, ", "))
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
