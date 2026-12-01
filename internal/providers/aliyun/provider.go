// Package aliyun implements the Alibaba Cloud provider: Alibaba Cloud DNS
// (alidns) zones and records, the domain registrar, ECS instances,
// security groups and key pairs, VPCs, vSwitches and EIPs, ALB load
// balancers (read) and the certificates uploaded to Certificate Management
// Service (CAS), authenticated with a RAM AccessKey.
//
// Profile metadata keys (persisted in config.yaml, never sensitive):
//
//	method      always "access_key"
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

	metaMethod    = "method"
	metaRegion    = "region"
	metaSite      = "site"
	metaAccountID = "account_id"
	metaPrincipal = "principal"
	metaKeyPrefix = "key_prefix"

	secretKeyID     = "access_key_id"
	secretKeySecret = "access_key_secret"
)

type provider struct{}

func (*provider) ID() platform.ID     { return platform.Aliyun }
func (*provider) DisplayName() string { return "Alibaba Cloud" }

func (*provider) LoginSummary() string {
	return "RAM AccessKey, typed or from an aliyun CLI profile"
}

func (*provider) LoginHelp() string {
	return `Methods:
  A RAM AccessKey: typed, passed with --set, or imported from a profile of
  the aliyun CLI. Create one at ` + accessKeyURL + `

Options (--set key=value):
  site=cn|intl              the site of the account: cn is aliyun.com, intl
                            is alibabacloud.com; a later login keeps it
  region=<id>               default region (default ` + DefaultRegion + `)
  access_key_id=<id>        the AccessKey ID
  access_key_secret=-       read the AccessKey Secret from stdin
  aliyun_profile=<profile>  import the AccessKey of this aliyun CLI profile
                            (~/.aliyun/config.json); the key is copied

On a terminal:
  The login asks for the site, then the AccessKey, then the region.

In scripts:
  Pass --set site=cn|intl and the AccessKey: with --set, in the
  environment, or with --set aliyun_profile=<profile>.

Environment:
  ` + envKeyID + `, ` + envKeySecret + `
      the AccessKey when --set gives none; on a terminal you are asked
      before it is used`
}

// LoginExample is the Example of `auth login aliyun --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: the login asks for the site, the AccessKey, the region
  polyctl auth login aliyun

  # in a script: the AccessKey Secret on stdin
  echo "$SECRET" | polyctl auth login aliyun --set site=intl \
    --set access_key_id=LTAI... --set access_key_secret=-

  # import the AccessKey of a profile of the aliyun CLI
  polyctl auth login aliyun --set site=cn --set aliyun_profile=default`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{secretKeyID, secretKeySecret, metaRegion, metaSite, optCLIProfile}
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

// Login runs the AccessKey flow (or imports from the aliyun CLI). The key
// comes from --set aliyun_profile, from --set access_key_id / access_key_secret,
// then from the environment, which the interactive flow uses only when the
// person chooses it (askEnvKey). After that the interactive flow asks for what
// is missing; the non-interactive flow asks nothing: a missing value is a
// usage error, and the region falls back to its default.
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	io := in.IO(ctx)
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
		if in.Opt(optCLIProfile, "") == "" && (keyID == "" || keySecret == "") && !(keyID == "" && keySecret == "" && envPair) {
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
	if cliProfile := in.Opt(optCLIProfile, ""); cliProfile != "" {
		cp, err := loadCLIProfile(cliConfigPath(), cliProfile)
		if err != nil {
			return nil, err
		}
		keyID, keySecret = cp.AccessKeyID, cp.AccessKeySecret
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
		metaMethod:    "access_key",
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

// loadCLIProfile reads an AccessKey profile from the aliyun CLI config.
// name "current" (or "") selects the CLI's current profile.
func loadCLIProfile(path, name string) (*cliProfile, error) {
	if path == "" {
		return nil, errors.New("aliyun CLI config path is unknown")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read aliyun CLI config: %w", err)
	}
	var cfg cliConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if name == "" || name == "current" {
		name = cfg.Current
	}
	var names []string
	for i := range cfg.Profiles {
		cp := &cfg.Profiles[i]
		names = append(names, cp.Name)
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
