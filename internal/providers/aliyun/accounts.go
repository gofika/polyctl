package aliyun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// An Alibaba Cloud login with method=aliyun_profile covers every Alibaba
// Cloud account the profiles of the aliyun CLI config reach
// (~/.aliyun/config.json, or the file ALIBABA_CLOUD_CLI_CONFIG names),
// read when used: a profile added later is covered without a new login,
// and no key is copied. All of them are enabled unless the user disabled
// them; only the disabled ones are stored, by account id, as the metadata
// "disabled_accounts". No account is a default: a create asks for its
// account (app.NewAccount).
//
// Which account a profile reaches is asked of sts GetCallerIdentity with
// its credentials and remembered in the memo of the login
// (platform.ResolveReaches); several profiles that reach one account cover
// it once. A profile whose mode polyctl cannot use (CloudSSO signs in
// with a browser; External and others are not supported) is left out and
// listed by account list with the reason.
//
// A login made with an AccessKey, and one made by an earlier version that
// copied the key of one CLI profile, reach one account.

// cliModes are the modes of the aliyun CLI config polyctl uses, resolved
// by the credentials of the Alibaba Cloud SDK without a browser.
var cliModes = []string{"AK", "StsToken", "RamRoleArn", "ChainableRamRoleArn", "EcsRamRole", "OIDC"}

// maxChain bounds the source profiles a ChainableRamRoleArn profile goes
// through.
const maxChain = 5

// cliCredential returns the credentials of profile name of cfg, or why
// polyctl cannot use it.
func cliCredential(cfg *cliConfig, name string) (credentials.CredentialsProvider, string) {
	return cliCredentialDepth(cfg, name, 0)
}

func cliCredentialDepth(cfg *cliConfig, name string, depth int) (credentials.CredentialsProvider, string) {
	i := slices.IndexFunc(cfg.Profiles, func(p cliProfile) bool { return p.Name == name })
	if i < 0 {
		return nil, fmt.Sprintf("no profile %q in the CLI config", name)
	}
	p := cfg.Profiles[i]
	mode := p.Mode
	if mode == "" {
		mode = "AK"
	}
	ak := func() (credentials.CredentialsProvider, string) {
		if p.AccessKeyID == "" || p.AccessKeySecret == "" {
			return nil, "no access_key_id or access_key_secret"
		}
		return credentials.NewStaticAKCredentialsProvider(p.AccessKeyID, p.AccessKeySecret), ""
	}
	role := func(src credentials.CredentialsProvider) (credentials.CredentialsProvider, string) {
		cp, err := credentials.NewRAMRoleARNCredentialsProviderBuilder().WithCredentialsProvider(src).
			WithRoleArn(p.RoleArn).WithRoleSessionName(p.RoleSessionName).WithDurationSeconds(p.ExpiredSeconds).
			WithStsRegion(p.StsRegion).WithPolicy(p.Policy).WithExternalId(p.ExternalID).Build()
		if err != nil {
			return nil, err.Error()
		}
		return cp, ""
	}
	switch mode {
	case "AK":
		return ak()
	case "StsToken":
		if p.AccessKeyID == "" || p.AccessKeySecret == "" || p.StsToken == "" {
			return nil, "no access_key_id, access_key_secret or sts_token"
		}
		return credentials.NewStaticSTSCredentialsProvider(p.AccessKeyID, p.AccessKeySecret, p.StsToken), ""
	case "RamRoleArn":
		src, why := ak()
		if src == nil {
			return nil, why
		}
		return role(src)
	case "ChainableRamRoleArn":
		if depth >= maxChain {
			return nil, fmt.Sprintf("source_profile goes through more than %d profiles", maxChain)
		}
		src, why := cliCredentialDepth(cfg, p.SourceProfile, depth+1)
		if src == nil {
			return nil, "source profile " + p.SourceProfile + ": " + why
		}
		return role(src)
	case "EcsRamRole":
		cp, err := credentials.NewECSRAMRoleCredentialsProviderBuilder().WithRoleName(p.RoleName).Build()
		if err != nil {
			return nil, err.Error()
		}
		return cp, ""
	case "OIDC":
		cp, err := credentials.NewOIDCCredentialsProviderBuilder().WithOIDCTokenFilePath(p.OIDCTokenFile).
			WithOIDCProviderARN(p.OIDCProviderARN).WithRoleArn(p.RoleArn).WithStsRegion(p.StsRegion).
			WithDurationSeconds(p.ExpiredSeconds).WithRoleSessionName(p.RoleSessionName).WithPolicy(p.Policy).Build()
		if err != nil {
			return nil, err.Error()
		}
		return cp, ""
	case "CloudSSO":
		return nil, "mode CloudSSO signs in with a browser, which polyctl does not do"
	}
	return nil, fmt.Sprintf("mode %s is not supported (polyctl uses %s)", mode, strings.Join(cliModes, ", "))
}

// noAccountCredential is the credential of a client of a login of several
// accounts that is not bound to one: a request sent with it fails instead
// of going to an account nobody chose.
type noAccountCredential struct{ label string }

func (n noAccountCredential) GetCredentials() (*credentials.Credentials, error) {
	return nil, fmt.Errorf("%s covers several Alibaba Cloud accounts and none was chosen for this request (pass --account)", n.label)
}

func (noAccountCredential) GetProviderName() string { return "polyctl_no_account" }

// coverage is what the clients of one opened login of several accounts
// share, whatever account each is bound to: the CLI config, the disabled
// accounts, and what one run learned about them.
type coverage struct {
	// profile names the polyctl profile in messages.
	profile  string
	disabled []string
	// region is the region of the login when it was set explicitly: it
	// applies to every account. "" uses the region of each CLI profile.
	region string
	site   string
	memo   platform.Memo
	// path is the aliyun CLI config.
	path string

	mu sync.Mutex
	// located remembers, for the run, the account that holds a zone or a
	// registered domain ("zone/<name>", "domain/<name>").
	located map[string]string
	// resolved, accounts, unknown and unusable are what resolve found,
	// once per run (again with refresh).
	resolved bool
	cfg      *cliConfig
	accounts []platform.ReachAccount
	unknown  []platform.ReachState
	unusable []platform.ReachState
	noted    bool
	// creds are the credentials of the usable profiles, by name, and
	// clients the clients of the accounts, by id.
	creds   map[string]credentials.CredentialsProvider
	clients map[string]*client
}

// label names the login: "aliyun/<profile>".
func (cov *coverage) label() string { return string(platform.Aliyun) + "/" + cov.profile }

// readConfig reads the aliyun CLI config, once per run.
func (cov *coverage) readConfig() (*cliConfig, error) {
	if cov.cfg != nil {
		return cov.cfg, nil
	}
	cfg, err := readCLIConfig(cov.path)
	if err != nil {
		return nil, err
	}
	cov.cfg = cfg
	cov.creds = map[string]credentials.CredentialsProvider{}
	return cfg, nil
}

// accountClient is a client of account id with the credentials cred,
// bound to it, in region (the region of the login when it was set).
func (cov *coverage) accountClient(id, name, region string, cred credentials.CredentialsProvider) *client {
	if cov.region != "" {
		region = cov.region
	}
	if region == "" {
		region = DefaultRegion
	}
	c := newClient(region, "", "")
	c.cred, c.site, c.account, c.cliProfile, c.cov, c.pinned = cred, cov.site, id, name, cov, true
	return c
}

// resolve finds the accounts of the login, once per run; refresh asks
// every profile again, live false asks none.
func (cov *coverage) resolve(ctx context.Context, refresh, live bool) ([]platform.ReachAccount, []platform.ReachState, error) {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.resolved && !refresh {
		return cov.accounts, cov.unknown, nil
	}
	if refresh {
		cov.cfg = nil
	}
	cfg, err := cov.readConfig()
	if err != nil {
		return nil, nil, err
	}
	var names []string
	cov.unusable = nil
	for _, p := range cfg.Profiles {
		cred, why := cliCredential(cfg, p.Name)
		if cred == nil {
			cov.unusable = append(cov.unusable, platform.ReachState{Name: p.Name, Region: p.RegionID, Error: why})
			continue
		}
		cov.creds[p.Name] = cred
		names = append(names, p.Name)
	}
	states := platform.ResolveReaches(ctx, names, cov.memo, refresh, live, func(ctx context.Context, name string) (platform.ReachState, error) {
		region := cfg.Profiles[slices.IndexFunc(cfg.Profiles, func(p cliProfile) bool { return p.Name == name })].RegionID
		c := cov.accountClient("", name, region, cov.creds[name])
		id, err := c.Verify(ctx)
		if err != nil {
			return platform.ReachState{Region: region}, err
		}
		return platform.ReachState{Account: id.Account, Region: region}, nil
	})
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	// The region of a profile is read from the CLI config, which is local:
	// a remembered one may be older. The memo follows it.
	moved := false
	for i := range states {
		j := slices.IndexFunc(cfg.Profiles, func(p cliProfile) bool { return p.Name == states[i].Name })
		if j >= 0 && states[i].Region != cfg.Profiles[j].RegionID {
			states[i].Region = cfg.Profiles[j].RegionID
			moved = true
		}
	}
	if moved {
		keep := make(map[string]platform.ReachState, len(states))
		for _, p := range states {
			keep[p.Name] = p
		}
		platform.WriteReachMemo(ctx, cov.memo, keep)
	}
	cov.accounts, cov.unknown = platform.GroupReaches(states)
	cov.resolved = true
	return cov.accounts, cov.unknown, nil
}

// isDisabled reports whether the user disabled account id.
func (cov *coverage) isDisabled(id string) bool {
	return cov != nil && slices.Contains(cov.disabled, id)
}

// takeNote returns the profiles whose account is not known, once per run.
func (cov *coverage) takeNote() []platform.ReachState {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.noted || len(cov.unknown) == 0 {
		return nil
	}
	cov.noted = true
	return cov.unknown
}

// open makes the client of account a with the credentials of its profile,
// or of the next profile of the account when they are refused.
func (cov *coverage) open(ctx context.Context, a platform.ReachAccount) (*client, error) {
	cov.mu.Lock()
	creds := cov.creds
	cov.mu.Unlock()
	var first error
	for _, name := range a.Profiles {
		cred := creds[name]
		if cred == nil {
			continue
		}
		if _, err := cred.GetCredentials(); err != nil {
			err = wrapErr("credentials of aliyun CLI profile "+name, err)
			if first == nil {
				first = err
			}
			continue
		}
		return cov.accountClient(a.ID, name, a.Region, cred), nil
	}
	if first == nil {
		first = fmt.Errorf("%w: no aliyun CLI profile reaches account %s any more", platform.ErrNotFound, a.ID)
	}
	return nil, first
}

// multi reports whether the lists and lookups of the client cover several
// accounts: a client of a login of several accounts that is not bound to
// one.
func (c *client) multi() bool { return c.cov != nil && !c.pinned }

// label names the login of the client: "aliyun/<profile>".
func (c *client) label() string {
	if c.cov == nil {
		return string(platform.Aliyun)
	}
	return c.cov.label()
}

// enabledAccounts are the accounts the syncs, lists and lookups of a login
// of several accounts cover, by id: every account a profile of the CLI
// config reaches but the disabled ones. The profiles whose account is not
// known are left out, with a note once per run.
func (c *client) enabledAccounts(ctx context.Context) ([]platform.ReachAccount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.cov == nil {
		return []platform.ReachAccount{{ID: c.account, Region: c.region}}, nil
	}
	all, _, err := c.cov.resolve(ctx, false, true)
	if err != nil {
		return nil, err
	}
	if unknown := c.cov.takeNote(); len(unknown) > 0 {
		output.Notef("%s", platform.UnknownReachNote(c.label(), "aliyun CLI profile", unknown))
	}
	var out []platform.ReachAccount
	for _, a := range all {
		if !c.cov.isDisabled(a.ID) {
			out = append(out, a)
		}
	}
	return out, nil
}

// sweep are the accounts a list or lookup of the client reads: its own
// account for a client bound to one, the enabled accounts otherwise.
func (c *client) sweep(ctx context.Context) ([]platform.ReachAccount, error) {
	if !c.multi() {
		return []platform.ReachAccount{{ID: c.account, Profile: c.cliProfile, Profiles: []string{c.cliProfile}, Region: c.region}}, nil
	}
	return c.enabledAccounts(ctx)
}

// inAccount returns the client of account id of the login, bound to it. An
// id the login does not reach is not found. A client of one account is
// returned as it is (another account is not found).
func (c *client) inAccount(ctx context.Context, id string) (*client, error) {
	if c.cov == nil || (c.pinned && id == c.account) {
		if id != "" && c.account != "" && id != c.account {
			return nil, fmt.Errorf("%w: Alibaba Cloud account %s is not the account of %s (%s)", platform.ErrNotFound, id, c.label(), c.account)
		}
		return c, nil
	}
	cov := c.cov
	cov.mu.Lock()
	if cached := cov.clients[id]; cached != nil {
		cov.mu.Unlock()
		return cached, nil
	}
	cov.mu.Unlock()
	accounts, _, err := cov.resolve(ctx, false, true)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(accounts, func(a platform.ReachAccount) bool { return a.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("%w: no aliyun CLI profile of %s reaches account %s (polyctl aliyun account list shows the accounts)", platform.ErrNotFound, c.label(), id)
	}
	out, err := cov.open(ctx, accounts[i])
	if err != nil {
		return nil, err
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.clients == nil {
		cov.clients = map[string]*client{}
	}
	if cached := cov.clients[id]; cached != nil {
		return cached, nil
	}
	cov.clients[id] = out
	return out, nil
}

// scopeOver is the shared account scope of the accounts given.
func (c *client) scopeOver(accounts []platform.ReachAccount) app.AccountScope[*client] {
	return app.AccountScope[*client]{
		Label: c.label(), Flag: accountFlagArg, Accounts: accounts,
		Open: c.inAccount,
		Who:  func(ac *client) (string, string) { return ac.cliProfile, ac.account },
		Warn: output.Notef,
	}
}

// accountFlagArg is the flag that names an account, with what it takes.
const accountFlagArg = "--account <cli-profile|account-id>"

// noAccounts is the error of a login of several accounts that reaches none
// that is enabled.
func (c *client) noAccounts() error {
	return fmt.Errorf("%w: no aliyun CLI profile of %s reaches an enabled account", platform.ErrUnauthorized, c.label())
}

// profileFlagOf is " --profile <name>" for the login of the client.
func profileFlagOf(c *client) string {
	if c.cov == nil || c.cov.profile == "" {
		return ""
	}
	return " --profile " + c.cov.profile
}

// eachAccount runs fn with the client of every account the client covers
// and returns the rows of all of them, each stamped with its account, for
// the inventory (app.SyncAccounts): an account that fails keeps its rows.
func (c *client) eachAccount(ctx context.Context, fn func(ctx context.Context, ac *client) ([]platform.Resource, error)) ([]platform.Resource, error) {
	if !c.multi() {
		res, err := fn(ctx, c)
		return c.stamp(res, err)
	}
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	return app.SyncAccounts(ctx, c.scopeOver(accounts), c.noAccounts(), func(id string, err error) error {
		return fmt.Errorf("%w (if the account is not to be used any more: polyctl aliyun account disable %s%s)", err, id, profileFlagOf(c))
	}, func(ctx context.Context, ac *client) ([]platform.Resource, error) {
		res, err := fn(ctx, ac)
		return ac.stamp(res, err)
	})
}

// sweepAccounts is a list read live over every account c covers.
func sweepAccounts[T any](ctx context.Context, c *client, fn func(ctx context.Context, ac *client) ([]T, error)) ([]T, error) {
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return nil, c.noAccounts()
	}
	return app.SweepAccounts(ctx, c.scopeOver(accounts), fn)
}

// oneAccount moves c to the one account a command works in (what: "the
// new instance"): c as it is when it is bound to one account (--account,
// a login of one account); the account an earlier step of the run settled
// on (the account whose inventory holds what the command names); else the
// only enabled account, else the one chosen from a list on a terminal,
// exit code 5 in scripts (app.NewAccount).
func oneAccount(ctx context.Context, rt *app.Runtime, c *client, what string) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	if id := rt.SettledAccount(platform.Aliyun, c.cov.profile); id != "" {
		return c.inAccount(ctx, id)
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	ac, err := app.NewAccount(ctx, rt, c.scopeOver(accounts), what, c.noAccounts())
	if err == nil {
		rt.SettleAccount(platform.Aliyun, c.cov.profile, ac.account)
	}
	return ac, err
}

// findAccount moves c to the enabled account that holds what named ref,
// which exists tells (app.FindAccount): c as it is when it is bound to one
// account.
func findAccount(ctx context.Context, rt *app.Runtime, c *client, what, ref string, exists func(ctx context.Context, ac *client) (bool, error)) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	if id := rt.SettledAccount(platform.Aliyun, c.cov.profile); id != "" {
		return c.inAccount(ctx, id)
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	ac, err := app.FindAccount(ctx, rt, c.scopeOver(accounts), what, ref, exists)
	if err == nil {
		rt.SettleAccount(platform.Aliyun, c.cov.profile, ac.account)
	}
	return ac, err
}

// accountRowsOf are the rows of account list of a login of several
// accounts: every account the profiles of the CLI config reach (asked
// again with refresh), each enabled unless it is disabled, the disabled
// ones no profile reaches any more, and the profiles polyctl cannot use
// or whose account is not known, with the reason.
func accountRowsOf(ctx context.Context, cov *coverage, refresh bool) ([]app.AccountRow, error) {
	accounts, unknown, err := cov.resolve(ctx, refresh, true)
	if err != nil {
		return nil, err
	}
	var rows []app.AccountRow
	seen := map[string]bool{}
	for _, a := range accounts {
		region := a.Region
		if cov.region != "" {
			region = cov.region
		}
		rows = append(rows, app.AccountRow{ID: a.ID, Profile: a.Profile, Profiles: a.Profiles, Region: region, Enabled: !cov.isDisabled(a.ID)})
		seen[a.ID] = true
	}
	for _, id := range cov.disabled {
		if !seen[id] {
			rows = append(rows, app.AccountRow{ID: id, Profiles: []string{}, Hidden: true})
		}
	}
	cov.mu.Lock()
	off := append(append([]platform.ReachState(nil), cov.unusable...), unknown...)
	cov.mu.Unlock()
	sort.Slice(off, func(i, j int) bool { return off[i].Name < off[j].Name })
	for _, p := range off {
		why := p.Error
		if why == "" {
			why = "not checked"
		}
		rows = append(rows, app.AccountRow{Profile: p.Name, Profiles: []string{p.Name}, Region: p.Region, Unusable: why})
	}
	return rows, nil
}

// errNoCLIConfig tells whether err is the absence of an aliyun CLI config
// or of a profile in it.
func errNoCLIConfig(err error) bool { return errors.Is(err, platform.ErrNotFound) }
