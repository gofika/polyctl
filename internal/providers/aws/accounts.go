package aws

import (
	"context"
	"slices"
	"sort"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/platform"
)

// An AWS login with method=profile covers every AWS account the profiles
// of the shared files reach (~/.aws/config and ~/.aws/credentials, or the
// files AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE name), read when
// used: a profile added later is covered without a new login. All of them
// are enabled unless the user disabled them; only the disabled ones are
// stored, by account id, as the metadata "disabled_accounts". No account is
// a default: a create asks for its account (newAccount). The metadata
// "aws_profile" is the home profile of the login: the one it checked, whose
// credentials the opened client holds until a command moves it to an
// account (whoami answers for it). Earlier versions made it the default
// profile; its account is enabled or disabled like any other.
//
// Which account a profile reaches is asked of sts GetCallerIdentity and
// remembered in the memo of the login (the inventory database), so that a
// command does not ask every profile each time and the commands that read
// the inventory alone know the accounts too. Several profiles that reach
// one account (two roles in it) cover it once; the profile used for it is
// the first by name whose last check succeeded (accountsOf), whatever the
// home profile is.
//
// The logins with method=sso and method=keys reach one account. They are
// a source of one reach (singleSource); a later source could list the
// accounts and roles of an Identity Center session the same way.

// metaDisabledAccounts is the metadata key of the disabled accounts of a
// profile login: comma-separated account ids.
const metaDisabledAccounts = "disabled_accounts"

// reach is one way to reach an AWS account: a profile of the shared files,
// or the credentials of an sso or keys login.
type reach struct {
	// name is the profile name (empty for a login without profiles).
	name string
	// account is the account the reach is known to be in without asking
	// ("" for a profile of the shared files).
	account string
	// load returns the configuration of the reach.
	load func(ctx context.Context) (awssdk.Config, error)
}

// accountSource lists the reaches of a login. multi is false for a login
// that reaches one account, whatever reaches says.
type accountSource interface {
	reaches(ctx context.Context) ([]reach, error)
	multi() bool
}

// profileSource reaches through the profiles of the shared files, with
// the region of the login when it was set (override), else the region of
// each profile.
type profileSource struct {
	region   string
	override bool
}

func (s profileSource) reaches(context.Context) ([]reach, error) {
	var out []reach
	for _, p := range sharedProfiles() {
		name := p.name
		out = append(out, reach{name: name, load: func(ctx context.Context) (awssdk.Config, error) {
			return loadSharedConfig(ctx, name, s.region, s.override)
		}})
	}
	return out, nil
}

func (profileSource) multi() bool { return true }

// singleSource is the one reach of an sso or keys login.
type singleSource struct{ r reach }

func (s singleSource) reaches(context.Context) ([]reach, error) { return []reach{s.r}, nil }
func (singleSource) multi() bool                                { return false }

// memoProfile is what the memo holds of one profile (platform.ReachState).
type memoProfile = platform.ReachState

// readAccountsMemo decodes the memo of the accounts.
func readAccountsMemo(ctx context.Context, m platform.Memo) map[string]memoProfile {
	return platform.ReadReachMemo(ctx, m)
}

// callerAccount asks sts which account cfg reaches. Tests replace it.
var callerAccount = func(ctx context.Context, cfg awssdk.Config) (string, error) {
	out, err := newSTS(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", mapErr(err)
	}
	return awssdk.ToString(out.Account), nil
}

// checkReach finds the account of a reach and its region.
func checkReach(ctx context.Context, r reach) (memoProfile, error) {
	cfg, err := r.load(ctx)
	if err != nil {
		return memoProfile{}, err
	}
	account, err := callerAccount(ctx, cfg)
	if err != nil {
		return memoProfile{Region: cfg.Region}, err
	}
	return memoProfile{Account: account, Region: cfg.Region}, nil
}

// resolveProfiles tells, for every profile of the shared files, the account
// it reaches (platform.ResolveReaches).
func resolveProfiles(ctx context.Context, rs []reach, m platform.Memo, refresh, live bool) []memoProfile {
	names := make([]string, len(rs))
	for i, r := range rs {
		names[i] = r.name
	}
	return platform.ResolveReaches(ctx, names, m, refresh, live, func(ctx context.Context, name string) (platform.ReachState, error) {
		i := slices.IndexFunc(rs, func(r reach) bool { return r.name == name })
		return checkReach(ctx, rs[i])
	})
}

// awsAccount is one AWS account a login covers (platform.ReachAccount).
type awsAccount = platform.ReachAccount

// accountsOf groups the profiles by the account they reach
// (platform.GroupReaches).
func accountsOf(profiles []memoProfile) (accounts []awsAccount, unknown []memoProfile) {
	return platform.GroupReaches(profiles)
}

// disabledAccounts returns the disabled accounts of a profile login from
// its metadata, sorted.
func disabledAccounts(meta map[string]string) []string {
	out := splitAccounts(meta[metaDisabledAccounts])
	sort.Strings(out)
	return out
}

// splitAccounts splits a comma-separated list of account ids, dropping
// blanks and repeats.
func splitAccounts(s string) []string { return platform.SplitIDs(s) }

// coverage is what the clients of one opened login share, whatever account
// each is bound to (inAccount, pin): where its accounts come from, which
// ones are disabled, and what one run learned about them.
type coverage struct {
	// profile names the polyctl profile in messages.
	profile string
	src     accountSource
	// def is the home profile of a profile login (aws_profile).
	def string
	// disabled are the account ids the user disabled.
	disabled []string
	// region is the region of the login when it was set explicitly: it
	// applies to every account. "" uses the region of each profile.
	region string
	memo   platform.Memo
	// defClient is the client of the home profile, which Open returns.
	defClient *client

	mu sync.Mutex
	// resolved, accounts and unknown are what resolve found, once per
	// run (again with refresh).
	resolved bool
	accounts []awsAccount
	unknown  []memoProfile
	noted    bool
	// clients are the clients of the accounts, by id.
	clients map[string]*client
	// zones and domains map the hosted zones and the registered domains a
	// run listed to their account (forZone, forDomain).
	zones   map[string]string
	domains map[string]string
}

// resolve finds the accounts of the login (resolveProfiles, accountsOf),
// once per run; refresh asks every profile again, live false asks none.
func (cov *coverage) resolve(ctx context.Context, refresh, live bool) ([]awsAccount, []memoProfile, error) {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.resolved && !refresh {
		return cov.accounts, cov.unknown, nil
	}
	rs, err := cov.src.reaches(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !cov.src.multi() {
		// One reach whose account is known, or asked by the client.
		cov.accounts, cov.unknown, cov.resolved = nil, nil, true
		if len(rs) == 1 && rs[0].account != "" {
			cov.accounts = []awsAccount{{ID: rs[0].account, Profile: rs[0].name, Profiles: []string{rs[0].name}}}
		}
		return cov.accounts, nil, nil
	}
	profiles := resolveProfiles(ctx, rs, cov.memo, refresh, live)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	cov.accounts, cov.unknown = accountsOf(profiles)
	cov.resolved = true
	return cov.accounts, cov.unknown, nil
}

// account returns the account of id, as resolve found it.
func (cov *coverage) account(id string) (awsAccount, bool) {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	for _, a := range cov.accounts {
		if a.ID == id {
			return a, true
		}
	}
	return awsAccount{}, false
}

// isDisabled reports whether the user disabled account id.
func (cov *coverage) isDisabled(id string) bool {
	return cov != nil && slices.Contains(cov.disabled, id)
}

// takeNote returns the profiles whose account is not known, once per run:
// the note about them is printed once.
func (cov *coverage) takeNote() []memoProfile {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.noted || len(cov.unknown) == 0 {
		return nil
	}
	cov.noted = true
	return cov.unknown
}

// remember records the account of a hosted zone (kind "zone") or of a
// registered domain ("domain") a run listed.
func (cov *coverage) remember(kind, key, account string) {
	if cov == nil || account == "" {
		return
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	m := &cov.zones
	if kind == "domain" {
		m = &cov.domains
	}
	if *m == nil {
		*m = map[string]string{}
	}
	(*m)[key] = account
}

// recall is the account remember recorded, "" when none.
func (cov *coverage) recall(kind, key string) string {
	if cov == nil {
		return ""
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if kind == "domain" {
		return cov.domains[key]
	}
	return cov.zones[key]
}

// unknownNote is the note about profiles whose account is not known.
func unknownNote(label string, unknown []memoProfile) string {
	return platform.UnknownReachNote(label, "AWS profile", unknown)
}
