package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/platform"
)

// An AWS login with method=profile covers every AWS account the profiles
// of the shared files reach (~/.aws/config and ~/.aws/credentials, or the
// files AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE name), read when
// used: a profile added later is covered without a new login. All of them
// are enabled unless the user disabled them; only the disabled ones are
// stored, by account id, as the metadata "disabled_accounts", next to the
// default profile, "aws_profile", whose account is the default account and
// always enabled.
//
// Which account a profile reaches is asked of sts GetCallerIdentity and
// remembered in the memo of the login (the inventory database), so that a
// command does not ask every profile each time and the commands that read
// the inventory alone know the accounts too. Several profiles that reach
// one account (two roles in it) cover it once; the profile used for it is
// the default profile when it reaches it, else the first by name whose last
// check succeeded (accountsOf).
//
// The logins with method=sso and method=keys reach one account. They are
// a source of one reach (singleSource); a later source could list the
// accounts and roles of an Identity Center session the same way.

// metaDisabledAccounts is the metadata key of the disabled accounts of a
// profile login: comma-separated account ids.
const metaDisabledAccounts = "disabled_accounts"

const (
	// accountsMemoKey is the key of the memo that holds what each profile
	// of the shared files reaches.
	accountsMemoKey = "accounts"
	// accountTTL is how long the account a profile reaches is taken from
	// the memo without asking again.
	accountTTL = 24 * time.Hour
	// resolveConcurrency bounds the profiles asked at the same time, and
	// resolveTimeout the time one may take (a credential_process that
	// hangs, an endpoint that does not answer).
	resolveConcurrency = 8
	resolveTimeout     = 15 * time.Second
)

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

// memoProfile is what the memo holds of one profile: the account it
// reached and its region at the last check, and the error of the last
// check that failed (the account then is the last one known).
type memoProfile struct {
	Name      string    `json:"name"`
	Account   string    `json:"account,omitempty"`
	Region    string    `json:"region,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

type accountsMemo struct {
	Profiles []memoProfile `json:"profiles"`
}

// readAccountsMemo decodes the memo of the accounts; nothing stored, or
// something that does not decode, is an empty memo.
func readAccountsMemo(ctx context.Context, m platform.Memo) map[string]memoProfile {
	out := map[string]memoProfile{}
	if m == nil {
		return out
	}
	v, _, ok, err := m.Get(ctx, accountsMemoKey)
	if err != nil || !ok {
		return out
	}
	var am accountsMemo
	if json.Unmarshal([]byte(v), &am) != nil {
		return out
	}
	for _, p := range am.Profiles {
		out[p.Name] = p
	}
	return out
}

// writeAccountsMemo stores the profiles, sorted by name. It is best
// effort: a memo that cannot be written is asked again next time.
func writeAccountsMemo(ctx context.Context, m platform.Memo, profiles map[string]memoProfile) {
	if m == nil {
		return
	}
	am := accountsMemo{Profiles: make([]memoProfile, 0, len(profiles))}
	for _, p := range profiles {
		am.Profiles = append(am.Profiles, p)
	}
	sort.Slice(am.Profiles, func(i, j int) bool { return am.Profiles[i].Name < am.Profiles[j].Name })
	b, err := json.Marshal(am)
	if err != nil {
		return
	}
	_ = m.Put(ctx, accountsMemoKey, string(b))
}

// callerAccount asks sts which account cfg reaches. Tests replace it.
var callerAccount = func(ctx context.Context, cfg awssdk.Config) (string, error) {
	out, err := newSTS(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", mapErr(err)
	}
	return awssdk.ToString(out.Account), nil
}

// checkReach finds the account of a reach and its region, within
// resolveTimeout.
func checkReach(ctx context.Context, r reach) (memoProfile, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	cfg, err := r.load(ctx)
	if err != nil {
		return memoProfile{}, err
	}
	account, err := callerAccount(ctx, cfg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("no answer within %s", resolveTimeout)
		}
		return memoProfile{Region: cfg.Region}, err
	}
	return memoProfile{Account: account, Region: cfg.Region}, nil
}

// resolveProfiles tells, for every profile of the shared files, the account
// it reaches. The memo answers for a profile checked within accountTTL;
// the others are asked live (all of them with refresh), unless live is
// false (--offline), several at a time. A profile whose check fails keeps
// the account last known, with the error. The memo is written back when
// something was asked, without the profiles the files no longer hold.
func resolveProfiles(ctx context.Context, rs []reach, m platform.Memo, refresh, live bool) []memoProfile {
	memo := readAccountsMemo(ctx, m)
	now := time.Now()
	var ask []int
	out := make([]memoProfile, len(rs))
	for i, r := range rs {
		p, ok := memo[r.name]
		p.Name = r.name
		out[i] = p
		if live && (refresh || !ok || now.Sub(p.CheckedAt) > accountTTL) {
			ask = append(ask, i)
		}
	}
	changed := len(memo) != len(rs)
	if len(ask) > 0 {
		names := make([]string, len(ask))
		for k, i := range ask {
			names[k] = rs[i].name
		}
		results := platform.RunEach(ctx, names, resolveConcurrency, func(ctx context.Context, name string) ([]memoProfile, error) {
			i := slices.IndexFunc(rs, func(r reach) bool { return r.name == name })
			p, err := checkReach(ctx, rs[i])
			return []memoProfile{p}, err
		})
		for k, i := range ask {
			res := results[k]
			p := out[i]
			p.CheckedAt = time.Now().UTC()
			switch {
			case res.Err != nil:
				p.Error = res.Err.Error()
				if len(res.Res) == 1 && res.Res[0].Region != "" {
					p.Region = res.Res[0].Region
				}
			default:
				got := res.Res[0]
				p.Account, p.Region, p.Error = got.Account, got.Region, ""
			}
			out[i] = p
		}
		changed = true
	}
	if changed && ctx.Err() == nil {
		keep := make(map[string]memoProfile, len(out))
		for _, p := range out {
			keep[p.Name] = p
		}
		writeAccountsMemo(ctx, m, keep)
	}
	return out
}

// awsAccount is one AWS account a login covers.
type awsAccount struct {
	id string
	// profile is the profile used for the account; profiles are every
	// profile that reaches it, profile first and the others by name.
	profile  string
	profiles []string
	region   string
}

// others are the profiles of the account but the one used.
func (a awsAccount) others() []string {
	if len(a.profiles) < 2 {
		return nil
	}
	return a.profiles[1:]
}

// accountsOf groups the profiles by the account they reach. The profile
// used for an account is def, when it reaches it, else the first by name
// whose last check succeeded, else the first by name. The accounts come
// with the default account first, then by id. Profiles whose account is not
// known are returned apart.
func accountsOf(profiles []memoProfile, def string) (accounts []awsAccount, unknown []memoProfile) {
	byID := map[string][]memoProfile{}
	for _, p := range profiles {
		if p.Account == "" {
			unknown = append(unknown, p)
			continue
		}
		byID[p.Account] = append(byID[p.Account], p)
	}
	defAccount := ""
	for id, ps := range byID {
		sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
		chosen := slices.IndexFunc(ps, func(p memoProfile) bool { return p.Name == def })
		if chosen < 0 {
			chosen = slices.IndexFunc(ps, func(p memoProfile) bool { return p.Error == "" })
		}
		if chosen < 0 {
			chosen = 0
		}
		if ps[chosen].Name == def {
			defAccount = id
		}
		a := awsAccount{id: id, profile: ps[chosen].Name, region: ps[chosen].Region, profiles: []string{ps[chosen].Name}}
		for i, p := range ps {
			if i != chosen {
				a.profiles = append(a.profiles, p.Name)
			}
		}
		accounts = append(accounts, a)
	}
	sort.Slice(accounts, func(i, j int) bool {
		if (accounts[i].id == defAccount) != (accounts[j].id == defAccount) {
			return accounts[i].id == defAccount
		}
		return accounts[i].id < accounts[j].id
	})
	return accounts, unknown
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
func splitAccounts(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// coverage is what the clients of one opened login share, whatever account
// each is bound to (inAccount, pin): where its accounts come from, which
// ones are disabled, and what one run learned about them.
type coverage struct {
	// profile names the polyctl profile in messages.
	profile string
	src     accountSource
	// def is the default profile of a profile login (aws_profile).
	def string
	// disabled are the account ids the user disabled.
	disabled []string
	// region is the region of the login when it was set explicitly: it
	// applies to every account. "" uses the region of each profile.
	region string
	memo   platform.Memo
	// defClient is the client of the default profile, which Open returns.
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
			cov.accounts = []awsAccount{{id: rs[0].account, profile: rs[0].name, profiles: []string{rs[0].name}}}
		}
		return cov.accounts, nil, nil
	}
	profiles := resolveProfiles(ctx, rs, cov.memo, refresh, live)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	cov.accounts, cov.unknown = accountsOf(profiles, cov.def)
	cov.resolved = true
	return cov.accounts, cov.unknown, nil
}

// account returns the account of id, as resolve found it.
func (cov *coverage) account(id string) (awsAccount, bool) {
	cov.mu.Lock()
	defer cov.mu.Unlock()
	for _, a := range cov.accounts {
		if a.id == id {
			return a, true
		}
	}
	return awsAccount{}, false
}

// isDisabled reports whether the user disabled account id. The default
// account is never disabled, even when the list names it (a hand edit).
func (cov *coverage) isDisabled(id string) bool {
	if cov == nil || !slices.Contains(cov.disabled, id) {
		return false
	}
	if cov.defClient != nil {
		accountMu.Lock()
		def := cov.defClient.account
		accountMu.Unlock()
		if def == id {
			return false
		}
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	return !slices.ContainsFunc(cov.accounts, func(a awsAccount) bool { return a.id == id && a.profile == cov.def })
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

// unknownNote is the note about profiles whose account is not known: their
// names and why, and that they are left out.
func unknownNote(label string, unknown []memoProfile) string {
	parts := make([]string, 0, len(unknown))
	for _, p := range unknown {
		why := p.Error
		if why == "" {
			why = "not checked"
		}
		parts = append(parts, p.Name+" ("+why+")")
	}
	return fmt.Sprintf("note: %s: %d AWS profile(s) left out, their account is not known: %s", label, len(unknown), strings.Join(parts, "; "))
}
