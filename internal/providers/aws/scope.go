package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

// An AWS command works on the enabled accounts of its login, or on the one
// account --account names. A scope is one login and one account of it;
// lookups that search several logins search their scopes.

// accountFlagHelp is the usage text of --account.
const accountFlagHelp = "AWS account of this call, by AWS profile or id; may be a disabled one"

// addAccountFlag adds --account to a command and everything below it.
func addAccountFlag(rt *app.Runtime, cmd *cobra.Command) {
	app.AddAccountFlag(rt, cmd, accountFlagHelp)
	if rt != nil {
		// A list with --account covers the profiles that know the account.
		rt.SetPinKnower(platform.AWS, func(ctx context.Context, profile string) bool {
			if rt.PinnedAccount() == "" {
				return true
			}
			l, err := loginOf(ctx, rt, profile)
			return err == nil && l.reaches(l.pinnedID(rt))
		})
	}
}

// loginInfo is what the config and the memo tell of a profile's AWS login,
// without the network.
type loginInfo struct {
	profile string
	method  string
	// home is the home profile of a profile login (see accounts.go),
	// homeAccount its account when known, and the account of an sso or
	// keys login. A row stored before rows carried their account is of it.
	home, homeAccount string
	disabled          []string
	// accounts are the accounts the memo knows (a profile login), by id.
	accounts []awsAccount
}

// multi reports whether the login covers several accounts.
func (l loginInfo) multi() bool { return l.method == methodProfile }

// loginOf reads a profile's AWS login from the config and its memo.
func loginOf(ctx context.Context, rt *app.Runtime, profile string) (loginInfo, error) {
	cfg, err := rt.Config()
	if err != nil {
		return loginInfo{}, err
	}
	a, err := cfg.Account(profile, platform.AWS)
	if err != nil {
		return loginInfo{}, fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	l := loginInfo{profile: profile, method: a.Metadata[metaMethod]}
	switch l.method {
	case methodProfile:
		l.home = a.Metadata[metaAWSProfile]
		if l.home == "" {
			l.home = "default"
		}
		l.disabled = disabledAccounts(a.Metadata)
		memo := readAccountsMemo(ctx, rt.Memo(platform.AWS, profile))
		ps := make([]memoProfile, 0, len(memo))
		for _, p := range memo {
			ps = append(ps, p)
		}
		l.accounts, _ = accountsOf(ps)
		if p, ok := memo[l.home]; ok {
			l.homeAccount = p.Account
		}
	default:
		// sso, and keys whose account was recorded.
		l.homeAccount = a.Metadata[metaAccountID]
	}
	return l, nil
}

// accountOfProfile is the account the memo says an AWS profile reaches.
func (l loginInfo) accountOfProfile(name string) (string, bool) {
	for _, a := range l.accounts {
		if slices.Contains(a.Profiles, name) {
			return a.ID, true
		}
	}
	return "", false
}

// reaches reports whether the login reaches account id, by what the config
// and the memo know.
func (l loginInfo) reaches(id string) bool {
	if id == "" {
		return false
	}
	if id == l.homeAccount {
		return true
	}
	return slices.ContainsFunc(l.accounts, func(a awsAccount) bool { return a.ID == id })
}

// cell names an account in a table: the profile used for it, else its id.
func (l loginInfo) cell(account string) string {
	if account == "" {
		account = l.homeAccount
	}
	for _, a := range l.accounts {
		if a.ID == account {
			return a.Profile
		}
	}
	return account
}

// pinnedID is the account --account names, resolved without the network
// (a profile name the memo knows, an account id): "" without --account.
// A name the memo does not know is returned as it is.
func (l loginInfo) pinnedID(rt *app.Runtime) string {
	ref := rt.PinnedAccount()
	if ref == "" {
		return ""
	}
	if id, ok := l.accountOfProfile(ref); ok {
		return id
	}
	return ref
}

// keepAccount reports whether a cached row of account ("" for a row stored
// before rows carried it: the account of the home profile) is in the scope of the
// call: the account of --account with it, any account that is not disabled
// without it. A row of a disabled account is out of scope: the account may
// have been disabled while the set that holds the row is still fresh. It
// reads the config and the memo alone, so it holds with --offline too.
func keepAccount(ctx context.Context, rt *app.Runtime, profile, account string) bool {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return true
	}
	return l.keeps(rt, account)
}

func (l loginInfo) keeps(rt *app.Runtime, account string) bool {
	if account == "" {
		account = l.homeAccount
	}
	if pin := l.pinnedID(rt); pin != "" {
		return account == pin || (account == "" && pin == l.homeAccount)
	}
	return account == "" || !slices.Contains(l.disabled, account)
}

// pinAccount binds the client of a login to the account --account names:
// an AWS profile of the shared files (names win over ids), whose
// credentials are then used, or an account id. A name or id the login
// does not reach is not found (exit code 4); a login of one account (sso,
// keys) only takes its own account.
func pinAccount(ctx context.Context, rt *app.Runtime, c *client, profile string) (*client, error) {
	ref := rt.PinnedAccount()
	if ref == "" {
		return c, nil
	}
	if c.cov == nil || !c.cov.src.multi() {
		if own := c.ownerAccount(ctx); own != "" && ref == own {
			return c.bound(), nil
		}
		return nil, fmt.Errorf("%w: --account %s: the login of aws/%s reaches one account (%s); name it, or leave --account out", platform.ErrNotFound, ref, profile, c.ownerAccount(ctx))
	}
	accounts, _, err := c.cov.resolve(ctx, false, true)
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		i := slices.Index(a.Profiles, ref)
		switch {
		case i == 0:
			return c.inAccount(ctx, a.ID)
		case i > 0:
			// Another profile of the account: its credentials, for this
			// call.
			return c.cov.open(ctx, awsAccount{ID: a.ID, Profile: ref, Profiles: []string{ref}, Region: a.Region})
		}
	}
	if isAccountID(ref) {
		return c.inAccount(ctx, ref)
	}
	return nil, fmt.Errorf("%w: --account %s: no AWS profile of the shared files is named so, and it is not an account id (polyctl aws account list%s shows the accounts)", platform.ErrNotFound, ref, profileFlagOf(c))
}

// scope is one login and one account of it. c is the client of that
// account.
type scope struct {
	profile string
	account string
	c       *client
}

func (s scope) String() string { return "aws/" + s.profile + " account " + s.label() }

// label names the account of the scope: its profile, else its id.
func (s scope) label() string {
	if s.c != nil && s.c.awsProfile != "" && s.c.cov != nil && s.c.cov.src.multi() {
		return s.c.awsProfile + " (" + s.account + ")"
	}
	return s.account
}

// awsScopes returns the scopes of the call: every enabled account of every
// AWS login selected by --profile, or, with --account, that account.
func awsScopes(ctx context.Context, rt *app.Runtime) ([]scope, error) {
	accounts, err := awsAccounts(rt)
	if err != nil {
		return nil, err
	}
	return scopesOf(ctx, rt, accounts)
}

// scopesOf opens each login once and returns one scope for every account
// its lookups read (sweep).
func scopesOf(ctx context.Context, rt *app.Runtime, logins []config.AccountRef) ([]scope, error) {
	var out []scope
	var notReached error
	for _, a := range logins {
		c, err := openProfile(ctx, rt, a.Profile)
		if err != nil {
			// --account names an account of one login: the others are
			// left out, unless none reaches it.
			if rt.PinnedAccount() != "" && len(logins) > 1 && errors.Is(err, platform.ErrNotFound) {
				notReached = err
				continue
			}
			return nil, err
		}
		accounts, err := c.sweep(ctx)
		if err != nil {
			return nil, err
		}
		for _, acc := range accounts {
			ac, err := c.inAccount(ctx, acc.ID)
			if err != nil {
				rt.Infof("warning: aws/%s account %s: %v", a.Profile, acc.ID, err)
				continue
			}
			out = append(out, scope{profile: a.Profile, account: acc.ID, c: ac})
		}
	}
	if len(out) == 0 && notReached != nil {
		return nil, notReached
	}
	return out, nil
}

// scopeOf returns the scope of one account of a login: the account a
// cached row names ("" for the account of the home profile).
func scopeOf(ctx context.Context, rt *app.Runtime, profile, account string) (scope, error) {
	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return scope{}, err
	}
	ac, err := c.inAccount(ctx, account)
	if err != nil {
		return scope{}, err
	}
	return scope{profile: profile, account: ac.ownerAccount(ctx), c: ac}, nil
}

// openLogin opens the client of the selected profile's login without
// --account: the client that refreshes a resource set of the inventory,
// which holds the rows of every enabled account whatever account a call
// names (its lists then keep the rows of that account).
func openLogin(ctx context.Context, rt *app.Runtime) (*client, error) {
	profile, err := rt.ProfileFor(platform.AWS)
	if err != nil {
		return nil, err
	}
	c, _, err := rt.Open(ctx, profile, platform.AWS)
	if err != nil {
		return nil, err
	}
	ac, ok := c.(*client)
	if !ok {
		return nil, fmt.Errorf("unexpected AWS client type %T", c)
	}
	return ac, nil
}

// openAccount opens the client of account (an id, from an ARN or a cached
// row) of a profile's login: that account in a login of several accounts,
// unless --account names one; the client of openProfile otherwise.
func openAccount(ctx context.Context, rt *app.Runtime, profile, account string) (*client, error) {
	if account == "" || rt.PinnedAccount() != "" {
		return openProfile(ctx, rt, profile)
	}
	if l, err := loginOf(ctx, rt, profile); err != nil || !l.multi() {
		return openProfile(ctx, rt, profile)
	}
	sc, err := scopeOf(ctx, rt, profile, account)
	if err != nil {
		return nil, err
	}
	return sc.c, nil
}

// accountDisabled reports whether account is a disabled account of a
// profile's login: its rows are not stored.
func accountDisabled(ctx context.Context, rt *app.Runtime, profile, account string) bool {
	l, err := loginOf(ctx, rt, profile)
	return err == nil && account != "" && slices.Contains(l.disabled, account)
}

// ambiguityHint names the flags that choose among candidates that differ
// in their login, their account or their region: only the flags whose
// value differs are named.
func ambiguityHint(profiles, accounts, regions []string, alt string) string {
	distinct := func(vs []string) bool {
		for _, v := range vs[1:] {
			if v != vs[0] {
				return true
			}
		}
		return false
	}
	var flags []string
	if len(profiles) > 1 && distinct(profiles) {
		flags = append(flags, "--profile <name>")
	}
	if len(accounts) > 1 && distinct(accounts) {
		flags = append(flags, "--account <aws-profile|account-id>")
	}
	if len(regions) > 1 && distinct(regions) {
		flags = append(flags, "--region <region>")
	}
	switch {
	case len(flags) == 0 && alt != "":
		return "pass " + alt + " to choose"
	case len(flags) == 0:
		return "name it by what tells the candidates apart"
	case alt != "":
		return "pass " + strings.Join(flags, " or ") + ", or " + alt + ", to choose"
	}
	return "pass " + strings.Join(flags, " or ") + " to choose"
}
