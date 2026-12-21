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
			return err == nil && l.Reaches(l.PinnedID(rt))
		})
	}
}

// loginInfo is what the config and the memo tell of a profile's AWS login,
// without the network (app.LoginAccounts). home is the home profile of a
// profile login (see accounts.go); HomeAccount is its account when known,
// and the account of a console or keys login.
type loginInfo struct {
	app.LoginAccounts
	profile string
	method  string
	home    string
	// The access key polyctl created with a console sign-in, its IAM user
	// and keyCreatedByConsole.
	key, iamUser, keyCreatedBy string
}

// multi reports whether the login covers several accounts.
func (l loginInfo) multi() bool { return l.Multi }

// loginOf reads a profile's AWS login from the config and its memo.
func loginOf(ctx context.Context, rt *app.Runtime, profile string) (loginInfo, error) {
	cfg, err := rt.Config()
	if err != nil {
		return loginInfo{}, err
	}
	a, err := cfg.Account(profile, platform.AWS)
	if err != nil {
		return loginInfo{}, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
	}
	l := loginInfo{profile: profile, method: a.Metadata[metaMethod]}
	switch l.method {
	case methodProfile:
		l.Multi = true
		l.home = a.Metadata[metaAWSProfile]
		if l.home == "" {
			l.home = "default"
		}
		l.Disabled = disabledAccounts(a.Metadata)
		memo := readAccountsMemo(ctx, rt.Memo(platform.AWS, profile))
		ps := make([]memoProfile, 0, len(memo))
		for _, p := range memo {
			ps = append(ps, p)
		}
		l.Accounts, _ = accountsOf(ps)
		if p, ok := memo[l.home]; ok {
			l.HomeAccount = p.Account
		}
	default:
		// console, and keys whose account was recorded.
		l.HomeAccount = a.Metadata[metaAccountID]
		if a.Metadata[metaKeyCreatedBy] == keyCreatedByConsole {
			l.key, l.iamUser, l.keyCreatedBy = a.Metadata[metaKeyID], a.Metadata[metaIAMUser], keyCreatedByConsole
		}
	}
	return l, nil
}

// keepAccount reports whether a cached row of account is in the scope of
// the call (app.LoginAccounts.Keeps).
func keepAccount(ctx context.Context, rt *app.Runtime, profile, account string) bool {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return true
	}
	return l.Keeps(rt, account)
}

// pinAccount binds the client of a login to the account --account names:
// an AWS profile of the shared files (names win over ids), whose
// credentials are then used, or an account id. A name or id the login
// does not reach is not found (exit code 4); a login of one account (console,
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
		return nil, platform.Unanswered(fmt.Errorf("%w: --account %s: the login of aws/%s reaches one account (%s); name it, or leave --account out", platform.ErrNotFound, ref, profile, c.ownerAccount(ctx)))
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
	return nil, platform.Unanswered(fmt.Errorf("%w: --account %s: no AWS profile of the shared files is named so, and it is not an account id (polyctl aws account list%s shows the accounts)", platform.ErrNotFound, ref, profileFlagOf(c)))
}

// scope is one login and one account of it. c is the client of that
// account.
type scope struct {
	profile string
	account string
	c       *client
	// err is why the login or the account cannot be read (opening it
	// failed), with c nil: a lookup asks it like any other scope and gets
	// err, a warning while another scope answers (app.GoesOnWithout).
	err error
}

func (s scope) String() string {
	t := s.c.at(s.profile, "")
	t.Account = s.account
	return t.String()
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
// its lookups read (sweep). With several logins, one that cannot be opened
// or swept is a scope that holds the error (scope.err), and so is an
// account that cannot be entered: the lookups ask it in turn.
func scopesOf(ctx context.Context, rt *app.Runtime, logins []config.AccountRef) ([]scope, error) {
	var out []scope
	var notReached error
	for _, a := range logins {
		c, err := openProfile(ctx, rt, a.Profile)
		// --account names an account of one login: the others are left
		// out, unless none reaches it.
		if err != nil && rt.PinnedAccount() != "" && len(logins) > 1 && errors.Is(err, platform.ErrNotFound) {
			notReached = err
			continue
		}
		var accounts []awsAccount
		if err == nil {
			accounts, err = c.sweep(ctx)
		}
		if err != nil {
			if !app.GoesOnWithout(err, len(logins)) {
				return nil, err
			}
			out = append(out, scope{profile: a.Profile, err: err})
			continue
		}
		for _, acc := range accounts {
			ac, err := c.inAccount(ctx, acc.ID)
			if err != nil {
				if !app.GoesOnWithout(err, 2) {
					return nil, err
				}
				ac = nil
			}
			out = append(out, scope{profile: a.Profile, account: acc.ID, c: ac, err: err})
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

// profileReaching is the AWS login of a command on something an ARN
// names, in account (an id): the one of --profile, or the only one, or
// the login that reaches it (app.Runtime.ProfileFinding): by its config
// and memo, else live, so a login whose memo is empty or stale is asked.
// None reaching it is not found (exit code 4).
func profileReaching(ctx context.Context, rt *app.Runtime, account string) (string, error) {
	return rt.ProfileFinding(ctx, platform.AWS, "AWS account", account, func(ctx context.Context) (bool, error) {
		profile, err := rt.ProfileFor(platform.AWS)
		if err != nil {
			return false, err
		}
		if l, err := loginOf(ctx, rt, profile); err == nil && l.Reaches(account) {
			return true, nil
		}
		if _, err := scopeOf(ctx, rt, profile, account); err != nil {
			if errors.Is(err, platform.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	})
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
	return err == nil && account != "" && slices.Contains(l.Disabled, account)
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
