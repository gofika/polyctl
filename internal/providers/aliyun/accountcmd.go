package aliyun

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// docAccounts is the section of docs/platforms/aliyun.md on the accounts
// of a login.
const docAccounts = "accounts"

// aliyunAccountKind is what the shared account code needs to know of the
// profiles an aliyun CLI login covers.
var aliyunAccountKind = app.AccountKind{Platform: platform.Aliyun, Word: "aliyun CLI profile", Source: "the aliyun CLI config",
	Arg: "<cli-profile|account-id>", IsID: isAccountID}

// accountFlagHelp is the usage text of --account.
const accountFlagHelp = "Alibaba Cloud account of this call, by aliyun CLI profile or id; may be a disabled one"

// addAccountFlag adds --account to a command and everything below it.
func addAccountFlag(rt *app.Runtime, cmd *cobra.Command) {
	app.AddAccountFlag(rt, cmd, accountFlagHelp)
	if rt != nil {
		// A list with --account covers the profiles that know the account.
		rt.SetPinKnower(platform.Aliyun, func(ctx context.Context, profile string) bool {
			if rt.PinnedAccount() == "" {
				return true
			}
			l, err := loginOf(ctx, rt, profile)
			return err == nil && l.Reaches(l.PinnedID(rt))
		})
	}
}

// loginInfo is what the config and the memo tell of a profile's Alibaba
// Cloud login, without the network (app.LoginAccounts): for a login of one
// account HomeAccount is that account.
type loginInfo struct {
	app.LoginAccounts
	profile string
	method  string
	// region is the region of the login: set explicitly for a login of
	// several accounts, else "".
	region string
}

// accountRegion is the region an account of the login works in: the
// region of the login when it was set, else the region of the account's
// CLI profile.
func (l loginInfo) accountRegion(region string) string {
	if l.region != "" {
		return l.region
	}
	return region
}

// loginOf reads a profile's Alibaba Cloud login from the config and its
// memo.
func loginOf(ctx context.Context, rt *app.Runtime, profile string) (loginInfo, error) {
	cfg, err := rt.Config()
	if err != nil {
		return loginInfo{}, err
	}
	a, err := cfg.Account(profile, platform.Aliyun)
	if err != nil {
		return loginInfo{}, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
	}
	l := loginInfo{profile: profile, method: storedMethod(a.Metadata), region: strings.TrimSpace(a.Metadata[metaRegion])}
	if coversCLIConfig(a.Metadata) {
		l.Multi = true
		l.Disabled = app.DisabledAccounts(a.Metadata)
		memo := platform.ReadReachMemo(ctx, rt.Memo(platform.Aliyun, profile))
		ps := make([]platform.ReachState, 0, len(memo))
		for _, p := range memo {
			ps = append(ps, p)
		}
		l.Accounts, _ = platform.GroupReaches(ps)
	} else {
		l.HomeAccount = a.Metadata[metaAccountID]
	}
	return l, nil
}

// pinAccount binds the client of a login to the account --account names:
// an aliyun CLI profile (names win over ids), whose credentials are then
// used, or an account id. A name or id the login does not reach is not
// found (exit code 4); a login of one account only takes its own account.
func pinAccount(ctx context.Context, rt *app.Runtime, c *client, profile string) (*client, error) {
	ref := rt.PinnedAccount()
	if ref == "" {
		return c, nil
	}
	ac, err := pinTo(ctx, c, ref, profile)
	if err == nil && c.cov != nil {
		rt.SettleAccount(platform.Aliyun, profile, ac.account)
	}
	return ac, err
}

// pinTo is pinAccount for the account ref names.
func pinTo(ctx context.Context, c *client, ref, profile string) (*client, error) {
	if c.cov == nil {
		if c.account != "" && ref == c.account {
			return c, nil
		}
		return nil, platform.Unanswered(fmt.Errorf("%w: --account %s: the login of aliyun/%s reaches one account (%s); name it, or leave --account out", platform.ErrNotFound, ref, profile, c.account))
	}
	accounts, unknown, err := c.cov.resolve(ctx, false, true)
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
			return c.cov.open(ctx, platform.ReachAccount{ID: a.ID, Profile: ref, Profiles: []string{ref}, Region: a.Region})
		}
	}
	c.cov.mu.Lock()
	off := append(append([]platform.ReachState(nil), c.cov.unusable...), unknown...)
	c.cov.mu.Unlock()
	if i := slices.IndexFunc(off, func(p platform.ReachState) bool { return p.Name == ref }); i >= 0 {
		why := off[i].Error
		if why == "" {
			why = "its account is not known yet"
		}
		return nil, platform.Unanswered(fmt.Errorf("%w: --account %s: aliyun CLI profile %s cannot be used: %s", platform.ErrNotFound, ref, ref, why))
	}
	if isAccountID(ref) {
		return c.inAccount(ctx, ref)
	}
	return nil, platform.Unanswered(fmt.Errorf("%w: --account %s: no aliyun CLI profile is named so, and it is not an account id (polyctl aliyun account list%s shows the accounts)", platform.ErrNotFound, ref, profileFlagOf(c)))
}

// ---------------------------------------------------------------- account

func accountCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "account",
		Short: "Choose the Alibaba Cloud accounts polyctl works on",
		Long: help(docAccounts,
			`Choose which Alibaba Cloud accounts of your login polyctl works on.`,
			`A login made with the aliyun CLI works on every account the profiles of
your aliyun CLI config reach, even one added later.`,
			`No account is a default: a new resource goes to the account --account
names, else to the only enabled one. With several, a terminal lists them
and scripts pass --account (exit code 5 without it).`,
			`You disable the accounts you do not use: a disabled account is left out
of every sync, list and lookup.`,
			`Start here:
  polyctl aliyun account list    list the accounts
  polyctl aliyun account enable  choose the enabled accounts`,
			`--account <cli-profile|account-id> on a resource command still reaches
a disabled account, for that one call. A login made with an AccessKey
works on its one account.`),
	}
	cmd.AddCommand(accountListCmd(rt), accountEnableCmd(rt), accountDisableCmd(rt))
	return cmd
}

// accountRow is a row of account list.
type accountRow struct {
	AccountID string `json:"account_id" yaml:"account_id"`
	// Profile is the aliyun CLI profile polyctl uses for the account;
	// Profiles every profile that reaches it, Profile first.
	Profile  string   `json:"cli_profile" yaml:"cli_profile"`
	Profiles []string `json:"cli_profiles" yaml:"cli_profiles"`
	Region   string   `json:"region" yaml:"region"`
	Enabled  bool     `json:"enabled" yaml:"enabled"`
	// Unusable is why polyctl cannot use a profile: the row of a profile
	// whose account is not known.
	Unusable string `json:"unusable,omitempty" yaml:"unusable,omitempty"`
}

// accountLogin opens the selected profile's login of several accounts,
// with its rows (live, or from the memo with --offline). A login made with
// an AccessKey has one account: nothing to choose.
func accountLogin(ctx context.Context, rt *app.Runtime, verb string) (*app.AccountBook, app.Coverage, error) {
	profile, err := rt.ProfileFor(platform.Aliyun)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	if !l.Multi {
		return nil, app.Coverage{}, fmt.Errorf("%w: account %s: the login of aliyun/%s works on its one account; log in with the aliyun CLI (polyctl auth login aliyun --set method=%s) to work on several",
			platform.ErrNotSupported, verb, profile, methodCLIProfile)
	}
	b := &app.AccountBook{Kind: aliyunAccountKind, RT: rt, Profile: profile, Show: func(ctx context.Context) error {
		return showAccounts(ctx, rt, profile)
	}}
	if rt.Flags.Offline {
		for _, a := range l.Accounts {
			b.Rows = append(b.Rows, app.AccountRow{ID: a.ID, Profile: a.Profile, Profiles: a.Profiles, Region: l.accountRegion(a.Region),
				Enabled: !slices.Contains(l.Disabled, a.ID)})
		}
	} else {
		c, err := openLogin(rt, ctx, profile)
		if err != nil {
			return nil, app.Coverage{}, err
		}
		if c.cov == nil {
			return nil, app.Coverage{}, fmt.Errorf("%w: account %s: the login of aliyun/%s holds the key of one aliyun CLI profile; log in again to work on every account of the aliyun CLI config", platform.ErrNotSupported, verb, profile)
		}
		if b.Rows, err = accountRowsOf(ctx, c.cov, rt.Flags.Refresh); err != nil {
			return nil, app.Coverage{}, err
		}
	}
	return b, app.Coverage{Disabled: l.Disabled}, nil
}

// showAccounts prints the enabled and disabled accounts of a login, from
// the config and the memo: what enable and disable end with.
func showAccounts(ctx context.Context, rt *app.Runtime, profile string) error {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return err
	}
	var rows []accountRow
	for _, a := range l.Accounts {
		rows = append(rows, accountRow{AccountID: a.ID, Profile: a.Profile, Profiles: a.Profiles, Region: l.accountRegion(a.Region), Enabled: !slices.Contains(l.Disabled, a.ID)})
	}
	return rt.Render(rows, func() output.Grid { return accountGrid(rows) })
}

func accountListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the Alibaba Cloud accounts your login reaches",
		Long: help(docAccounts,
			`List the Alibaba Cloud accounts your login reaches, with the aliyun CLI
profile polyctl uses for each: of several profiles that reach one
account, the first by name whose credentials work. The ENABLED column
says whether polyctl works on an account.`,
			`A profile polyctl cannot use is listed without an account, with the
reason in UNUSABLE: a CloudSSO profile signs in with a browser, and
modes other than AK, StsToken, RamRoleArn, ChainableRamRoleArn,
EcsRamRole and OIDC are not supported.`,
			`The account each profile reaches is remembered for a day; --refresh
asks Alibaba Cloud again. The command needs the network.`),
		Example: `  polyctl aliyun account list

  # ask again which account each profile reaches, as JSON
  polyctl aliyun account list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			c, err := openLogin(rt, ctx, profile)
			if err != nil {
				return err
			}
			var rows []accountRow
			if c.cov == nil {
				id, err := c.Verify(ctx)
				if err != nil {
					return err
				}
				rows = append(rows, accountRow{AccountID: id.Account, Profiles: []string{}, Region: c.region, Enabled: true})
			} else {
				all, err := accountRowsOf(ctx, c.cov, rt.Flags.Refresh)
				if err != nil {
					return err
				}
				for _, r := range all {
					if r.Hidden {
						rt.Infof("note: disabled account %s is not reached by any aliyun CLI profile (to forget it: polyctl aliyun account enable %s)", r.ID, r.ID)
					}
					profiles := r.Profiles
					if profiles == nil {
						profiles = []string{}
					}
					rows = append(rows, accountRow{AccountID: r.ID, Profile: r.Profile, Profiles: profiles, Region: r.Region, Enabled: r.Enabled, Unusable: r.Unusable})
				}
			}
			enabled, accounts := 0, 0
			for _, r := range rows {
				if r.AccountID != "" {
					accounts++
				}
				if r.Enabled {
					enabled++
				}
			}
			rt.Infof("%s via aliyun/%s, %d enabled, %d disabled", output.Count(accounts, "account", "accounts"), profile, enabled, accounts-enabled)
			return rt.Render(rows, func() output.Grid { return accountGrid(rows) })
		}),
	}
}

// accountGrid is the table of account list: OTHER_PROFILES are the
// profiles that reach an account besides the one used.
func accountGrid(rows []accountRow) output.Grid {
	g := output.Grid{Headers: []string{"ACCOUNT_ID", "CLI_PROFILE", "OTHER_PROFILES", "REGION", "ENABLED", "UNUSABLE"}, Empty: "no accounts",
		Optional: []string{"CLI_PROFILE", "OTHER_PROFILES", "REGION", "UNUSABLE"}}
	for _, r := range rows {
		enabled := "no"
		if r.Enabled {
			enabled = "yes"
		}
		id := r.AccountID
		if id == "" {
			id = "-"
		}
		others := slices.DeleteFunc(slices.Clone(r.Profiles), func(p string) bool { return p == r.Profile })
		g.Rows = append(g.Rows, []string{id, r.Profile, strings.Join(others, ","), r.Region, enabled, r.Unusable})
	}
	return g
}

func accountEnableCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "enable [<cli-profile|account-id>...]",
		Short: "Choose the enabled Alibaba Cloud accounts, or enable the ones you name",
		Long: help(docAccounts,
			`Choose which accounts of your Alibaba Cloud login are enabled, or enable
the ones you name. polyctl syncs, lists and searches the enabled
accounts only.`,
			`With arguments, the accounts named are enabled and the others stay as
they are. "account disable" is the opposite.`,
			`On a terminal:
  Without arguments, every account your login reaches is listed, the
  enabled ones ticked. What is ticked when you confirm is enabled; the
  rest is disabled. At least one stays ticked.`,
			`In scripts:
  At least one argument is required (exit code 2 without one).`,
			`Only the local configuration changes. --dry-run shows what would change.`),
		Example: `  # on a terminal: tick the accounts to work on
  polyctl aliyun account enable

  # take one account back
  polyctl aliyun account enable lab

  # show what would change, and change nothing
  polyctl aliyun account enable 1234567890123456 --dry-run`,
		Args: app.RangeArgsOrInteractive(rt, 1, 100, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b, cur, err := accountLogin(ctx, rt, "enable")
			if err != nil {
				return err
			}
			return app.EnableAccounts(ctx, rt, b, cur, args)
		},
	}
}

func accountDisableCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "disable <cli-profile|account-id>...",
		Short: "Disable the Alibaba Cloud accounts you do not use",
		Long: help(docAccounts,
			`Disable the accounts named: polyctl stops syncing, listing and searching
them. Nothing changes in Alibaba Cloud, and "account enable" takes them
back.`,
			`What it changes:
  - The local configuration, and what the inventory cached of the
    accounts, which is dropped.
  - At least one account stays enabled: disabling every account the
    profiles reach is a usage error (exit code 2).`,
			`At least one argument is required, on a terminal too. To choose from a
list instead, run "account enable" without arguments.`,
			`No confirmation is asked. --dry-run shows what would change.`),
		Example: `  polyctl aliyun account disable lab 1234567890123456

  # show what would change, and change nothing
  polyctl aliyun account disable lab --dry-run`,
		Args: app.DisableArgs(platform.Aliyun),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b, cur, err := accountLogin(ctx, rt, "disable")
			if err != nil {
				return err
			}
			return app.DisableAccounts(ctx, rt, b, cur, args)
		},
	}
}
