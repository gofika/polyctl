package aws

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// ---------------------------------------------------------------- account

func accountCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "account",
		Short: "Choose the AWS accounts polyctl works on",
		Long: help(docAccounts,
			`Choose which AWS accounts of your login polyctl works on.`,
			`A login made with an AWS profile works on every account the profiles of
your shared AWS files reach, even one added later.`,
			`No account is a default: a new resource goes to the account --account
names, else to the only enabled one. With several, a terminal lists them
and scripts pass --account (exit code 5 without it).`,
			`You disable the accounts you do not use: a disabled account is left out
of every sync, list and lookup.`,
			`Start here:
  polyctl aws account list    list the accounts
  polyctl aws account enable  choose the enabled accounts`,
			`--account <aws-profile|account-id> on a resource command still reaches a
disabled account, for that one call. A login made with the AWS console
or access keys works on its one account.`),
	}
	cmd.AddCommand(accountListCmd(rt), accountCurrentCmd(rt), accountEnableCmd(rt), accountDisableCmd(rt))
	return cmd
}

// accountRow is a row of account list.
type accountRow struct {
	AccountID string `json:"account_id" yaml:"account_id"`
	// Profile is the AWS profile polyctl uses for the account; Profiles
	// every profile of the shared files that reaches it, Profile first.
	Profile  string   `json:"aws_profile" yaml:"aws_profile"`
	Profiles []string `json:"aws_profiles" yaml:"aws_profiles"`
	Region   string   `json:"region" yaml:"region"`
	Enabled  bool     `json:"enabled" yaml:"enabled"`
	// hidden marks a disabled account no profile reaches any more.
	hidden bool
}

// loginClient opens the client of the selected profile's AWS login
// (without --account) and its profile name.
func loginClient(ctx context.Context, rt *app.Runtime) (*client, string, error) {
	profile, err := rt.ProfileFor(platform.AWS)
	if err != nil {
		return nil, "", err
	}
	c, err := openLogin(ctx, rt)
	return c, profile, err
}

// accountRows lists the accounts of the login: for a login made with an
// AWS profile, every account the profiles of the shared files reach (asked
// again with --refresh), each enabled unless it is disabled, and the
// disabled ones no profile reaches any more; for another login its one
// account. The profiles whose account is not known are told in a note.
func accountRows(ctx context.Context, rt *app.Runtime, c *client) ([]accountRow, error) {
	if c.cov == nil || !c.cov.src.multi() {
		id := c.ownerAccount(ctx)
		if id == "" {
			return nil, fmt.Errorf("%w: the account of %s is not known (check the login: polyctl aws whoami)", platform.ErrUnauthorized, c.label())
		}
		return []accountRow{{AccountID: id, Profile: c.awsProfile, Profiles: profilesOf(awsAccount{Profiles: []string{c.awsProfile}}), Region: c.region, Enabled: true}}, nil
	}
	accounts, unknown, err := c.cov.resolve(ctx, rt.Flags.Refresh, true)
	if err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		rt.Infof("%s", unknownNote(c.label(), unknown))
	}
	var rows []accountRow
	seen := map[string]bool{}
	for _, a := range accounts {
		region := a.Region
		if a.Profile == c.cov.def && c.region != "" {
			region = c.region
		}
		rows = append(rows, accountRow{AccountID: a.ID, Profile: a.Profile, Profiles: profilesOf(a), Region: region,
			Enabled: !c.cov.isDisabled(a.ID)})
		seen[a.ID] = true
	}
	for _, id := range c.cov.disabled {
		if !seen[id] {
			rows = append(rows, accountRow{AccountID: id, Profiles: []string{}, hidden: true})
		}
	}
	return rows, nil
}

func accountListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the AWS accounts your login reaches",
		Long: help(docAccounts,
			`List the AWS accounts your login reaches, with the AWS profile polyctl
uses for each: of several profiles that reach one account, the first by
name whose credentials work. The ENABLED column says whether polyctl
works on an account.`,
			`The account each profile of the shared AWS files reaches is remembered
for a day; --refresh asks AWS again. The command needs the network.`),
		Example: `  polyctl aws account list

  # ask AWS again which account each profile reaches, as JSON
  polyctl aws account list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, profile, err := loginClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			rows, err := accountRows(cmd.Context(), rt, c)
			if err != nil {
				return err
			}
			enabled := 0
			for _, r := range rows {
				if r.Enabled {
					enabled++
				} else if r.hidden {
					rt.Infof("note: disabled account %s is not reached by any AWS profile (to forget it: polyctl aws account enable %s)", r.AccountID, r.AccountID)
				}
			}
			rt.Infof("%s via aws/%s, %d enabled, %d disabled", output.Count(len(rows), "account", "accounts"), profile, enabled, len(rows)-enabled)
			return rt.Render(rows, func() output.Grid { return accountGrid(rows) })
		}),
	}
}

// profilesOf is every AWS profile that reaches account a, the one used
// first: never nil, for JSON.
func profilesOf(a awsAccount) []string {
	out := []string{}
	for _, p := range a.Profiles {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// accountGrid is the table of account list: OTHER_PROFILES are the
// profiles that reach an account besides the one used.
func accountGrid(rows []accountRow) output.Grid {
	g := output.Grid{Headers: []string{"ACCOUNT_ID", "AWS_PROFILE", "OTHER_PROFILES", "REGION", "ENABLED"}, Empty: "no accounts",
		Optional: []string{"AWS_PROFILE", "OTHER_PROFILES", "REGION"}}
	for _, r := range rows {
		enabled := "no"
		if r.Enabled {
			enabled = "yes"
		}
		others := slices.DeleteFunc(slices.Clone(r.Profiles), func(p string) bool { return p == r.Profile })
		g.Rows = append(g.Rows, []string{r.AccountID, r.Profile, strings.Join(others, ","), r.Region, enabled})
	}
	return g
}

// currentAccount is what account current shows.
type currentAccount struct {
	Profile string `json:"profile" yaml:"profile"`
	Method  string `json:"method" yaml:"method"`
	// Account is the one account of a login made with the console or access keys,
	// when known.
	Account  string   `json:"account_id,omitempty" yaml:"account_id,omitempty"`
	Disabled []string `json:"disabled_accounts" yaml:"disabled_accounts"`
	// The access key polyctl created with a console sign-in
	// (--create-key), and its IAM user.
	AccessKey string `json:"access_key_id,omitempty" yaml:"access_key_id,omitempty"`
	IAMUser   string `json:"iam_user,omitempty" yaml:"iam_user,omitempty"`
	CreatedBy string `json:"key_created_by,omitempty" yaml:"key_created_by,omitempty"`
}

func currentAccountOf(ctx context.Context, rt *app.Runtime, profile string) (currentAccount, loginInfo, error) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return currentAccount{}, l, err
	}
	disabled := append([]string{}, l.Disabled...)
	sort.Strings(disabled)
	cur := currentAccount{Profile: profile, Method: l.method, Disabled: disabled,
		AccessKey: l.key, IAMUser: l.iamUser, CreatedBy: l.keyCreatedBy}
	if !l.multi() {
		cur.Account = l.HomeAccount
	}
	return cur, l, nil
}

func renderCurrentAccount(rt *app.Runtime, cur currentAccount) error {
	return rt.Render(cur, func() output.Grid {
		return output.KV("profile", cur.Profile, "method", cur.Method, "account", cur.Account, "disabled", strings.Join(cur.Disabled, ", "),
			"access key", cur.keyCell(), "IAM user", cur.IAMUser)
	})
}

// keyCell is the access key polyctl created, and that it did.
func (cur currentAccount) keyCell() string {
	if cur.AccessKey == "" {
		return ""
	}
	return cur.AccessKey + " (created by polyctl)"
}

// currentGrid is the table of account current: one row per login.
func currentGrid(cur currentAccount) output.Grid {
	return output.Grid{Headers: []string{"PROFILE", "METHOD", "ACCOUNT_ID", "DISABLED_ACCOUNTS", "ACCESS_KEY", "IAM_USER"},
		Optional: []string{"ACCOUNT_ID", "ACCESS_KEY", "IAM_USER"},
		Rows:     [][]string{{cur.Profile, cur.Method, cur.Account, app.DisabledCell(cur.Disabled), cur.keyCell(), cur.IAMUser}}}
}

func accountCurrentCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "current",
		Short: "Show the disabled AWS accounts of your logins",
		Long: help(docAccounts,
			`Show the login method and the disabled accounts of the AWS login of
every profile (of --profile alone when given), one row per profile, and
the account of a login made with the AWS console or access keys.`,
			`This reads the local configuration only, so it works with --offline too.
The enabled accounts are all the others: "account list" shows them.`),
		Example: `  polyctl aws account current

  # as JSON, for a script
  polyctl aws account current -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			profile, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			cur, _, err := currentAccountOf(cmd.Context(), rt, profile)
			if err != nil {
				return err
			}
			return rt.Render(cur, func() output.Grid { return currentGrid(cur) })
		}),
	}
}

// awsAccountKind is what the shared account code needs to know of the
// profiles an AWS login covers.
var awsAccountKind = app.AccountKind{Platform: platform.AWS, Word: "AWS profile", Source: "the shared files",
	Arg: "<aws-profile|account-id>", IsID: isAccountID}

// bookRows are the rows of account list as the shared account code sees
// them.
func bookRows(rows []accountRow) []app.AccountRow {
	out := make([]app.AccountRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, app.AccountRow{ID: r.AccountID, Profile: r.Profile, Profiles: r.Profiles, Region: r.Region, Enabled: r.Enabled, Hidden: r.hidden})
	}
	return out
}

// accountLogin opens the profile login of a command that changes its
// accounts, with its rows (live, or from the memo with --offline). A login
// made with the console or access keys has one account: nothing to choose.
func accountLogin(ctx context.Context, rt *app.Runtime, verb string) (*app.AccountBook, app.Coverage, error) {
	profile, err := rt.ProfileFor(platform.AWS)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	cur, l, err := currentAccountOf(ctx, rt, profile)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	if !l.multi() {
		return nil, app.Coverage{}, fmt.Errorf("%w: account %s: the %s login of aws/%s works on its one account; log in with an AWS profile (polyctl auth login aws --set method=profile) to work on several",
			platform.ErrNotSupported, verb, l.method, profile)
	}
	b := &app.AccountBook{Kind: awsAccountKind, RT: rt, Profile: profile, Show: func(ctx context.Context) error {
		cur, _, err := currentAccountOf(ctx, rt, profile)
		if err != nil {
			return err
		}
		return renderCurrentAccount(rt, cur)
	}}
	if rt.Flags.Offline {
		for _, a := range l.Accounts {
			b.Rows = append(b.Rows, app.AccountRow{ID: a.ID, Profile: a.Profile, Profiles: profilesOf(a), Region: a.Region,
				Enabled: !slices.Contains(l.Disabled, a.ID)})
		}
	} else {
		c, err := openLogin(ctx, rt)
		if err != nil {
			return nil, app.Coverage{}, err
		}
		rows, err := accountRows(ctx, rt, c)
		if err != nil {
			return nil, app.Coverage{}, err
		}
		b.Rows = bookRows(rows)
	}
	return b, app.Coverage{Disabled: cur.Disabled}, nil
}

func accountEnableCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "enable [<aws-profile|account-id>...]",
		Short: "Choose the enabled AWS accounts, or enable the ones you name",
		Long: help(docAccounts,
			`Choose which accounts of your AWS login are enabled, or enable the ones
you name. polyctl syncs, lists and searches the enabled accounts only.`,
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
  polyctl aws account enable

  # take one account back
  polyctl aws account enable lab

  # show what would change, and change nothing
  polyctl aws account enable 123456789012 --dry-run`,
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
	return cmd
}

func accountDisableCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "disable <aws-profile|account-id>...",
		Short: "Disable the AWS accounts you do not use",
		Long: help(docAccounts,
			`Disable the accounts named: polyctl stops syncing, listing and searching
them. Nothing changes in AWS, and "account enable" takes them back.`,
			`What it changes:
  - The local configuration, and what the inventory cached of the
    accounts, which is dropped.
  - At least one account stays enabled: disabling every account the
    profiles reach is a usage error (exit code 2).`,
			`At least one argument is required, on a terminal too. To choose from a
list instead, run "account enable" without arguments.`,
			`No confirmation is asked. --dry-run shows what would change.`),
		Example: `  polyctl aws account disable lab 210987654321

  # show what would change, and change nothing
  polyctl aws account disable lab --dry-run`,
		Args: app.DisableArgs(platform.AWS),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b, cur, err := accountLogin(ctx, rt, "disable")
			if err != nil {
				return err
			}
			return app.DisableAccounts(ctx, rt, b, cur, args)
		},
	}
	return cmd
}
