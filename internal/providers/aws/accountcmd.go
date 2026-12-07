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
	"github.com/gofika/polyctl/internal/prompt"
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
disabled account, for that one call. A login made with SSO or access
keys works on its one account.`),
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
		return []accountRow{{AccountID: id, Profile: c.awsProfile, Profiles: profilesOf(awsAccount{profiles: []string{c.awsProfile}}), Region: c.region, Enabled: true}}, nil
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
		region := a.region
		if a.profile == c.cov.def && c.region != "" {
			region = c.region
		}
		rows = append(rows, accountRow{AccountID: a.id, Profile: a.profile, Profiles: profilesOf(a), Region: region,
			Enabled: !c.cov.isDisabled(a.id)})
		seen[a.id] = true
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
	for _, p := range a.profiles {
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
	// Account is the one account of a login made with SSO or access keys,
	// when known.
	Account  string   `json:"account_id,omitempty" yaml:"account_id,omitempty"`
	Disabled []string `json:"disabled_accounts" yaml:"disabled_accounts"`
}

func currentAccountOf(ctx context.Context, rt *app.Runtime, profile string) (currentAccount, loginInfo, error) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return currentAccount{}, l, err
	}
	disabled := append([]string{}, l.disabled...)
	sort.Strings(disabled)
	cur := currentAccount{Profile: profile, Method: l.method, Disabled: disabled}
	if !l.multi() {
		cur.Account = l.homeAccount
	}
	return cur, l, nil
}

func renderCurrentAccount(rt *app.Runtime, cur currentAccount) error {
	return rt.Render(cur, func() output.Grid {
		return output.KV("profile", cur.Profile, "method", cur.Method, "account", cur.Account, "disabled", strings.Join(cur.Disabled, ", "))
	})
}

func accountCurrentCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "current",
		Short: "Show the disabled AWS accounts of your login",
		Long: help(docAccounts,
			`Show the login method and the disabled accounts of your AWS login, and
the account of a login made with SSO or access keys.`,
			`This reads the local configuration only, so it works with --offline too.
The enabled accounts are all the others: "account list" shows them.`),
		Example: `  polyctl aws account current

  # as JSON, for a script
  polyctl aws account current -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			profile, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			cur, _, err := currentAccountOf(cmd.Context(), rt, profile)
			if err != nil {
				return err
			}
			return renderCurrentAccount(rt, cur)
		},
	}
}

// accountBook is what the coverage helpers of app need to know about the
// accounts of a profile's AWS login.
type accountBook struct {
	rt      *app.Runtime
	profile string
	rows    []accountRow
}

func (b *accountBook) Target() platform.Target {
	return platform.Target{Platform: platform.AWS, Profile: b.profile}
}
func (*accountBook) Noun() string    { return "account" }
func (b *accountBook) Label() string { return "aws/" + b.profile }
func (b *accountBook) KeepOne() string {
	return "a login needs one (to drop the login: polyctl auth logout aws --profile " + b.profile + ")"
}

// Save stores the disabled accounts in the metadata of the login.
func (b *accountBook) Save(_ context.Context, disabled []string) error {
	cfg, err := b.rt.ReloadConfig()
	if err != nil {
		return err
	}
	a, err := cfg.Account(b.profile, platform.AWS)
	if err != nil {
		return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	sort.Strings(disabled)
	if len(disabled) == 0 {
		delete(a.Metadata, metaDisabledAccounts)
	} else {
		a.Metadata[metaDisabledAccounts] = strings.Join(disabled, ",")
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	_, err = b.rt.ReloadConfig()
	return err
}

func (b *accountBook) Render(ctx context.Context) error {
	cur, _, err := currentAccountOf(ctx, b.rt, b.profile)
	if err != nil {
		return err
	}
	return renderCurrentAccount(b.rt, cur)
}

// accountLogin opens the profile login of a command that changes its
// accounts, with its rows (live, or from the memo with --offline). A login
// made with SSO or access keys has one account: nothing to choose.
func accountLogin(ctx context.Context, rt *app.Runtime, verb string) (*accountBook, app.Coverage, error) {
	profile, err := rt.ProfileFor(platform.AWS)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	cur, l, err := currentAccountOf(ctx, rt, profile)
	if err != nil {
		return nil, app.Coverage{}, err
	}
	if !l.multi() {
		return nil, app.Coverage{}, fmt.Errorf("%w: account %s: the %s login of aws/%s works on its one account; log in with an AWS profile (polyctl auth login aws --method profile) to work on several",
			platform.ErrNotSupported, verb, l.method, profile)
	}
	b := &accountBook{rt: rt, profile: profile}
	if rt.Flags.Offline {
		for _, a := range l.accounts {
			b.rows = append(b.rows, accountRow{AccountID: a.id, Profile: a.profile, Profiles: profilesOf(a), Region: a.region,
				Enabled: !slices.Contains(l.disabled, a.id)})
		}
	} else {
		c, err := openLogin(ctx, rt)
		if err != nil {
			return nil, app.Coverage{}, err
		}
		if b.rows, err = accountRows(ctx, rt, c); err != nil {
			return nil, app.Coverage{}, err
		}
	}
	return b, app.Coverage{Disabled: cur.Disabled}, nil
}

// accountRefs turns the AWS profiles and account ids a command names into
// account ids, by the rows of the login. A name no row knows is not found;
// an account id is taken as it is (a disabled one may be unreachable).
func (b *accountBook) accountRefs(refs []string) ([]string, error) {
	var out []string
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		id := ""
		for _, r := range b.rows {
			if r.Profile == ref || slices.Contains(r.Profiles, ref) {
				id = r.AccountID
			}
		}
		if id == "" && isAccountID(ref) {
			id = ref
		}
		if id == "" {
			return nil, fmt.Errorf("%w: %s is neither an AWS profile of the shared files that reaches an account nor an account id (polyctl aws account list shows them)", platform.ErrNotFound, ref)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// reachable reports whether a row of the login reaches account id.
func (b *accountBook) reachable(id string) bool {
	return slices.ContainsFunc(b.rows, func(r accountRow) bool { return r.AccountID == id && !r.hidden })
}

// Option is an account in a pick: its id and the AWS profile used for it.
func (b *accountBook) Option(_ context.Context, id, detail, mark string) prompt.Option {
	for _, r := range b.rows {
		if detail == "" && r.AccountID == id {
			detail = r.Profile
		}
	}
	return app.PlaceOption(id, detail, mark)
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
			if len(args) == 0 {
				items := make([]app.CoverageItem, 0, len(b.rows))
				for _, r := range b.rows {
					items = append(items, app.CoverageItem{ID: r.AccountID, Detail: r.Profile, Enabled: r.Enabled, Hidden: r.hidden})
				}
				return app.PickCoverage(ctx, rt, b, cur, items, !rt.Flags.Offline, "<aws-profile|account-id>")
			}
			ids, err := b.accountRefs(args)
			if err != nil {
				return err
			}
			var on []string
			for _, id := range ids {
				if slices.Contains(cur.Disabled, id) {
					on = append(on, id)
				} else if !b.reachable(id) && !rt.Flags.Offline {
					return fmt.Errorf("%w: no AWS profile of the shared files reaches account %s: nothing to enable", platform.ErrNotFound, id)
				}
			}
			if len(on) == 0 {
				return app.NothingToDof("%s: already enabled for aws/%s", strings.Join(ids, ", "), b.profile)
			}
			var disabled []string
			for _, a := range cur.Disabled {
				if !slices.Contains(on, a) {
					disabled = append(disabled, a)
				}
			}
			return app.FinishCoverage(ctx, rt, b, cur, disabled)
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
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return app.UsageErrf(`name the accounts to disable, or choose from the list with "polyctl aws account enable"`)
			}
			return cobra.RangeArgs(1, 100)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b, cur, err := accountLogin(ctx, rt, "disable")
			if err != nil {
				return err
			}
			ids, err := b.accountRefs(args)
			if err != nil {
				return err
			}
			disabled := append([]string(nil), cur.Disabled...)
			var off []string
			for _, id := range ids {
				if !slices.Contains(disabled, id) {
					off = append(off, id)
					disabled = append(disabled, id)
				}
			}
			if len(off) == 0 {
				return app.NothingToDof("%s: already disabled for aws/%s", strings.Join(ids, ", "), b.profile)
			}
			var rest []string
			for _, r := range b.rows {
				if r.Enabled && !r.hidden && !slices.Contains(disabled, r.AccountID) {
					rest = append(rest, r.AccountID)
				}
			}
			sort.Strings(rest)
			if err := app.KeepOneEnabled(b, rest, !rt.Flags.Offline); err != nil {
				return err
			}
			return app.FinishCoverage(ctx, rt, b, cur, disabled)
		},
	}
	return cmd
}
