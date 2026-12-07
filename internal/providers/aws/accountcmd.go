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
		Short: "Choose the default AWS account and the accounts polyctl works on",
		Long: help(docAccounts,
			`Choose which AWS accounts of your login polyctl works on.`,
			`A login made with an AWS profile works on every account the profiles of
your shared AWS files reach, even one added later. The account of the
profile you logged in with is the default account, where new resources
are created.`,
			`You disable the accounts you do not use: a disabled account is left out
of every sync, list and lookup.`,
			`Start here:
  polyctl aws account list               list the accounts; * marks the default
  polyctl aws account use <aws-profile>  make an account the default
  polyctl aws account enable             choose the enabled accounts`,
			`--account <aws-profile|account-id> on a resource command still reaches a
disabled account, for that one call. A login made with SSO or access
keys works on its one account.`),
	}
	cmd.AddCommand(accountListCmd(rt), accountCurrentCmd(rt), accountUseCmd(rt), accountEnableCmd(rt), accountDisableCmd(rt))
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
	Default  bool     `json:"default" yaml:"default"`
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
		return []accountRow{{AccountID: id, Profile: c.awsProfile, Profiles: profilesOf(awsAccount{profiles: []string{c.awsProfile}}), Region: c.region, Enabled: true, Default: true}}, nil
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
		def := a.profile == c.cov.def
		region := a.region
		if def && c.region != "" {
			region = c.region
		}
		rows = append(rows, accountRow{AccountID: a.id, Profile: a.profile, Profiles: profilesOf(a), Region: region,
			Enabled: def || !c.cov.isDisabled(a.id), Default: def})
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
uses for each. The ENABLED column says whether polyctl works on an
account, and * marks the default account.`,
			`The account each profile of the shared AWS files reaches is remembered
for a day; --refresh asks AWS again. The command needs the network.`),
		Example: `  polyctl aws account list

  # ask AWS again which account each profile reaches, as JSON
  polyctl aws account list --refresh -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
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
		},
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

// accountGrid is the table of account list: * marks the default account,
// OTHER_PROFILES the profiles that reach an account besides the one used.
func accountGrid(rows []accountRow) output.Grid {
	g := output.Grid{Headers: []string{"ACCOUNT_ID", "AWS_PROFILE", "OTHER_PROFILES", "REGION", "ENABLED"}, Empty: "no accounts",
		Optional: []string{"AWS_PROFILE", "OTHER_PROFILES", "REGION"}}
	for _, r := range rows {
		marker, enabled := "", "no"
		if r.Default {
			marker = " *"
		}
		if r.Enabled {
			enabled = "yes"
		}
		others := slices.DeleteFunc(slices.Clone(r.Profiles), func(p string) bool { return p == r.Profile })
		g.Rows = append(g.Rows, []string{r.AccountID + marker, r.Profile, strings.Join(others, ","), r.Region, enabled})
	}
	return g
}

// currentAccount is what account current shows.
type currentAccount struct {
	Profile string `json:"profile" yaml:"profile"`
	Method  string `json:"method" yaml:"method"`
	// AWSProfile is the default profile of a login made with an AWS
	// profile; Account the default account, when known.
	AWSProfile string   `json:"aws_profile,omitempty" yaml:"aws_profile,omitempty"`
	Account    string   `json:"account_id,omitempty" yaml:"account_id,omitempty"`
	Disabled   []string `json:"disabled_accounts" yaml:"disabled_accounts"`
}

func currentAccountOf(ctx context.Context, rt *app.Runtime, profile string) (currentAccount, loginInfo, error) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil {
		return currentAccount{}, l, err
	}
	disabled := append([]string{}, l.disabled...)
	sort.Strings(disabled)
	return currentAccount{Profile: profile, Method: l.method, AWSProfile: l.def, Account: l.defAccount, Disabled: disabled}, l, nil
}

func renderCurrentAccount(rt *app.Runtime, cur currentAccount) error {
	return rt.Render(cur, func() output.Grid {
		return output.KV("profile", cur.Profile, "method", cur.Method, "aws profile", cur.AWSProfile, "account", cur.Account,
			"disabled", strings.Join(cur.Disabled, ", "))
	})
}

func accountCurrentCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "current",
		Short: "Show the default AWS account and the disabled accounts",
		Long: help(docAccounts,
			`Show the default AWS profile and account of your login, and the disabled
accounts.`,
			`This reads the local configuration only, so it works with --offline too.
The account of the default profile is shown once polyctl has asked AWS
for it. The enabled accounts are all the others: "account list" shows
them.`),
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
// accounts of a profile's AWS login. The default is stored as the AWS
// profile used for it: defProfile when the command named one, else the
// profile the login uses for the account.
type accountBook struct {
	rt         *app.Runtime
	profile    string
	defProfile string
	// def is the default account the command started from.
	def  string
	rows []accountRow
}

func (b *accountBook) Target() platform.Target {
	return platform.Target{Platform: platform.AWS, Profile: b.profile}
}
func (*accountBook) Noun() string    { return "account" }
func (b *accountBook) Label() string { return "aws/" + b.profile }
func (b *accountBook) KeepOne() string {
	return "a login needs one (to drop the login: polyctl auth logout aws --profile " + b.profile + ")"
}

// Save stores the default profile and the disabled accounts in the
// metadata of the login.
func (b *accountBook) Save(ctx context.Context, def string, disabled []string) error {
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
	switch p := b.profileOf(def); {
	case p != "":
		a.Metadata[metaAWSProfile] = p
	case def != b.def:
		return fmt.Errorf("%w: no AWS profile of the shared files is known to reach account %s (polyctl aws account list shows the accounts)", platform.ErrNotFound, def)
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

// profileOf is the AWS profile to store for the default account id.
func (b *accountBook) profileOf(id string) string {
	if b.defProfile != "" {
		return b.defProfile
	}
	for _, r := range b.rows {
		if r.AccountID == id {
			return r.Profile
		}
	}
	return ""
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
	var c *client
	if rt.Flags.Offline {
		for _, a := range l.accounts {
			b.rows = append(b.rows, accountRow{AccountID: a.id, Profile: a.profile, Profiles: profilesOf(a), Region: a.region,
				Enabled: a.profile == l.def || !slices.Contains(l.disabled, a.id), Default: a.profile == l.def})
		}
	} else {
		if c, err = openLogin(ctx, rt); err != nil {
			return nil, app.Coverage{}, err
		}
		if b.rows, err = accountRows(ctx, rt, c); err != nil {
			return nil, app.Coverage{}, err
		}
	}
	def := cur.Account
	for _, r := range b.rows {
		if def == "" && r.Default {
			def = r.AccountID
		}
	}
	if def == "" && c != nil {
		def = c.defaultClient().ownerAccount(ctx)
	}
	// Without the default account, a change of the disabled accounts could
	// disable it: only use, which replaces it, goes on.
	if def == "" && verb != "use" {
		if rt.Flags.Offline {
			return nil, app.Coverage{}, fmt.Errorf("%w: the account of the default AWS profile %s of aws/%s is not known yet: run without --offline", app.ErrOffline, l.def, profile)
		}
		return nil, app.Coverage{}, fmt.Errorf("%w: the account of the default AWS profile %s of aws/%s is not known: its credentials fail (polyctl aws whoami); to make another profile the default: polyctl aws account use <aws-profile>",
			platform.ErrUnauthorized, l.def, profile)
	}
	b.def = def
	return b, app.Coverage{Default: def, Disabled: cur.Disabled}, nil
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

// Resolve turns what --default names, an AWS profile or an account id,
// into the account id. A profile named is the one stored for the default.
func (b *accountBook) Resolve(_ context.Context, ref string) (string, error) {
	ids, err := b.accountRefs([]string{ref})
	if err != nil {
		return "", err
	}
	if ref = strings.TrimSpace(ref); !isAccountID(ref) {
		b.defProfile = ref
	}
	return ids[0], nil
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

// accountOptions are the rows as the options of a pick.
func accountOptions(rows []accountRow) []prompt.Option {
	var opts []prompt.Option
	for _, r := range rows {
		if r.hidden {
			continue
		}
		mark := ""
		switch {
		case r.Default:
			mark = "default"
		case !r.Enabled:
			mark = "disabled"
		}
		opts = append(opts, app.PlaceOption(r.AccountID, r.Profile, mark))
	}
	return opts
}

func accountUseCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "use <aws-profile|account-id>",
		Short: "Make an AWS account the default account",
		Long: help(docAccounts,
			`Make an account the default account of your AWS login: new resources are
created there, and a command works on it when nothing names an account.`,
			`Name the account by an AWS profile of the shared files, whose credentials
polyctl then uses for it, or by its id. A disabled account that becomes
the default is enabled again.`,
			`On a terminal, leave the argument out to choose the account from a list.`),
		Example: `  polyctl aws account use prod

  # by id
  polyctl aws account use 123456789012`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b, cur, err := accountLogin(ctx, rt, "use")
			if err != nil {
				return err
			}
			var id string
			if len(args) > 0 {
				ids, err := b.accountRefs(args)
				if err != nil {
					return err
				}
				id = ids[0]
				if !isAccountID(args[0]) {
					b.defProfile = strings.TrimSpace(args[0])
				}
			} else if id, err = rt.Choose(app.Choice{Title: "Default account", Options: accountOptions(b.rows), Default: cur.Default, Arg: "<aws-profile|account-id>",
				What: "account reached by aws/" + b.profile}); err != nil {
				return err
			}
			if !b.reachable(id) && !rt.Flags.Offline {
				return fmt.Errorf("%w: no AWS profile of the shared files reaches account %s", platform.ErrNotFound, id)
			}
			if b.profileOf(id) == "" {
				return fmt.Errorf("%w: the AWS profile of account %s is not known (run without --offline, or name the profile)", platform.ErrNotFound, id)
			}
			l, _ := loginOf(ctx, rt, b.profile)
			if id == cur.Default && b.profileOf(id) == l.def {
				rt.Infof("account %s is already the default account of aws/%s", id, b.profile)
				return b.Render(ctx)
			}
			var disabled []string
			for _, a := range cur.Disabled {
				if a != id {
					disabled = append(disabled, a)
				}
			}
			if len(disabled) != len(cur.Disabled) {
				rt.Infof("account %s was disabled and is enabled again", id)
			}
			if id == cur.Default {
				// Another profile of the default account: the accounts
				// covered stay the same.
				return app.FinishCoverage(ctx, rt, b, app.Coverage{Default: "", Disabled: cur.Disabled}, id, disabled)
			}
			return app.FinishCoverage(ctx, rt, b, app.Coverage{Default: cur.Default, Disabled: disabled}, id, disabled)
		},
	}
	app.MarkNoDryRun(cmd)
	return cmd
}

func accountEnableCmd(rt *app.Runtime) *cobra.Command {
	var newDefault string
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
  rest is disabled. If you untick the default account, you are asked
  for the new default, unless --default <aws-profile|account-id> names
  it.`,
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
					items = append(items, app.CoverageItem{ID: r.AccountID, Detail: r.Profile, Enabled: r.Enabled, Default: r.Default, Hidden: r.hidden})
				}
				return app.PickCoverage(ctx, rt, b, cur, items, !rt.Flags.Offline, newDefault, "<aws-profile|account-id>")
			}
			ids, err := b.accountRefs(args)
			if err != nil {
				return err
			}
			var on []string
			for _, id := range ids {
				if slices.Contains(cur.Disabled, id) {
					on = append(on, id)
				} else if id != cur.Default && !b.reachable(id) && !rt.Flags.Offline {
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
			return app.FinishCoverage(ctx, rt, b, cur, cur.Default, disabled)
		},
	}
	cmd.Flags().StringVar(&newDefault, "default", "", "new default, <aws-profile|account-id>, when you untick the default account in the list")
	return cmd
}

func accountDisableCmd(rt *app.Runtime) *cobra.Command {
	var newDefault string
	cmd := &cobra.Command{
		Use:   "disable <aws-profile|account-id>...",
		Short: "Disable the AWS accounts you do not use",
		Long: help(docAccounts,
			`Disable the accounts named: polyctl stops syncing, listing and searching
them. Nothing changes in AWS, and "account enable" takes them back.`,
			`What it changes:
  - The local configuration, and what the inventory cached of the
    accounts, which is dropped.
  - Disabling the default account needs a new one: --default
    <aws-profile|account-id> names an enabled account. On a terminal it
    is asked for; in scripts it is a usage error (exit code 2) without
    it.`,
			`At least one argument is required, on a terminal too. To choose from a
list instead, run "account enable" without arguments.`,
			`No confirmation is asked. --dry-run shows what would change.`),
		Example: `  polyctl aws account disable lab 210987654321

  # disabling the default account names its successor
  polyctl aws account disable prod --default staging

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
				if d := strings.TrimSpace(newDefault); d != "" {
					rt.Infof("note: --default %s was not applied: nothing was disabled (to set the default: polyctl aws account use %s)", d, d)
				}
				return app.NothingToDof("%s: already disabled for aws/%s", strings.Join(ids, ", "), b.profile)
			}
			var rest []string
			for _, r := range b.rows {
				if r.Enabled && !r.hidden && !slices.Contains(disabled, r.AccountID) {
					rest = append(rest, r.AccountID)
				}
			}
			sort.Strings(rest)
			def, err := app.NewCoverageDefault(ctx, rt, b, cur, disabled, rest, !rt.Flags.Offline, newDefault)
			if err != nil {
				return err
			}
			return app.FinishCoverage(ctx, rt, b, cur, def, disabled)
		},
	}
	cmd.Flags().StringVar(&newDefault, "default", "", "new default, <aws-profile|account-id>; needed when you disable the default account")
	return cmd
}
