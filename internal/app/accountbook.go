package app

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login that covers every account the profiles of a local file reach
// (an AWS profile login, an aliyun CLI login) stores the accounts the user
// disabled in its metadata (MetaDisabledAccounts). The account commands of
// such platforms (list, enable, disable) share what follows: the accounts
// of one login (AccountBook, a CoverageBook), what the config and the memo
// tell of them without the network (LoginAccounts), and the flows of
// enable and disable.

// MetaDisabledAccounts is the metadata key of the disabled accounts of a
// login that covers several accounts: comma-separated account ids.
const MetaDisabledAccounts = "disabled_accounts"

// DisabledAccounts returns the disabled accounts of a login from its
// metadata, sorted.
func DisabledAccounts(meta map[string]string) []string {
	out := platform.SplitIDs(meta[MetaDisabledAccounts])
	sort.Strings(out)
	return out
}

// AccountRow is one account of a login, as the account commands see it.
type AccountRow struct {
	ID string
	// Profile is the profile used for the account; Profiles every profile
	// that reaches it, Profile first.
	Profile  string
	Profiles []string
	Region   string
	Enabled  bool
	// Hidden marks a disabled account no profile reaches any more.
	Hidden bool
	// Unusable is why a profile cannot be used (ID is then ""): a row of
	// the profile, not of an account.
	Unusable string
}

// AccountKind is what a platform tells the shared account code about the
// profiles its logins cover.
type AccountKind struct {
	Platform platform.ID
	// Word names one profile: "AWS profile".
	Word string
	// Source names where the profiles are: "the shared files".
	Source string
	// Arg is what names an account: "<aws-profile|account-id>".
	Arg string
	// IsID reports whether a name is an account id.
	IsID func(string) bool
}

// AccountBook is the accounts of one login, for the coverage helpers
// (CoverageBook) and the account commands.
type AccountBook struct {
	Kind    AccountKind
	RT      *Runtime
	Profile string
	Rows    []AccountRow
	// Show prints the login as its current command does.
	Show func(ctx context.Context) error
}

func (b *AccountBook) Target() platform.Target {
	return platform.Target{Platform: b.Kind.Platform, Profile: b.Profile}
}
func (*AccountBook) Noun() string    { return "account" }
func (b *AccountBook) Label() string { return string(b.Kind.Platform) + "/" + b.Profile }
func (b *AccountBook) KeepOne() string {
	return fmt.Sprintf("a login needs one (to drop the login: polyctl auth logout %s --profile %s)", b.Kind.Platform, b.Profile)
}

// Save stores the disabled accounts in the metadata of the login.
func (b *AccountBook) Save(_ context.Context, disabled []string) error {
	cfg, err := b.RT.ReloadConfig()
	if err != nil {
		return err
	}
	a, err := cfg.Account(b.Profile, b.Kind.Platform)
	if err != nil {
		return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	sort.Strings(disabled)
	if len(disabled) == 0 {
		delete(a.Metadata, MetaDisabledAccounts)
	} else {
		a.Metadata[MetaDisabledAccounts] = strings.Join(disabled, ",")
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	_, err = b.RT.ReloadConfig()
	return err
}

func (b *AccountBook) Render(ctx context.Context) error { return b.Show(ctx) }

// Option is an account in a pick: its id and the profile used for it.
func (b *AccountBook) Option(_ context.Context, id, detail, mark string) prompt.Option {
	for _, r := range b.Rows {
		if detail == "" && r.ID == id {
			detail = r.Profile
		}
	}
	return PlaceOption(id, detail, mark)
}

// AccountRefs turns the profiles and account ids a command names into
// account ids, by the rows of the login. A name no row knows is not found;
// an account id is taken as it is (a disabled one may be unreachable).
func (b *AccountBook) AccountRefs(refs []string) ([]string, error) {
	var out []string
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		id := ""
		for _, r := range b.Rows {
			if r.ID != "" && (r.Profile == ref || slices.Contains(r.Profiles, ref)) {
				id = r.ID
			}
		}
		if id == "" && b.Kind.IsID(ref) {
			id = ref
		}
		if id == "" {
			return nil, fmt.Errorf("%w: %s is neither an %s of %s that reaches an account nor an account id (polyctl %s account list shows them)", platform.ErrNotFound, ref, b.Kind.Word, b.Kind.Source, b.Kind.Platform)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// reachable reports whether a row of the login reaches account id.
func (b *AccountBook) reachable(id string) bool {
	return slices.ContainsFunc(b.Rows, func(r AccountRow) bool { return r.ID == id && !r.Hidden })
}

// EnableAccounts is account enable: without arguments on a terminal one
// list of every account, the enabled ones ticked (PickCoverage); with
// arguments the accounts named are enabled and the others stay as they
// are.
func EnableAccounts(ctx context.Context, rt *Runtime, b *AccountBook, cur Coverage, args []string) error {
	if len(args) == 0 {
		items := make([]CoverageItem, 0, len(b.Rows))
		for _, r := range b.Rows {
			if r.ID == "" {
				continue
			}
			items = append(items, CoverageItem{ID: r.ID, Detail: r.Profile, Enabled: r.Enabled, Hidden: r.Hidden})
		}
		return PickCoverage(ctx, rt, b, cur, items, !rt.Flags.Offline, b.Kind.Arg)
	}
	ids, err := b.AccountRefs(args)
	if err != nil {
		return err
	}
	var on []string
	for _, id := range ids {
		if slices.Contains(cur.Disabled, id) {
			on = append(on, id)
		} else if !b.reachable(id) && !rt.Flags.Offline {
			return fmt.Errorf("%w: no %s of %s reaches account %s: nothing to enable", platform.ErrNotFound, b.Kind.Word, b.Kind.Source, id)
		}
	}
	if len(on) == 0 {
		return NothingToDof("%s: already enabled for %s", strings.Join(ids, ", "), b.Label())
	}
	var disabled []string
	for _, a := range cur.Disabled {
		if !slices.Contains(on, a) {
			disabled = append(disabled, a)
		}
	}
	return FinishCoverage(ctx, rt, b, cur, disabled)
}

// DisableAccounts is account disable: the accounts named are disabled, at
// least one staying enabled (KeepOneEnabled). An account id no profile of
// the login reaches is not found, unless --offline (nothing is checked).
func DisableAccounts(ctx context.Context, rt *Runtime, b *AccountBook, cur Coverage, args []string) error {
	ids, err := b.AccountRefs(args)
	if err != nil {
		return err
	}
	disabled := append([]string(nil), cur.Disabled...)
	var off []string
	for _, id := range ids {
		if !slices.Contains(disabled, id) {
			if !b.reachable(id) && !rt.Flags.Offline {
				return fmt.Errorf("%w: no %s of %s reaches account %s: nothing to disable", platform.ErrNotFound, b.Kind.Word, b.Kind.Source, id)
			}
			off = append(off, id)
			disabled = append(disabled, id)
		}
	}
	if len(off) == 0 {
		return NothingToDof("%s: already disabled for %s", strings.Join(ids, ", "), b.Label())
	}
	var rest []string
	for _, r := range b.Rows {
		if r.ID != "" && r.Enabled && !r.Hidden && !slices.Contains(disabled, r.ID) {
			rest = append(rest, r.ID)
		}
	}
	sort.Strings(rest)
	if err := KeepOneEnabled(b, rest, !rt.Flags.Offline); err != nil {
		return err
	}
	return FinishCoverage(ctx, rt, b, cur, disabled)
}

// DisableArgs is the argument check of account disable: at least one
// account, on a terminal too.
func DisableArgs(id platform.ID) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return UsageErrf(`name the accounts to disable, or choose from the list with "polyctl %s account enable"`, id)
		}
		return cobra.RangeArgs(1, 100)(cmd, args)
	}
}

// LoginAccounts is what the config and the memo tell of the accounts of a
// login, without the network: whether it covers several, the account of
// the rows stored before rows carried their account (HomeAccount), the
// disabled accounts and the accounts the memo knows, by id.
type LoginAccounts struct {
	Multi       bool
	HomeAccount string
	Disabled    []string
	Accounts    []platform.ReachAccount
}

// AccountOfProfile is the account the memo says a profile reaches.
func (l LoginAccounts) AccountOfProfile(name string) (string, bool) {
	for _, a := range l.Accounts {
		if slices.Contains(a.Profiles, name) {
			return a.ID, true
		}
	}
	return "", false
}

// Reaches reports whether the login reaches account id, by what the config
// and the memo know.
func (l LoginAccounts) Reaches(id string) bool {
	if id == "" {
		return false
	}
	if id == l.HomeAccount {
		return true
	}
	return slices.ContainsFunc(l.Accounts, func(a platform.ReachAccount) bool { return a.ID == id })
}

// ProfileOf is the profile used for account id, "" when none is known.
func (l LoginAccounts) ProfileOf(id string) string {
	for _, a := range l.Accounts {
		if a.ID == id {
			return a.Profile
		}
	}
	return ""
}

// Cell names an account in a table: the profile used for it, else its id.
func (l LoginAccounts) Cell(account string) string {
	if account == "" {
		account = l.HomeAccount
	}
	if p := l.ProfileOf(account); p != "" {
		return p
	}
	return account
}

// PinnedID is the account --account names, resolved without the network
// (a profile name the memo knows, an account id): "" without --account. A
// name the memo does not know is returned as it is.
func (l LoginAccounts) PinnedID(rt *Runtime) string {
	ref := rt.PinnedAccount()
	if ref == "" {
		return ""
	}
	if id, ok := l.AccountOfProfile(ref); ok {
		return id
	}
	return ref
}

// Enabled are the accounts the memo knows that are not disabled.
func (l LoginAccounts) Enabled() []string {
	var out []string
	for _, a := range l.Accounts {
		if !slices.Contains(l.Disabled, a.ID) {
			out = append(out, a.ID)
		}
	}
	return out
}

// OnlyID is the account a call is about when it is about one only: the one
// of --account, else the single enabled account of the login. It is "" for
// several, and while the memo does not know the account. The title of a
// list without rows names it: there is no ACCOUNT column to say it.
func (l LoginAccounts) OnlyID(rt *Runtime) string {
	if pin := l.PinnedID(rt); pin != "" {
		if l.Reaches(pin) {
			return pin
		}
		return ""
	}
	if ids := l.Enabled(); len(ids) == 1 {
		return ids[0]
	}
	return ""
}

// Keeps reports whether a cached row of account ("" for a row stored
// before rows carried it: the home account) is in the scope of the call:
// the account of --account with it, any account that is not disabled
// without it. A row of a disabled account is out of scope: the account may
// have been disabled while the set that holds the row is still fresh. It
// reads the config and the memo alone, so it holds with --offline too.
func (l LoginAccounts) Keeps(rt *Runtime, account string) bool {
	if account == "" {
		account = l.HomeAccount
	}
	if pin := l.PinnedID(rt); pin != "" {
		return account == pin || (account == "" && pin == l.HomeAccount)
	}
	return account == "" || !slices.Contains(l.Disabled, account)
}

// RegionOf is the region a list without --region shows of account: the
// region of the profile used for it; region (the region of the list) for
// the home account, with an explicit region, or when it is not known.
func (l LoginAccounts) RegionOf(account, region string, explicit bool) string {
	if explicit || !l.Multi || account == "" || account == l.HomeAccount {
		return region
	}
	for _, a := range l.Accounts {
		if a.ID == account && a.Region != "" {
			return a.Region
		}
	}
	return region
}

// HeaderAccount is the context column of the lists of a login of several
// accounts: the account a row belongs to, by the profile used for it.
const HeaderAccount = "ACCOUNT"

// WithAccounts adds the ACCOUNT context column to a grid of a login of
// several accounts, one cell per row in the order of the rows. A grid of
// another login is returned as it is.
func (l LoginAccounts) WithAccounts(g output.Grid, accounts []string) output.Grid {
	if !l.Multi || len(accounts) != len(g.Rows) {
		return g
	}
	g.Headers = append([]string{HeaderAccount}, g.Headers...)
	for i, r := range g.Rows {
		g.Rows[i] = append([]string{l.Cell(accounts[i])}, r...)
	}
	if !slices.Contains(g.Context, HeaderAccount) {
		g.Context = append([]string{HeaderAccount}, g.Context...)
	}
	return g
}
