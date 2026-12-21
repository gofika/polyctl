package cf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A Cloudflare command works on the enabled accounts of its login (every
// account its credentials see that was not disabled), or on the one account
// --account names. A disabled account is read live: nothing of it is stored
// in the inventory.

// accountFlagHelp is the usage text of --account.
const accountFlagHelp = "work in this Cloudflare account only, <name|id>; it may be a disabled one"

// addAccountFlag adds --account to a command and everything below it.
func addAccountFlag(rt *app.Runtime, cmd *cobra.Command) {
	app.AddAccountFlag(rt, cmd, accountFlagHelp)
	if rt != nil {
		// A list with --account covers the profiles that know the account.
		rt.SetPinKnower(platform.Cloudflare, func(ctx context.Context, profile string) bool {
			ref := pinnedAccount(rt)
			if ref == "" {
				return true
			}
			_, ok := knownAccount(ctx, rt, profile, ref)
			return ok
		})
	}
}

// pinnedAccount is the value of --account, "" when the flag was not given.
func pinnedAccount(rt *app.Runtime) string { return rt.PinnedAccount() }

// loginAccounts returns the account a profile's Cloudflare login stores
// (storedAccount: "" for most logins), its name and the disabled accounts,
// from the config.
func loginAccounts(rt *app.Runtime, profile string) (stored, storedName string, disabled []string, err error) {
	cfg, err := rt.Config()
	if err != nil {
		return "", "", nil, err
	}
	a, err := cfg.Account(profile, platform.Cloudflare)
	if err != nil {
		return "", "", nil, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
	}
	stored = storedAccount(a.Metadata)
	if stored != "" {
		storedName = strings.TrimSpace(a.Metadata[metaAccountName])
	}
	return stored, storedName, disabledAccounts(a.Metadata), nil
}

// loginDisabled returns the disabled accounts of a profile's Cloudflare
// login.
func loginDisabled(rt *app.Runtime, profile string) ([]string, error) {
	_, _, disabled, err := loginAccounts(rt, profile)
	return disabled, err
}

// knownNames are the names of the accounts of a profile as far as polyctl
// knows them without a request, by id: as the cached zones carry them, else
// as the last listing of the accounts told them, else as the login stored
// them. The name the login stored is as old as the login: an account may
// have been renamed since.
func knownNames(ctx context.Context, rt *app.Runtime, profile string) map[string]string {
	names := keptNames(ctx, rt.Memo(platform.Cloudflare, profile))
	if db, err := rt.DB(); err == nil {
		rows, _ := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResZone})
		for _, r := range rows {
			if id, name := rowAccount(r), zoneAccountName(rowZone(r)); id != "" && name != "" {
				names[id] = name
			}
		}
	}
	if id, name, _, err := loginAccounts(rt, profile); err == nil && id != "" && name != "" && names[id] == "" {
		names[id] = name
	}
	return names
}

// zoneAccount is the account id a zone carries, "" when it names none.
func zoneAccount(z platform.Zone) string {
	id, _ := z.Extra["account_id"].(string)
	return id
}

// zoneAccountName is the account name a zone carries.
func zoneAccountName(z platform.Zone) string {
	name, _ := z.Extra["account_name"].(string)
	return name
}

// rowZone decodes a cached zone row.
func rowZone(r inventory.Resource) platform.Zone {
	var z platform.Zone
	_ = r.Decode(&z)
	if z.ID == "" {
		z.ID = r.ID
	}
	if z.Name == "" {
		z.Name = r.Name
	}
	return z
}

// rowAccount is the account of a cached zone row: its parent, or, for a
// row stored before the rows had one, the account the zone carries.
func rowAccount(r inventory.Resource) string {
	if r.ParentID != "" {
		return r.ParentID
	}
	return zoneAccount(rowZone(r))
}

// knownAccount resolves an account reference without the network: the id
// of the account the login stores, of a disabled account or of an account
// the cached zones and buckets carry, or a name the profile knows (that of
// the stored account, and those the cached zones carry) when it names one
// account.
func knownAccount(ctx context.Context, rt *app.Runtime, profile, ref string) (string, bool) {
	def, _, disabled, err := loginAccounts(rt, profile)
	if err != nil || ref == "" {
		return "", false
	}
	if ref == def || slices.Contains(disabled, ref) {
		return ref, true
	}
	var ids []string
	add := func(id, name string) {
		if id != "" && strings.EqualFold(name, ref) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	add(def, rt.LocateAccount(ctx, platform.Cloudflare, profile, def).AccountName)
	if db, err := rt.DB(); err == nil {
		rows, _ := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResZone})
		for _, r := range rows {
			z := rowZone(r)
			if rowAccount(r) == ref {
				return ref, true
			}
			add(zoneAccount(z), zoneAccountName(z))
		}
		buckets, _ := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResR2Bucket})
		for _, r := range buckets {
			if r.ParentID == ref {
				return ref, true
			}
		}
	}
	if len(ids) == 1 {
		return ids[0], true
	}
	return "", false
}

// invalidCredentialCodes are the Cloudflare error codes of credentials
// that are refused altogether, whatever they ask for.
var invalidCredentialCodes = map[int]bool{
	9109: true, // Invalid access token
	9106: true, // Missing X-Auth-Key, X-Auth-Email or Authorization headers
	9103: true, // Unknown X-Auth-Key or X-Auth-Email
	6003: true, // Invalid request headers
	6111: true, // Invalid format for Authorization header
}

// notPermitted reports whether err is the answer to credentials that work
// but may not make this request (HTTP 403 without a code of refused
// credentials): a token without the permission, a browser login without
// the scope.
func notPermitted(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusForbidden {
		return false
	}
	for _, m := range e.Errors {
		if invalidCredentialCodes[m.Code] {
			return false
		}
	}
	return true
}

// visibleAccounts lists the accounts the credentials see. Credentials that
// may not list accounts have them read off their zones: that list holds
// the accounts with a zone only, and complete is false. It is empty,
// without an error, for credentials that may list neither, or that see no
// zone: they cannot list their accounts.
//
// A listing that fails for another reason (the network, a server error,
// credentials that are refused altogether) is an error: it says nothing
// about what the credentials may list.
func visibleAccounts(ctx context.Context, a *api) (accounts []account, complete bool, err error) {
	accounts, err = a.listAccounts(ctx)
	switch {
	case err == nil && len(accounts) > 0:
		return accounts, true, nil
	case err != nil && !notPermitted(err):
		return nil, false, err
	}
	byZone, err := a.accountsOfZones(ctx)
	if err != nil && !notPermitted(err) {
		return nil, false, err
	}
	return byZone, false, nil
}

// resolveAccountRef turns the account a user names for a profile, by id or
// by name, into its id:
//
//   - an id or a name the profile knows (see knownAccount), without the
//     network;
//   - else among the accounts the credentials see, by id, then by name: a
//     name several of them carry is a list to choose from in the
//     interactive flow and ambiguous (exit code 5) otherwise, and an account
//     that is not among them is not found (exit code 4);
//   - credentials that cannot list their accounts have the reference taken
//     as the id.
//
// With --offline a reference the profile does not know cannot be resolved
// (exit code 6).
func resolveAccountRef(ctx context.Context, rt *app.Runtime, profile, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if id, ok := knownAccount(ctx, rt, profile, ref); ok {
		return id, nil
	}
	if rt.Flags.Offline {
		return "", fmt.Errorf("%w: account %q is not known to cf/%s and cannot be looked up with --offline", app.ErrOffline, ref, profile)
	}
	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return "", err
	}
	accounts, complete, err := visibleAccounts(ctx, c.api)
	if err != nil {
		return "", fmt.Errorf("look up account %q: %w", ref, err)
	}
	if complete {
		c.keepNames(ctx, accounts)
	}
	return matchAccount(rt, profile, ref, "--account: ", accounts, complete)
}

// matchAccount finds the account a reference names among the accounts the
// credentials of a profile see (see resolveAccountRef); complete says the
// list is not one read off the zones. prefix starts the usage error of a
// name that cannot be looked up. A name several accounts carry is a list
// to choose from in the interactive flow and ambiguous (exit code 5)
// otherwise.
func matchAccount(rt *app.Runtime, profile, ref, prefix string, accounts []account, complete bool) (string, error) {
	if len(accounts) == 0 {
		if cerr := checkAccountID(ref); cerr != nil {
			return "", app.UsageErrf("%sthe credentials of cf/%s cannot list accounts, so an account name cannot be looked up: pass the account id", prefix, profile)
		}
		return ref, nil
	}
	for _, a := range accounts {
		if a.ID == ref {
			return ref, nil
		}
	}
	var named []account
	for _, a := range accounts {
		if strings.EqualFold(a.Name, ref) {
			named = append(named, a)
		}
	}
	switch {
	case len(named) == 1:
		return named[0].ID, nil
	case len(named) > 1:
		cands := make([]string, 0, len(named))
		for _, a := range named {
			cands = append(cands, a.owner().Full())
		}
		amb := &app.AmbiguousError{What: fmt.Sprintf("account %q", ref), Candidates: cands, Hint: "pass the account id to choose"}
		a, err := app.OneOfBy(rt, amb, named, func(a account) string { return a.ID }, func(a account) string {
			return accountOption(a.ID, a.Name, "cf/"+profile).Label
		})
		if err != nil {
			return "", err
		}
		return a.ID, nil
	case !complete && checkAccountID(ref) == nil:
		// The list holds the accounts with a zone only: the reference may
		// be the id of one without.
		return ref, nil
	}
	return "", platform.Unanswered(fmt.Errorf("%w: account %q is not visible to the credentials of cf/%s (visible: %s)", platform.ErrNotFound, ref, profile, accountNames(accounts)))
}

// acctScope is what one call covers in one profile.
type acctScope struct {
	profile string
	// def is the account the login stores ("" for most logins): a row
	// that names no account counts as one of it.
	def string
	// disabled are the accounts of the login kept out of every sync, list
	// and lookup.
	disabled []string
	// pin is the account of --account, "" without the flag.
	pin string
	// live says --account names a disabled account: it is read live and
	// nothing of it is stored.
	live bool
}

// keeps reports whether an object of account is in the scope: of the
// account of --account with the flag, of an account that is not disabled
// without it.
//
// A cached row of a disabled account is out of scope: the account may have
// been disabled (a new login, an edited config.yaml) while the set that
// holds the row is still fresh, and a command must not find, let alone
// change, a zone of an account the login was taken off.
func (s acctScope) keeps(account string) bool {
	if account == "" {
		account = s.def
	}
	switch {
	case account == "":
		return true
	case s.pin != "":
		return account == s.pin
	}
	return !slices.Contains(s.disabled, account)
}

// scopeOf is the scope of a profile without --account.
func scopeOf(rt *app.Runtime, profile string) (acctScope, error) {
	def, _, disabled, err := loginAccounts(rt, profile)
	if err != nil {
		return acctScope{}, err
	}
	return acctScope{profile: profile, def: def, disabled: disabled}, nil
}

// profileScope is the scope of the call in profile: the enabled accounts
// of its login, or the account of --account, which is read live when it
// is a disabled one.
func profileScope(ctx context.Context, rt *app.Runtime, profile string) (acctScope, error) {
	s, err := scopeOf(rt, profile)
	if err != nil {
		return acctScope{}, err
	}
	ref := pinnedAccount(rt)
	if ref == "" {
		return s, nil
	}
	if s.pin, err = resolveAccountRef(ctx, rt, profile, ref); err != nil {
		return acctScope{}, err
	}
	s.live = slices.Contains(s.disabled, s.pin)
	return s, nil
}

// localScope is profileScope without the network, for shell completion: an
// --account the profile does not know filters nothing.
func localScope(ctx context.Context, rt *app.Runtime, profile string) acctScope {
	s, _ := scopeOf(rt, profile)
	s.profile = profile
	if ref := pinnedAccount(rt); ref != "" {
		s.pin, _ = knownAccount(ctx, rt, profile, ref)
	}
	return s
}

// cloudflareProfiles are the profiles with a Cloudflare login, restricted
// by --profile.
func cloudflareProfiles(rt *app.Runtime) ([]config.AccountRef, error) {
	all, err := rt.Accounts()
	if err != nil {
		return nil, err
	}
	var out []config.AccountRef
	for _, a := range all {
		if a.Platform == platform.Cloudflare {
			out = append(out, a)
		}
	}
	return out, nil
}

// routeScopes are the scopes of a command that finds its zone among the
// Cloudflare logins (restricted by --profile): the enabled accounts of
// each, or, with --account, that account in the logins that know it (see
// knownAccount) and do not disable it. When no login does, the account is
// taken through the profile every Cloudflare command would use, which may
// ask the credentials for it: the one scope returned then has live set
// when the account is disabled there.
func routeScopes(ctx context.Context, rt *app.Runtime) ([]acctScope, error) {
	profiles, err := cloudflareProfiles(rt)
	if err != nil {
		return nil, err
	}
	ref := pinnedAccount(rt)
	var out []acctScope
	for _, p := range profiles {
		s, err := scopeOf(rt, p.Profile)
		if err != nil {
			return nil, err
		}
		if ref == "" {
			out = append(out, s)
			continue
		}
		if id, ok := knownAccount(ctx, rt, p.Profile, ref); ok && !slices.Contains(s.disabled, id) {
			s.pin = id
			out = append(out, s)
		}
	}
	if ref == "" || len(out) > 0 {
		return out, nil
	}
	profile, err := rt.ProfileFor(platform.Cloudflare)
	if err != nil {
		return nil, err
	}
	s, err := profileScope(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	return []acctScope{s}, nil
}

// cacheable reports whether what a profile reads of account belongs in the
// inventory: the account is not disabled. Something that names no account
// is kept.
func cacheable(rt *app.Runtime, profile, account string) bool {
	_, _, disabled, err := loginAccounts(rt, profile)
	return err != nil || account == "" || !slices.Contains(disabled, account)
}

// zoneCand is one candidate of an ambiguous zone lookup.
type zoneCand struct {
	profile              string
	account, accountName string
	id, status           string
}

// where is the place of the candidate. The account is what chooses: its id
// is always said.
func (c zoneCand) where() platform.Target {
	return platform.Target{Platform: platform.Cloudflare, Profile: c.profile, Account: c.account, AccountName: c.accountName, ShowID: true}
}

// String is the candidate in the error: "cf/work, account Acme
// (acc1), zone <id>, active".
func (c zoneCand) String() string { return c.where().String() + ", " + c.facts() }

// facts is the candidate without its place: "zone <id>, active".
func (c zoneCand) facts() string {
	s := "zone " + c.id
	if c.status != "" {
		s += ", " + c.status
	}
	return s
}

// cells is the candidate as an option of the pick that settles the lookup:
// "cf/work  Acme  active  account acc1  <zone id>". A fact the
// candidate does not have shows "-" in its cell. The profile comes first:
// one zone seen through two logins differs in nothing else, and a label is
// cut at its end when the terminal is narrower than its cells.
func (c zoneCand) cells() string {
	return prompt.Cells(append([]string{"cf/" + c.profile}, c.factCells()...)...)
}

// factCells are the cells of the candidate other than its profile: the
// name of the account, the status, the account and the zone id. The two ids
// take 32 columns each and a label is cut at its end, so what a person can
// read comes before them, and the account, which tells zones of one name
// apart, before the zone id.
func (c zoneCand) factCells() []string {
	account := ""
	if c.account != "" {
		account = "account " + c.account
	}
	return []string{c.accountName, c.status, account, c.id}
}

func candOfZone(profile string, z platform.Zone) zoneCand {
	return zoneCand{profile: profile, account: zoneAccount(z), accountName: zoneAccountName(z), id: z.ID, status: z.Status}
}

// candOfRow is the candidate of a cached zone row, whose parent is the
// account also when the zone names none.
func candOfRow(profile string, r inventory.Resource) zoneCand {
	c := candOfZone(profile, rowZone(r))
	c.account = rowAccount(r)
	return c
}

func candOfAPIZone(profile string, z apiZone) zoneCand {
	return zoneCand{profile: profile, account: z.Account.ID, accountName: z.Account.Name, id: z.ID, status: z.Status}
}

// zoneHint is the hint of an ambiguous zone: the flags whose value differs
// among the candidates, and, for a command that takes a zone id (byID), the
// zone id when the ids differ. They do not when the candidates are one
// zone seen through two logins: only --profile chooses then.
func zoneHint(cands []zoneCand, byID bool) string {
	distinct := func(get func(zoneCand) string) bool {
		for _, c := range cands[1:] {
			if get(c) != get(cands[0]) {
				return true
			}
		}
		return false
	}
	var flags []string
	if distinct(func(c zoneCand) string { return c.profile }) {
		flags = append(flags, "--profile <name>")
	}
	if distinct(func(c zoneCand) string { return c.account }) {
		flags = append(flags, "--account <id or name>")
	}
	byID = byID && distinct(func(c zoneCand) string { return c.id })
	switch {
	case len(flags) == 0 && byID:
		return "pass the zone id to choose"
	case len(flags) == 0:
		return "name the account or the login of the zone to choose"
	case !byID:
		return "pass " + strings.Join(flags, " or ") + " to choose"
	}
	return "pass " + strings.Join(flags, " or ") + ", or the zone id, to choose"
}

// ambiguousZone is the error of a zone name several accounts hold a zone
// of: every candidate with its account, and what chooses one (byID: the
// command takes a zone id as well). The interactive flow turns it into a
// pick (app.OneOf); the non-interactive flow returns it (exit code 5).
func ambiguousZone(ref string, cands []zoneCand, byID bool) *app.AmbiguousError {
	names := make([]string, 0, len(cands))
	for _, c := range cands {
		names = append(names, c.String())
	}
	return &app.AmbiguousError{What: fmt.Sprintf("zone %q", ref), Candidates: names, Hint: zoneHint(cands, byID)}
}

// pickAmbiguousZone settles a zone name that several zones of the API
// carry. byID says the command takes a zone id in place of the name.
func pickAmbiguousZone(rt *app.Runtime, profile, ref string, zs []apiZone, byID bool) (*apiZone, error) {
	cands := make([]zoneCand, 0, len(zs))
	for _, z := range zs {
		cands = append(cands, candOfAPIZone(profile, z))
	}
	z, err := app.OneOf(rt, ambiguousZone(ref, cands, byID), zs, func(z apiZone) string { return candOfAPIZone(profile, z).cells() })
	if err != nil {
		return nil, err
	}
	return &z, nil
}

// disabledZoneErr is the answer for a zone in an account that is disabled
// for the login. It is no answer to a query (platform.Unanswered): the zone
// is there, and the login was told to leave it alone.
func disabledZoneErr(name, id string, acc account) error {
	return platform.Unanswered(fmt.Errorf("%w: zone %s (%s) is in account %s, which is disabled for this login: enable it with \"polyctl cf account enable %s\", or pass --account %s to the cf commands",
		platform.ErrNotFound, platform.NormalizeDomain(name), id, acc.owner().Full(), acc.ID, acc.ID))
}

// disabledNameErr is the answer for a zone name that only a disabled
// account holds a zone of; see disabledZoneErr.
func disabledNameErr(name string, acc account) error {
	return platform.Unanswered(fmt.Errorf("%w: zone %q (it is in account %s, which is disabled: polyctl cf account enable %s, or --account %s)",
		platform.ErrNotFound, name, acc.owner().Full(), acc.ID, acc.ID))
}

// zoneOfDisabledAccount asks the platform whether the zone ref (a
// normalized name or an id), which the enabled accounts of the login do
// not hold, is a zone of a disabled account, and returns the error that
// names that account then; nil otherwise, also when the platform cannot
// be asked. a is the API of the profile's login, not pinned.
func zoneOfDisabledAccount(ctx context.Context, a *api, ref string) error {
	if !strings.Contains(ref, ".") {
		z, err := a.getZone(ctx, ref)
		if err != nil {
			return nil
		}
		if acc := z.Account.ID; acc != "" && !a.covers(acc) {
			return disabledZoneErr(z.Name, z.ID, z.Account)
		}
		return nil
	}
	zs, others, err := a.zonesNamedAll(ctx, ref)
	if err != nil || len(zs) > 0 || len(others) == 0 {
		return nil
	}
	return disabledNameErr(ref, others[0].Account)
}

// otherAccountErr is the usage error of a zone id given with the --account
// of another account.
func otherAccountErr(ref string, acc account, pin string) error {
	return app.UsageErrf("zone %q is of account %s, not of --account %s: drop --account or name a zone of that account", ref, acc.owner().Full(), pin)
}

// findLiveZone looks a zone up on the platform for a scope: a name among
// the accounts of the scope (several zones of it are a pick in the
// interactive flow and exit code 5 otherwise), an id with a check of its
// account. a is the API of the profile's login.
func findLiveZone(ctx context.Context, rt *app.Runtime, a *api, sc acctScope, ref string) (*apiZone, error) {
	if sc.pin != "" {
		a = a.pin(sc.pin)
	}
	name := platform.NormalizeDomain(ref)
	if !strings.Contains(name, ".") {
		z, err := a.getZone(ctx, ref)
		if err != nil {
			return nil, err
		}
		switch acc := z.Account.ID; {
		case acc == "" || a.covers(acc):
		case sc.pin != "":
			return nil, otherAccountErr(ref, z.Account, sc.pin)
		default:
			return nil, disabledZoneErr(z.Name, z.ID, z.Account)
		}
		return z, nil
	}
	// One request tells the zones of the name in the accounts of the
	// scope and the ones in a disabled account, which the answer names.
	zs, others, err := a.zonesNamedAll(ctx, name)
	if err != nil {
		return nil, err
	}
	switch len(zs) {
	case 1:
		return &zs[0], nil
	case 0:
		if sc.pin != "" {
			return nil, fmt.Errorf("%w: zone %q in %s", platform.ErrNotFound, name, rt.LocateAccount(ctx, platform.Cloudflare, sc.profile, sc.pin))
		}
		if len(others) > 0 {
			return nil, disabledNameErr(name, others[0].Account)
		}
		return nil, fmt.Errorf("%w: zone %q", platform.ErrNotFound, name)
	}
	return pickAmbiguousZone(rt, sc.profile, name, zs, true)
}
