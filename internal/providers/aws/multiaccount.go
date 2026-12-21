package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// accountConcurrency bounds the accounts read at the same time.
const accountConcurrency = app.AccountConcurrency

// notef prints a note (stderr). Tests replace it to capture the output.
var notef = output.Notef

// multi reports whether the lists and lookups of the client cover several
// accounts: a client of a profile login that is not bound to one account.
func (c *client) multi() bool {
	return c.cov != nil && c.cov.src.multi() && !c.pinned
}

// label names the login of the client: "aws/<profile>".
func (c *client) label() string {
	if c.cov == nil || c.cov.profile == "" {
		return string(platform.AWS)
	}
	return string(platform.AWS) + "/" + c.cov.profile
}

// enabledAccounts are the accounts the syncs, lists and lookups of the
// login cover, by id: every account a profile of the shared files reaches
// but the disabled ones. For a login of one account (console, keys) it is that
// account. The profiles whose account is not known are left out, with a
// note once per run.
func (c *client) enabledAccounts(ctx context.Context) ([]awsAccount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.cov == nil || !c.cov.src.multi() {
		return []awsAccount{{ID: c.ownerAccount(ctx), Profile: c.awsProfile, Profiles: []string{c.awsProfile}, Region: c.region}}, nil
	}
	all, _, err := c.cov.resolve(ctx, false, true)
	if err != nil {
		return nil, err
	}
	if unknown := c.cov.takeNote(); len(unknown) > 0 {
		notef("%s", unknownNote(c.label(), unknown))
	}
	var out []awsAccount
	for _, a := range all {
		if !c.cov.isDisabled(a.ID) {
			out = append(out, a)
		}
	}
	if !slices.ContainsFunc(all, func(a awsAccount) bool { return slices.Contains(a.Profiles, c.cov.def) }) {
		// The home profile was never checked: its account is the one its
		// credentials say, asked here.
		if id := c.ownerAccount(ctx); id != "" && !c.cov.isDisabled(id) && !slices.ContainsFunc(out, func(a awsAccount) bool { return a.ID == id }) {
			out = append(out, awsAccount{ID: id, Profile: c.cov.def, Profiles: []string{c.cov.def}, Region: c.region})
			sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		}
	}
	return out, nil
}

// sweep are the accounts a list or lookup of the client reads: its own
// account for a client bound to one, the enabled accounts otherwise.
func (c *client) sweep(ctx context.Context) ([]awsAccount, error) {
	if !c.multi() {
		return []awsAccount{{ID: c.ownerAccount(ctx), Profile: c.awsProfile, Profiles: []string{c.awsProfile}, Region: c.region}}, nil
	}
	return c.enabledAccounts(ctx)
}

// homeClient is the client of the home profile of the login.
func (c *client) homeClient() *client {
	if c.cov != nil && c.cov.defClient != nil {
		return c.cov.defClient
	}
	return c
}

// inAccount returns the client of account id of the login, bound to it:
// its lists and lookups read that account alone. An account is worked in
// with the credentials of the profile used for it (accountsOf), or, when
// they are refused, of the next profile that reaches it; an account no
// checked profile is known to reach but the home profile does, with those
// of the home profile. An id the login does not
// reach is not found. A client bound to account id already (the one of
// --account, which may use another profile of the account) is returned as
// it is.
func (c *client) inAccount(ctx context.Context, id string) (*client, error) {
	if c.pinned && id != "" && id == c.account {
		return c, nil
	}
	if id == "" || c.cov == nil || !c.cov.src.multi() {
		if id != "" && c.cov != nil {
			if own := c.ownerAccount(ctx); own != "" && own != id {
				return nil, platform.Unanswered(fmt.Errorf("%w: AWS account %s is not the account of %s (%s)", platform.ErrNotFound, id, c.label(), own))
			}
		}
		return c.bound(), nil
	}
	cov := c.cov
	cov.mu.Lock()
	if cached := cov.clients[id]; cached != nil {
		cov.mu.Unlock()
		return cached, nil
	}
	cov.mu.Unlock()
	if _, _, err := cov.resolve(ctx, false, true); err != nil {
		return nil, err
	}
	a, ok := cov.account(id)
	home := c.homeClient()
	var out *client
	switch {
	case ok && a.Profile == cov.def, !ok && home.ownerAccount(ctx) == id:
		cp := *home
		cp.account, cp.pinned = id, true
		out = &cp
	case !ok:
		return nil, platform.Unanswered(fmt.Errorf("%w: no AWS profile of %s reaches account %s (polyctl aws account list shows the accounts)", platform.ErrNotFound, c.label(), id))
	default:
		var err error
		if out, err = cov.open(ctx, a); err != nil {
			return nil, err
		}
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.clients == nil {
		cov.clients = map[string]*client{}
	}
	if cached := cov.clients[id]; cached != nil {
		return cached, nil
	}
	cov.clients[id] = out
	return out, nil
}

// open makes the client of account a with the credentials of its profile,
// or of the next profile of the account when they are refused.
func (cov *coverage) open(ctx context.Context, a awsAccount) (*client, error) {
	rs, err := cov.src.reaches(ctx)
	if err != nil {
		return nil, err
	}
	var first error
	for _, name := range a.Profiles {
		i := slices.IndexFunc(rs, func(r reach) bool { return r.name == name })
		if i < 0 {
			continue
		}
		cfg, err := rs[i].load(ctx)
		if err == nil && cfg.Credentials != nil {
			_, err = cfg.Credentials.Retrieve(ctx)
			err = mapErr(err)
		}
		if err != nil {
			if first == nil {
				first = fmt.Errorf("AWS profile %s: %w", name, err)
			}
			if errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			return nil, first
		}
		region := cfg.Region
		if cov.region != "" {
			region = cov.region
		}
		out := newClient(cfg, regionOrDefault(region))
		out.account, out.awsProfile, out.cov, out.pinned = a.ID, name, cov, true
		return out, nil
	}
	if first == nil {
		first = platform.Unanswered(fmt.Errorf("%w: no AWS profile of the shared files reaches account %s any more", platform.ErrNotFound, a.ID))
	}
	return nil, first
}

// bound returns the client bound to its own account.
func (c *client) bound() *client {
	if c.pinned {
		return c
	}
	cp := *c
	cp.pinned = true
	return &cp
}

// cacheable reports whether what was read with the client may be written
// to the inventory: not for a disabled account (the client of --account),
// which the syncs do not cover, so nothing would refresh its rows.
func (c *client) cacheable(ctx context.Context) bool {
	return c.cov == nil || !c.cov.isDisabled(c.ownerAccount(ctx))
}

// accountIDs are the ids of accounts.
func accountIDs(accounts []awsAccount) []string {
	out := make([]string, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, a.ID)
	}
	return out
}

// scopeOver is the shared account scope (app.AccountScope) of the accounts
// given, whose clients are those of c (inAccount).
func (c *client) scopeOver(accounts []awsAccount) app.AccountScope[*client] {
	return app.AccountScope[*client]{
		Label: c.label(), Flag: "--account <aws-profile|account-id>", Accounts: accounts,
		Open: c.inAccount,
		Who:  func(ac *client) (string, string) { return ac.awsProfile, ac.ownerAccount(context.Background()) },
		Warn: notef,
	}
}

// eachAccount runs fn with the client of every account the client covers
// (sweep) and returns the rows of all of them, for the inventory
// (app.SyncAccounts).
func (c *client) eachAccount(ctx context.Context, fn func(ctx context.Context, ac *client) ([]platform.Resource, error)) ([]platform.Resource, error) {
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	return app.SyncAccounts(ctx, c.scopeOver(accounts),
		fmt.Errorf("%w: no AWS profile of %s reaches an account", platform.ErrUnauthorized, c.label()),
		func(id string, err error) error {
			return fmt.Errorf("%w (if the account is not to be used any more: polyctl aws account disable %s%s)", err, id, profileFlagOf(c))
		}, fn)
}

// sweepAccounts is a list read live over every account c covers (sweep):
// app.SweepAccounts.
func sweepAccounts[T any](ctx context.Context, c *client, fn func(ctx context.Context, ac *client) ([]T, error)) ([]T, error) {
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	return app.SweepAccounts(ctx, c.scopeOver(accounts), fn)
}

// profileFlagOf is " --profile <name>" for the login of the client, so that
// a command a hint names reaches the login the hint is about.
func profileFlagOf(c *client) string {
	if c.cov == nil || c.cov.profile == "" {
		return ""
	}
	return " --profile " + c.cov.profile
}

// accountNames abbreviates a list of accounts for a message.
func accountNames(ids []string) string { return app.AccountNames(ids) }

// newAccount moves c to the account something new is created in (what:
// "the new instance"): c as it is when it is bound to one account
// (--account, or a login of one account), else app.NewAccount over the
// enabled accounts of the login.
func newAccount(ctx context.Context, rt *app.Runtime, c *client, what string) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	return app.NewAccount(ctx, rt, c.scopeOver(accounts), what,
		fmt.Errorf("%w: no AWS profile of %s reaches an enabled account", platform.ErrUnauthorized, c.label()))
}

// findAccount moves c to the enabled account that holds what (a kind:
// "key pair") named ref, which exists tells: c as it is when it is bound
// to one account, else app.FindAccount over the enabled accounts.
func findAccount(ctx context.Context, rt *app.Runtime, c *client, what, ref string, exists func(ctx context.Context, ac *client) (bool, error)) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	return app.FindAccount(ctx, rt, c.scopeOver(accounts), what, ref, exists)
}

// ensureAccount moves c to the account of an ensure: the enabled account
// that holds what named ref, else the account a create goes to
// (app.EnsureAccount).
func ensureAccount(ctx context.Context, rt *app.Runtime, c *client, what, ref string, exists func(ctx context.Context, ac *client) (bool, error)) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	return app.EnsureAccount(ctx, rt, c.scopeOver(accounts), what, ref,
		fmt.Errorf("%w: no AWS profile of %s reaches an enabled account", platform.ErrUnauthorized, c.label()), exists)
}

// heldInProfile is the live lookup of app.Runtime.ProfileFinding on AWS:
// whether an account of the profile ProfileFor gives (its enabled
// accounts, or the one of --account) has what exists tells. When none has
// it and an account could not be asked, that account's error is returned
// (app.AnyAccountHolds).
func heldInProfile(rt *app.Runtime, exists func(ctx context.Context, ac *client) (bool, error)) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		c, _, err := openClient(ctx, rt)
		if err != nil {
			return false, err
		}
		if !c.multi() {
			return exists(ctx, c)
		}
		accounts, err := c.sweep(ctx)
		if err != nil {
			return false, err
		}
		return app.AnyAccountHolds(ctx, c.scopeOver(accounts), exists)
	}
}

// pickInScopes asks, in the interactive flow, for one of the existing
// things read lists in the scopes of the call (awsScopes: every enabled
// account of every selected login, or the account of --account), each
// read in region, else in the region of its account: no profile or
// account is asked first. option makes the option of a thing (its value
// is what the command resolves); with several scopes the label ends with
// the place of each. A scope that cannot be read is a warning. The scope
// of the pick is returned with its value, and its profile is the one
// ProfileFor returns from then on. The non-interactive flow returns the
// usage error "<Arg> is required" without reading anything.
func pickInScopes[T any](ctx context.Context, rt *app.Runtime, region string, ch app.Choice,
	read func(ctx context.Context, sc scope, region string) ([]T, error), option func(T) prompt.Option) (scope, string, error) {
	if !rt.Interactive() {
		return scope{}, "", app.UsageErrf("%s is required", ch.Arg)
	}
	if rt.Flags.Offline {
		return scope{}, "", app.ErrOffline
	}
	scopes, err := awsScopes(ctx, rt)
	if err != nil {
		return scope{}, "", err
	}
	var failure error
	type picked struct {
		sc    scope
		value string
	}
	byKey := map[string]picked{}
	for i, sc := range scopes {
		r, things, err := region, []T(nil), sc.err
		if err == nil {
			r = sc.c.regionOr(region)
			things, err = read(ctx, sc, r)
		}
		if err != nil {
			if !app.GoesOnWithout(err, 2) {
				return scope{}, "", err
			}
			rt.Infof("warning: %s: %v", sc, err)
			if failure == nil {
				failure = fmt.Errorf("%s: %w", sc, err)
			}
			continue
		}
		for _, t := range things {
			o := option(t)
			// An option's value is the thing's, unless an earlier scope
			// has the same one: then its scope is added after a NUL.
			key := o.Value
			if _, dup := byKey[key]; dup {
				key += "\x00" + strconv.Itoa(i)
			}
			byKey[key] = picked{sc: sc, value: o.Value}
			if len(scopes) > 1 {
				o.Label = prompt.Cells(o.Label, sc.c.at(sc.profile, r).String())
			}
			o.Value = key
			ch.Options = append(ch.Options, o)
		}
	}
	if len(ch.Options) == 0 && failure != nil {
		return scope{}, "", failure
	}
	key, err := rt.Choose(ch)
	if err != nil {
		return scope{}, "", err
	}
	p := byKey[key]
	if rt.Flags.Profile == "" {
		rt.SettleProfile(platform.AWS, p.sc.profile)
	}
	return p.sc, p.value, nil
}
