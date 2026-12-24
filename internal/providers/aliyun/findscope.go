package aliyun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A command on something that exists (a VPC, a security group, an ALB
// server group) finds the profile and the account that hold it, read live
// when the inventory does not keep it; a list reads every account. Neither
// asks for a profile or an account first: only a create does (oneAccount).

// accountScope is the scope of the account of ac in region, else in the
// region of the account. It never asks: a name several things share is an
// AmbiguousError.
func accountScope(ac *client, profile, region string) *ecsScope {
	return &ecsScope{c: ac, profile: profile, region: ac.regionOr(region)}
}

// account is the id of the account of the scope in a login of several
// accounts, for the rows of a list; "" for a login of one account.
func (s *ecsScope) account() string {
	if s.c.cov == nil {
		return ""
	}
	return s.c.account
}

// found turns the answer of a lookup into whether it found something: a
// name several things share is found, a missing one is not.
func found(err error) (bool, error) {
	var amb *app.AmbiguousError
	switch {
	case err == nil, errors.As(err, &amb):
		return true, nil
	case errors.Is(err, platform.ErrNotFound):
		return false, nil
	}
	return false, err
}

// heldInProfile is the live lookup of app.Runtime.ProfileFinding on
// Alibaba Cloud: whether an account of the profile ProfileFor gives (its
// enabled accounts, or the one of --account) holds what lookup finds in
// region (each account's own region when ""). When none holds it and an
// account could not be asked, that account's error is returned
// (app.AnyAccountHolds).
func heldInProfile(rt *app.Runtime, region string, lookup func(ctx context.Context, s *ecsScope) error) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		c, p, err := openClient(rt, ctx)
		if err != nil {
			return false, err
		}
		if !c.multi() {
			return found(lookup(ctx, accountScope(c, p.Name, region)))
		}
		accounts, err := c.sweep(ctx)
		if err != nil {
			return false, err
		}
		if len(accounts) == 0 {
			return false, c.noAccounts()
		}
		return app.AnyAccountHolds(ctx, c.scopeOver(accounts), func(ctx context.Context, ac *client) (bool, error) {
			return found(lookup(ctx, accountScope(ac, p.Name, region)))
		})
	}
}

// openFinding opens the scope of a command on what (a kind: "VPC") named
// ref, which lookup finds in the scope of one account (it returns
// ErrNotFound, or an AmbiguousError for a name several things share): the
// profile that holds it (rt.ProfileFinding, the inventory of kinds first),
// and in it the account of --account, else the one whose cached rows of
// kinds hold it, else the enabled account lookup finds it in
// (findAccount), in region, else in the region of that account. No
// profile or account is asked for first; several that hold ref are a
// choice. Without ref it is openECSScope: a command that picks what it
// works on when it is not named uses openArg, which lists every account.
func openFinding(ctx context.Context, rt *app.Runtime, region, what, ref string, lookup func(ctx context.Context, s *ecsScope) error, kinds ...platform.ResourceType) (*ecsScope, error) {
	if ref == "" {
		return openECSScope(ctx, rt, region)
	}
	if _, err := rt.ProfileFinding(ctx, platform.Aliyun, what, ref, heldInProfile(rt, region, lookup), kinds...); err != nil {
		return nil, err
	}
	c, p, err := openClient(rt, ctx)
	if err != nil {
		return nil, err
	}
	if c.multi() {
		settleHolding(ctx, rt, p.Name, ref, kinds...)
		if c, err = findAccount(ctx, rt, c, what, ref, func(ctx context.Context, ac *client) (bool, error) {
			return found(lookup(ctx, accountScope(ac, p.Name, region)))
		}); err != nil {
			return nil, err
		}
	}
	return &ecsScope{c: c, profile: p.Name, region: c.regionOr(region), rt: rt}, nil
}

// withAnyAccount runs fn, a read-only command whose answer belongs to no
// account (the public images of a region), in the scope of one account,
// in region, else in the region of that account: the account of
// --account, else an enabled account of a profile that is let in
// (rt.AnyProfile), in order, the next one when the credentials of one are
// refused. No profile or account is asked for.
func withAnyAccount(ctx context.Context, rt *app.Runtime, region string, fn func(s *ecsScope) error) error {
	return rt.AnyProfile(platform.Aliyun, func() error {
		c, p, err := openClient(rt, ctx)
		if err != nil {
			return err
		}
		run := func(c *client) error {
			return fn(&ecsScope{c: c, profile: p.Name, region: c.regionOr(region), rt: rt})
		}
		if !c.multi() {
			return run(c)
		}
		accounts, err := c.enabledAccounts(ctx)
		if err != nil {
			return err
		}
		if len(accounts) == 0 {
			return c.noAccounts()
		}
		var first error
		for _, a := range accounts {
			ac, err := c.inAccount(ctx, a.ID)
			if err == nil {
				err = run(ac)
			}
			if !errors.Is(err, platform.ErrUnauthorized) && !errors.Is(err, platform.ErrForbidden) {
				return err
			}
			if first == nil {
				first = err
			}
			rt.Infof("warning: %s: %v", rowAt(ctx, rt, p.Name, a.ID, ""), err)
		}
		return first
	})
}

// argPick is how a command on something that exists picks it on a
// terminal when it is not named: the question (its Title and What without
// a place, which pickAcross adds) and read, which lists the options of
// one account in its scope, each valued with what the command resolves.
type argPick struct {
	ch   app.Choice
	read func(ctx context.Context, s *ecsScope) ([]prompt.Option, error)
	// def, when set, is the value preselected in a scope ("" for none):
	// the first scope that offers its own is the one preselected.
	def func(s *ecsScope) string
}

// albPick is an argPick whose options are read with the ALB client of the
// scope.
func albPick(ch app.Choice, read func(ctx context.Context, sc *albScope) ([]prompt.Option, error)) argPick {
	return argPick{ch: ch, read: func(ctx context.Context, s *ecsScope) ([]prompt.Option, error) {
		sc, err := albScopeOf(ctx, s)
		if err != nil {
			return nil, err
		}
		return read(ctx, sc)
	}}
}

// pickScopes are the scopes of a pick: every enabled account of every
// selected profile (the account of --account alone), each in region,
// else in the region of the account. With several profiles, one that
// cannot be opened, or whose accounts cannot be listed, is a warning, and
// so is an account that cannot be entered: failure is the first of them,
// which a pick that finds nothing to offer returns (app.GoesOnWithout).
func pickScopes(ctx context.Context, rt *app.Runtime, region string) (scopes []*ecsScope, failure error, err error) {
	profiles, err := rt.ListProfiles(platform.Aliyun)
	if err != nil {
		return nil, nil, err
	}
	var notReached error
	miss := func(at string, err error) error {
		if !app.GoesOnWithout(err, len(profiles)) {
			return err
		}
		rt.Infof("warning: %s: %v", at, err)
		if failure == nil {
			failure = fmt.Errorf("%s: %w", at, err)
		}
		return nil
	}
	for _, p := range profiles {
		c, err := openNamed(rt, ctx, p)
		if err != nil {
			// --account names an account of one login: the others are
			// left out, unless none reaches it.
			if rt.PinnedAccount() != "" && len(profiles) > 1 && errors.Is(err, platform.ErrNotFound) {
				notReached = err
				continue
			}
			if err := miss(rowAt(ctx, rt, p, "", "").String(), err); err != nil {
				return nil, nil, err
			}
			continue
		}
		if !c.multi() {
			scopes = append(scopes, &ecsScope{c: c, profile: p, region: c.regionOr(region), rt: rt})
			continue
		}
		accounts, err := c.enabledAccounts(ctx)
		if err != nil {
			if err := miss(rowAt(ctx, rt, p, "", "").String(), err); err != nil {
				return nil, nil, err
			}
			continue
		}
		for _, a := range accounts {
			ac, err := c.inAccount(ctx, a.ID)
			if err != nil {
				// An account of a login is one place among others.
				if !app.GoesOnWithout(err, 2) {
					return nil, nil, err
				}
				rt.Infof("warning: %s: %v", rowAt(ctx, rt, p, a.ID, ""), err)
				if failure == nil {
					failure = fmt.Errorf("%s: %w", rowAt(ctx, rt, p, a.ID, ""), err)
				}
				continue
			}
			scopes = append(scopes, &ecsScope{c: ac, profile: p, region: ac.regionOr(region), rt: rt})
		}
	}
	if len(scopes) == 0 && failure == nil && notReached != nil {
		return nil, nil, notReached
	}
	return scopes, failure, nil
}

// pickAcross asks, on a terminal, for one of the existing things pick
// reads, listed from every scope of pickScopes in one list: no profile or
// account is asked first. With several scopes the label of an option ends
// with its place; with one, the question names it. A scope that cannot be
// read is a warning. The scope of the thing picked is returned with its
// value, and its profile and account are the ones the run works in from
// then on. A value typed through the Create of the question (a new name)
// is returned with no scope. The non-interactive flow returns the usage
// error of the question without reading anything.
func pickAcross(ctx context.Context, rt *app.Runtime, region string, pick argPick) (*ecsScope, string, error) {
	ch := pick.ch
	if !rt.Interactive() {
		_, err := rt.Choose(ch)
		return nil, "", err
	}
	if rt.Flags.Offline {
		return nil, "", app.ErrOffline
	}
	scopes, failure, err := pickScopes(ctx, rt, region)
	if err != nil {
		return nil, "", err
	}
	type picked struct {
		s     *ecsScope
		value string
	}
	byKey := map[string]picked{}
	for i, s := range scopes {
		opts, err := pick.read(ctx, s)
		if err != nil {
			if !app.GoesOnWithout(err, 2) {
				return nil, "", err
			}
			rt.Infof("warning: %s: %v", s.where(), err)
			if failure == nil {
				failure = fmt.Errorf("%s: %w", s.where(), err)
			}
			continue
		}
		def := ""
		if pick.def != nil && ch.Default == "" {
			def = pick.def(s)
		}
		for _, o := range opts {
			// An option's value is the thing's, unless an earlier scope
			// has the same one: then its scope is added after a NUL.
			key := o.Value
			if _, dup := byKey[key]; dup {
				key += "\x00" + strconv.Itoa(i)
			}
			byKey[key] = picked{s: s, value: o.Value}
			if def != "" && o.Value == def && ch.Default == "" {
				ch.Default = key
			}
			if len(scopes) > 1 {
				o.Label = prompt.Cells(o.Label, s.where())
			}
			o.Value = key
			ch.Options = append(ch.Options, o)
		}
	}
	if len(ch.Options) == 0 && failure != nil {
		return nil, "", failure
	}
	if len(scopes) == 1 {
		ch.Title += " (" + scopes[0].where() + ")"
		if ch.What != "" {
			ch.What += " in " + scopes[0].where()
		}
	}
	key, err := rt.Choose(ch)
	if err != nil {
		return nil, "", err
	}
	p, ok := byKey[key]
	if !ok {
		if ch.Create != nil {
			return nil, key, nil
		}
		return nil, "", fmt.Errorf("%s is no longer listed", key)
	}
	if rt.Flags.Profile == "" {
		rt.SettleProfile(platform.Aliyun, p.s.profile)
	}
	if p.s.c.cov != nil {
		rt.SettleAccount(platform.Aliyun, p.s.profile, p.s.c.account)
	}
	return p.s, p.value, nil
}

// openArg opens the scope of a command on what (a kind: "VPC") named by
// args[0], which lookup finds by ref in the scope of one account: the
// profile and the account that hold it (openFinding, the inventory of
// kinds first). Without args, the thing is picked on a terminal from
// those of every enabled account of every selected profile (pickAcross),
// and args become its value.
func openArg(ctx context.Context, rt *app.Runtime, region, what string, args []string, lookup func(ctx context.Context, s *ecsScope, ref string) error, pick argPick, kinds ...platform.ResourceType) (*ecsScope, []string, error) {
	if len(args) > 0 && args[0] != "" {
		ref := args[0]
		s, err := openFinding(ctx, rt, region, what, ref, func(ctx context.Context, s *ecsScope) error { return lookup(ctx, s, ref) }, kinds...)
		return s, args, err
	}
	s, v, err := pickAcross(ctx, rt, region, pick)
	if err != nil {
		return nil, nil, err
	}
	return s, []string{v}, nil
}

// openEnsuring opens the scope of an ensure of what (a kind: "VPC") named
// ref, which lookup finds in the scope of one account (it returns
// ErrNotFound, or an AmbiguousError for a name several things share): the
// profile and the account that hold it (rt.ProfileEnsuring,
// app.EnsureAccount), each account in region, else in its own; for
// something no account holds, the profile and the account a create goes
// to. An account that cannot be asked while no other holds ref stops the
// ensure: whether ref exists is not known.
func openEnsuring(ctx context.Context, rt *app.Runtime, region, what, ref string, lookup func(ctx context.Context, s *ecsScope) error, kinds ...platform.ResourceType) (*ecsScope, error) {
	if _, err := rt.ProfileEnsuring(ctx, platform.Aliyun, what, ref, heldInProfile(rt, region, lookup), kinds...); err != nil {
		return nil, err
	}
	c, p, err := openClient(rt, ctx)
	if err != nil {
		return nil, err
	}
	if c.multi() {
		if id := rt.SettledAccount(platform.Aliyun, p.Name); id != "" {
			c, err = c.inAccount(ctx, id)
		} else {
			var accounts []platform.ReachAccount
			if accounts, err = c.enabledAccounts(ctx); err != nil {
				return nil, err
			}
			c, err = app.EnsureAccount(ctx, rt, c.scopeOver(accounts), what, ref, c.noAccounts(), func(ctx context.Context, ac *client) (bool, error) {
				return found(lookup(ctx, accountScope(ac, p.Name, region)))
			})
			if err == nil {
				rt.SettleAccount(platform.Aliyun, p.Name, c.account)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return &ecsScope{c: c, profile: p.Name, region: c.regionOr(region), rt: rt}, nil
}

// openALBFinding is openFinding for an ALB command: lookup reads the ALB
// of one account.
func openALBFinding(ctx context.Context, rt *app.Runtime, region, what, ref string, lookup func(ctx context.Context, sc *albScope) error, kinds ...platform.ResourceType) (*albScope, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	s, err := openFinding(ctx, rt, region, what, ref, func(ctx context.Context, s *ecsScope) error {
		sc, err := albScopeOf(ctx, s)
		if err != nil {
			return err
		}
		return lookup(ctx, sc)
	}, kinds...)
	if err != nil {
		return nil, err
	}
	return albScopeOf(ctx, s)
}

// openALBArg is openArg for an ALB command on the thing (what: "server
// group") named by args[0], which lookup finds by id or name; without
// args, it is picked on a terminal (pick).
func openALBArg(ctx context.Context, rt *app.Runtime, region, what string, args []string, lookup func(ctx context.Context, sc *albScope, ref string) error, pick argPick) (*albScope, []string, error) {
	if rt.Flags.Offline {
		return nil, nil, app.ErrOffline
	}
	s, args, err := openArg(ctx, rt, region, what, args, func(ctx context.Context, s *ecsScope, ref string) error {
		sc, err := albScopeOf(ctx, s)
		if err != nil {
			return err
		}
		return lookup(ctx, sc, ref)
	}, pick)
	if err != nil {
		return nil, nil, err
	}
	sc, err := albScopeOf(ctx, s)
	return sc, args, err
}

// The lookups of openALBArg.
func listenerLookup(ctx context.Context, sc *albScope, ref string) error {
	_, err := getListenerOrNotFound(ctx, sc, ref)
	return err
}

func serverGroupLookup(ctx context.Context, sc *albScope, ref string) error {
	_, err := resolveServerGroup(ctx, sc, ref)
	return err
}

func aclLookup(ctx context.Context, sc *albScope, ref string) error {
	_, err := resolveACL(ctx, sc, ref)
	return err
}

// swept is what a list read by sweepScopes covered: the login (with its
// account when it has one only), the regions read, in order, and the
// accounts of the login.
type swept struct {
	at      platform.Target
	regions []string
	view    listView
}

// title is the title of the list of n rows, counted says how many of what
// (output.CountOrNo).
func (w swept) title(ctx context.Context, counted string, n int) string {
	at := w.at
	if at.Account == "" && w.view.rt != nil {
		at = listAt(ctx, w.view.rt, at.Profile, n)
	}
	return listTitle(w.view.rt, counted, at, w.regions, false)
}

// sweepScopes is a list read live in the selected profile (the one of the
// round of app.ListRunE): fn runs in the scope of the account of
// --account, else of every enabled account, each in region, else in the
// region of the account. An account that fails is a warning; the list
// fails when every account fails. fn stamps its rows with s.account(),
// which the grid shows with swept.view.withAccounts.
func sweepScopes[T any](ctx context.Context, rt *app.Runtime, region string, fn func(ctx context.Context, s *ecsScope) ([]T, error)) ([]T, swept, error) {
	if rt.Flags.Offline {
		// Nothing of these is kept in the local inventory.
		return nil, swept{}, app.ErrOffline
	}
	c, p, err := openClient(rt, ctx)
	if err != nil {
		return nil, swept{}, err
	}
	w := swept{at: rowAt(ctx, rt, p.Name, "", ""), view: viewOf(ctx, rt, p.Name)}
	if !c.multi() {
		s := accountScope(c, p.Name, region)
		rows, err := fn(ctx, s)
		w.regions = []string{s.region}
		return rows, w, err
	}
	type part struct {
		rows   []T
		region string
	}
	parts, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]part, error) {
		s := accountScope(ac, p.Name, region)
		rows, err := fn(ctx, s)
		if err != nil {
			return nil, err
		}
		return []part{{rows: rows, region: s.region}}, nil
	})
	if err != nil {
		return nil, swept{}, err
	}
	var rows []T
	for _, pt := range parts {
		rows = append(rows, pt.rows...)
		if !slices.Contains(w.regions, pt.region) {
			w.regions = append(w.regions, pt.region)
		}
	}
	// The memo may have learned the accounts while they were read.
	w.view = viewOf(ctx, rt, p.Name)
	return rows, w, nil
}
