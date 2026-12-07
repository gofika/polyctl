package aliyun

import (
	"context"
	"errors"
	"slices"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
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
// choice. Without ref (a pick on a terminal follows) it is openECSScope.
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
			rt.Infof("warning: %s account %s: %v", c.label(), a.ID, err)
		}
		return first
	})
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

// openALBArg is openALBFinding for the thing (what: "server group") named
// by args[0], which lookup finds by id or name; without args, a pick on a
// terminal follows.
func openALBArg(ctx context.Context, rt *app.Runtime, region, what string, args []string, lookup func(ctx context.Context, sc *albScope, ref string) error) (*albScope, error) {
	ref := ""
	if len(args) > 0 {
		ref = args[0]
	}
	return openALBFinding(ctx, rt, region, what, ref, func(ctx context.Context, sc *albScope) error { return lookup(ctx, sc, ref) })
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

// swept is what a list read by sweepScopes covered: the profile, the
// regions read, in order, and the accounts of its login.
type swept struct {
	profile string
	regions []string
	view    listView
}

// where names what the list covered: "aliyun/<profile>/<region>, ...".
func (w swept) where() string {
	return "aliyun/" + w.profile + "/" + regionsLabel(w.regions)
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
	w := swept{profile: p.Name, view: viewOf(ctx, rt, p.Name)}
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
