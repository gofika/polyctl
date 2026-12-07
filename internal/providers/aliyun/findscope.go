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
// region (each account's own region when "").
func heldInProfile(rt *app.Runtime, region string, lookup func(ctx context.Context, s *ecsScope) error) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		c, p, err := openClient(rt, ctx)
		if err != nil {
			return false, err
		}
		if !c.multi() {
			return found(lookup(ctx, accountScope(c, p.Name, region)))
		}
		hits, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]bool, error) {
			ok, err := found(lookup(ctx, accountScope(ac, p.Name, region)))
			if err != nil || !ok {
				return nil, err
			}
			return []bool{true}, nil
		})
		return len(hits) > 0, err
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

// openALBFinding is openFinding for an ALB command: lookup reads the ALB
// of one account.
func openALBFinding(ctx context.Context, rt *app.Runtime, region, what, ref string, lookup func(ctx context.Context, sc *albScope) error) (*albScope, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	s, err := openFinding(ctx, rt, region, what, ref, func(ctx context.Context, s *ecsScope) error {
		sc, err := albScopeOf(ctx, s)
		if err != nil {
			return err
		}
		return lookup(ctx, sc)
	})
	if err != nil {
		return nil, err
	}
	return albScopeOf(ctx, s)
}

// sweepScopes is a list read live in the selected profile (the one of the
// round of app.ListRunE): fn runs in the scope of the account of
// --account, else of every enabled account, each in region, else in the
// region of the account. An account that fails is a warning; the list
// fails when every account fails. regions are the regions read, in order.
func sweepScopes[T any](ctx context.Context, rt *app.Runtime, region string, fn func(ctx context.Context, s *ecsScope) ([]T, error)) (rows []T, regions []string, profile string, err error) {
	if rt.Flags.Offline {
		// Nothing of these is kept in the local inventory.
		return nil, nil, "", app.ErrOffline
	}
	c, p, err := openClient(rt, ctx)
	if err != nil {
		return nil, nil, "", err
	}
	if !c.multi() {
		s := accountScope(c, p.Name, region)
		rows, err := fn(ctx, s)
		return rows, []string{s.region}, p.Name, err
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
		return nil, nil, "", err
	}
	for _, pt := range parts {
		rows = append(rows, pt.rows...)
		if !slices.Contains(regions, pt.region) {
			regions = append(regions, pt.region)
		}
	}
	return rows, regions, p.Name, nil
}
