package aliyun

import (
	"context"
	"errors"
	"fmt"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The DNS and registrar calls of the platform interface (the zones and
// records of the platform-neutral dns, domain and cert commands) reach a
// client of a login of several accounts that is bound to none: each call
// goes to the account that holds the zone or the domain, found by asking
// every enabled account once per run.

// forZone returns the client of the account that hosts DNS domain zone.
func (c *client) forZone(ctx context.Context, zone string) (*client, error) {
	zone = platform.NormalizeDomain(zone)
	return c.locate(ctx, "zone", zone, func(ctx context.Context, ac *client) (bool, error) {
		_, err := ac.GetZone(ctx, zone)
		return holds(err)
	})
}

// forDomain returns the client of the account that holds registered domain
// name.
func (c *client) forDomain(ctx context.Context, name string) (*client, error) {
	name = platform.NormalizeDomain(name)
	return c.locate(ctx, "domain", name, func(ctx context.Context, ac *client) (bool, error) {
		_, err := ac.GetDomain(ctx, name)
		return holds(err)
	})
}

// holds turns the answer of a probe into whether the account holds the
// resource: not found and denied are no, any other error is the error.
func holds(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, platform.ErrNotFound), errors.Is(err, platform.ErrForbidden), errors.Is(err, platform.ErrUnauthorized):
		return false, nil
	}
	return false, err
}

// locate finds the enabled account that holds a zone or a domain (kind) by
// probe, remembered for the run. None is not found (exit code 4), several
// are ambiguous (exit code 5): --account names one.
func (c *client) locate(ctx context.Context, kind, key string, probe func(ctx context.Context, ac *client) (bool, error)) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	cov := c.cov
	cov.mu.Lock()
	id := cov.located[kind+"/"+key]
	cov.mu.Unlock()
	if id != "" {
		return c.inAccount(ctx, id)
	}
	found, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]*client, error) {
		ok, err := probe(ctx, ac)
		if err != nil || !ok {
			return nil, err
		}
		return []*client{ac}, nil
	})
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%w: %s %s in the enabled accounts of %s", platform.ErrNotFound, kind, key, c.label())
	case 1:
		cov.mu.Lock()
		if cov.located == nil {
			cov.located = map[string]string{}
		}
		cov.located[kind+"/"+key] = found[0].account
		cov.mu.Unlock()
		return found[0], nil
	}
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.account
	}
	return nil, &app.AmbiguousError{What: fmt.Sprintf("%s %s in %s", kind, key, c.label()), Candidates: ids,
		Hint: "pass --account <cli-profile|account-id>"}
}
