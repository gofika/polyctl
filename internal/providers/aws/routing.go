package aws

import (
	"context"
	"errors"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53domains"

	"github.com/gofika/polyctl/internal/platform"
)

// A hosted zone id or a domain name does not say which account holds it.
// The DNS and registrar calls of a client that covers several accounts
// find it first (forZone, forDomain): the account a list of this run saw
// it in, else the account of the home profile, else the other enabled
// accounts, asked at the same time.

// forZone returns the client of the account that holds hosted zone id.
// When no account holds it, the client of the home profile is returned,
// whose answer then says so.
func (c *client) forZone(ctx context.Context, id string) (*client, error) {
	id = zoneID(id)
	return c.locate(ctx, "zone", id, func(ctx context.Context, ac *client) (bool, error) {
		_, err := ac.r53.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: awssdk.String(id)})
		return holds(err)
	})
}

// forDomain returns the client of the account that holds registered domain
// name, as forZone does for a zone.
func (c *client) forDomain(ctx context.Context, name string) (*client, error) {
	name = platform.NormalizeDomain(name)
	return c.locate(ctx, "domain", name, func(ctx context.Context, ac *client) (bool, error) {
		_, err := ac.r53d.GetDomainDetail(ctx, &route53domains.GetDomainDetailInput{DomainName: awssdk.String(name)})
		return holds(err)
	})
}

// holds turns the answer of a probe into whether the account holds the
// resource: not found and denied are no, any other error is the error.
func holds(err error) (bool, error) {
	err = mapErr(err)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, platform.ErrNotFound), errors.Is(err, platform.ErrUnauthorized), registrarUnavailable(err):
		return false, nil
	}
	return false, err
}

// locate finds the account that holds a zone or a domain (kind) by probe,
// as forZone says.
func (c *client) locate(ctx context.Context, kind, key string, probe func(ctx context.Context, ac *client) (bool, error)) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	if id := c.cov.recall(kind, key); id != "" {
		return c.inAccount(ctx, id)
	}
	def := c.homeClient().bound()
	if ok, err := probe(ctx, def); err == nil && ok {
		c.cov.remember(kind, key, def.ownerAccount(ctx))
		return def, nil
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	var others []string
	defID := def.ownerAccount(ctx)
	for _, a := range accounts {
		if a.id != "" && a.id != defID {
			others = append(others, a.id)
		}
	}
	results := platform.RunEach(ctx, others, accountConcurrency, func(ctx context.Context, id string) ([]*client, error) {
		ac, err := c.inAccount(ctx, id)
		if err != nil {
			return nil, err
		}
		if ok, err := probe(ctx, ac); err != nil || !ok {
			return nil, err
		}
		return []*client{ac}, nil
	})
	for _, r := range results {
		if len(r.Res) == 1 {
			c.cov.remember(kind, key, r.Scope)
			return r.Res[0], nil
		}
	}
	return def, nil
}
