package aws

import (
	"context"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// at is the place of something in the account of c ("" for no region), as
// messages and reports name it. It asks AWS nothing: the account is left
// out while the client does not know it, and for a client that covers
// several accounts.
func (c *client) at(profile, region string) platform.Target {
	t := platform.Target{Platform: platform.AWS, Profile: profile, Region: region}
	if c == nil || c.multi() {
		return t
	}
	t.Account = c.knownAccount()
	if t.Account != "" && c.awsProfile != "" && c.cov != nil && c.cov.src.multi() {
		// The name is that of a local profile, not of the account.
		t.AccountName, t.ShowID = c.awsProfile, true
	}
	return t
}

// reportAt is at for the target of a change: a login that covers one
// account and does not record it (keys entered by hand) asks sts once, so
// that the report and its json always have the account.
func (c *client) reportAt(ctx context.Context, profile, region string) platform.Target {
	if c != nil && !c.multi() {
		c.ownerAccount(ctx)
	}
	return c.at(profile, region)
}

// knownAccount is ownerAccount without a request: "" while the account is
// not known.
func (c *client) knownAccount() string {
	accountMu.Lock()
	defer accountMu.Unlock()
	if c.account == "" && c.cov != nil {
		if s, ok := c.cov.src.(singleSource); ok {
			return s.r.account
		}
	}
	return c.account
}

// rowAt is the place of a resource as the inventory knows it. A row
// without its account is of the account of the login, when it has one only.
func rowAt(ctx context.Context, rt *app.Runtime, profile, account, region string) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.AWS, Profile: profile, Account: account, Region: region})
}

// listAt is what a list names in its title: the login, with its account
// when it has one only (the ACCOUNT column names those of a login that has
// several), and the region when the list is of one.
func listAt(ctx context.Context, rt *app.Runtime, profile, region string) platform.Target {
	return rowAt(ctx, rt, profile, "", region)
}

// liveAt is listAt for a list read with c, which may know the account of a
// login that has one only before the config does.
func liveAt(ctx context.Context, rt *app.Runtime, c *client, profile, region string) platform.Target {
	if c.cov != nil && c.cov.src.multi() {
		return listAt(ctx, rt, profile, region)
	}
	return rt.Locate(ctx, c.at(profile, region))
}

// zoneAt is the place of a hosted zone: the account its row names, or the
// one c found it in.
func zoneAt(ctx context.Context, rt *app.Runtime, c *client, profile string, z *platform.Zone) platform.Target {
	return holderAt(ctx, rt, c, profile, "zone", zoneID(z.ID), z.Name, z.Extra)
}

// domainAt is zoneAt for a registered domain.
func domainAt(ctx context.Context, rt *app.Runtime, c *client, profile string, d *platform.Domain) platform.Target {
	name := platform.NormalizeDomain(d.Name)
	return holderAt(ctx, rt, c, profile, "domain", name, name, d.Extra)
}

func holderAt(ctx context.Context, rt *app.Runtime, c *client, profile, kind, key, name string, extra map[string]any) platform.Target {
	t := c.at(profile, "")
	t.Domain = name
	account := extraAccount(extra, "")
	if account == "" && c != nil && c.multi() {
		account = c.cov.recall(kind, key)
	}
	if account != "" && account != t.Account {
		t.Account, t.AccountName = account, ""
	}
	return rt.Locate(ctx, t)
}

// scopesAt is the place a lookup in the accounts of scopes covered: that
// account, or the login when there are several.
func scopesAt(ctx context.Context, rt *app.Runtime, scopes []scope, profile, region string) platform.Target {
	if len(scopes) == 1 {
		return scopes[0].c.at(profile, region)
	}
	return listAt(ctx, rt, profile, region)
}
