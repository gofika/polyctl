package aliyun

import (
	"context"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// at is the place of something in the account of c ("" for no region), as
// messages and reports name it. The account is left out while the client
// does not know it, and for a client that covers several accounts.
func (c *client) at(profile, region string) platform.Target {
	t := platform.Target{Platform: platform.Aliyun, Profile: profile, Region: region}
	if c == nil || c.multi() {
		return t
	}
	t.Account = c.account
	if t.Account != "" && c.cliProfile != "" {
		// The name is that of a profile of the aliyun CLI, not of the
		// account.
		t.AccountName, t.ShowID = c.cliProfile, true
	}
	return t
}

// domainAt is the place of domain, a DNS domain or a registered one, in
// the account of c.
func (c *client) domainAt(profile, domain string) platform.Target {
	t := c.at(profile, "")
	t.Domain = domain
	return t
}

// rowAt is the place of a resource as the inventory knows it. A row
// without its account is of the account of the login, when it has one only.
func rowAt(ctx context.Context, rt *app.Runtime, profile, account, region string) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.Aliyun, Profile: profile, Account: account, Region: region})
}

// listAt is what a list of n rows names in its title: the login, with its
// account when it has one only. The ACCOUNT column names those of a login
// that has several; a list without rows has no column, so its title names
// the account when the list is of one only (app.LoginAccounts.OnlyID).
func listAt(ctx context.Context, rt *app.Runtime, profile string, n int) platform.Target {
	account := ""
	if v := viewOf(ctx, rt, profile); n == 0 && v.multi() {
		account = v.l.OnlyID(rt)
	}
	return rowAt(ctx, rt, profile, account, "")
}

// heldAt is the place of the DNS domain or the registered domain (kind)
// name that a read of profile answered for: the account the run settled on
// to read it, else the one of its row in the inventory.
func heldAt(ctx context.Context, rt *app.Runtime, profile string, kind platform.ResourceType, name string) platform.Target {
	account := rt.SettledAccount(platform.Aliyun, profile)
	if account == "" {
		if db, err := rt.DB(); err == nil {
			if r, err := db.Get(ctx, inventory.Set{Platform: platform.Aliyun, Profile: profile, Type: kind}, kind, name); err == nil {
				account = rowAccount(*r)
			}
		}
	}
	t := rowAt(ctx, rt, profile, account, "")
	t.Domain = name
	return t
}

// listTitle is app.ListTitle for a list read in regions.
func listTitle(counted string, at platform.Target, regions []string, cached bool) string {
	if len(regions) > 1 {
		return counted + " " + at.Via() + ", regions " + regionsLabel(regions) + output.CacheNote(cached)
	}
	at.Region = regionsLabel(regions)
	return app.ListTitle(counted, at, cached)
}
