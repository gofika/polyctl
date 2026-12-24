package aws

import (
	"context"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
)

// headerAccount is the context column of the lists of a login of several
// accounts: the account a row belongs to, by the AWS profile used for it.
const headerAccount = app.HeaderAccount

// accountView answers what a list of one login needs to know of the
// accounts of its rows, from the config and the memo alone: whether a row
// is in the scope of the call, how its account is named in the table, and
// which region of it the list shows.
type accountView struct {
	rt     *app.Runtime
	l      loginInfo
	known  bool
	region string
}

// checkListRegion checks the --region of a list that takes all.
func checkListRegion(region string) error {
	if region != "" && region != app.EveryRegion && !validRegionName(region) {
		return app.UsageErrf("--region %q: expected a region name such as us-east-1, or all", region)
	}
	return nil
}

// viewOf returns the account view of a profile's login. region is the
// region the list shows of the account of the home profile (the --region of
// the call, or the profile's).
func viewOf(ctx context.Context, rt *app.Runtime, profile, region string) accountView {
	l, err := loginOf(ctx, rt, profile)
	return accountView{rt: rt, l: l, known: err == nil, region: region}
}

// multi reports whether the rows of the list may come from several
// accounts: the table then names the account of each row.
func (v accountView) multi() bool { return v.known && v.l.multi() }

// keep reports whether a row of account is in the scope of the call.
func (v accountView) keep(account string) bool { return !v.known || v.l.Keeps(v.rt, account) }

// cell names the account of a row in the table.
func (v accountView) cell(account string) string { return v.l.Cell(account) }

// regionOf is the region a list without --region shows of account
// (app.LoginAccounts.RegionOf).
func (v accountView) regionOf(account string, explicit bool) string {
	if !v.multi() {
		return v.region
	}
	return v.l.RegionOf(account, v.region, explicit)
}

// only is the account a list is of when it is of one only, "" for several
// and while it is not known (app.LoginAccounts.OnlyID). c is the client of
// the list (nil for none), which may be bound to one account.
func (v accountView) only(c *client) string {
	if c != nil && !c.multi() {
		return c.knownAccount()
	}
	return v.l.OnlyID(v.rt)
}

// sharedRegion is the region a list shows of account, or of every account
// in its scope ("" for account): "" when they differ, or one is not known.
func (v accountView) sharedRegion(account string, explicit bool) string {
	if explicit {
		return v.region
	}
	ids := []string{account}
	if account == "" {
		ids = v.l.Enabled()
	}
	shared := ""
	for i, id := range ids {
		r := v.regionOf(id, false)
		if r == "" {
			r = v.l.RegionOf(id, "", false)
		}
		if i > 0 && r != shared {
			return ""
		}
		shared = r
	}
	return shared
}

// withAccounts adds the ACCOUNT context column to a grid of a login of
// several accounts (app.LoginAccounts.WithAccounts).
func (v accountView) withAccounts(g output.Grid, accounts []string) output.Grid {
	if !v.multi() {
		return g
	}
	return v.l.WithAccounts(g, accounts)
}
