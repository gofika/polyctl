package aws

import (
	"context"
	"slices"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
)

// headerAccount is the context column of the lists of a login of several
// accounts: the account a row belongs to, by the AWS profile used for it.
const headerAccount = "ACCOUNT"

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
func (v accountView) keep(account string) bool { return !v.known || v.l.keeps(v.rt, account) }

// cell names the account of a row in the table.
func (v accountView) cell(account string) string { return v.l.cell(account) }

// regionOf is the region a list without --region shows of account: the
// region of the profile used for it, the list's region for the account of
// the home profile or when it is not known.
func (v accountView) regionOf(account string, explicit bool) string {
	if explicit || !v.multi() || account == "" || account == v.l.homeAccount {
		return v.region
	}
	for _, a := range v.l.accounts {
		if a.id == account && a.region != "" {
			return a.region
		}
	}
	return v.region
}

// withAccounts adds the ACCOUNT context column to a grid of a login of
// several accounts, one cell per row in the order of the rows. A grid of
// another login is returned as it is.
func (v accountView) withAccounts(g output.Grid, accounts []string) output.Grid {
	if !v.multi() || len(accounts) != len(g.Rows) {
		return g
	}
	g.Headers = append([]string{headerAccount}, g.Headers...)
	for i, r := range g.Rows {
		g.Rows[i] = append([]string{v.cell(accounts[i])}, r...)
	}
	if !slices.Contains(g.Context, headerAccount) {
		g.Context = append([]string{headerAccount}, g.Context...)
	}
	return g
}
