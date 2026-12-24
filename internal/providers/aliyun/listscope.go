package aliyun

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// listView is what a list of one profile needs to know of the accounts of
// its login: for a login of several accounts, which rows are in the scope
// of the call and how their account is named in the table. A login of one
// account lists as it always did.
type listView struct {
	rt *app.Runtime
	l  loginInfo
}

// viewOf returns the list view of a profile's login, from the config and
// the memo.
func viewOf(ctx context.Context, rt *app.Runtime, profile string) listView {
	l, _ := loginOf(ctx, rt, profile)
	return listView{rt: rt, l: l}
}

// multi reports whether the rows of the list may come from several
// accounts.
func (v listView) multi() bool { return v.l.Multi }

// keep reports whether a cached row is in the scope of the call (the
// account of --account, else an enabled account). A row of a login of
// several accounts that names no account was stored by a login of one
// account before a re-login: it is out of scope.
func (v listView) keep(r inventory.Resource) bool {
	if !v.l.Multi {
		return true
	}
	account := rowAccount(r)
	return account != "" && v.l.Keeps(v.rt, account)
}

// withAccounts adds the ACCOUNT column to the grid of a login of several
// accounts, one account per row.
func (v listView) withAccounts(g output.Grid, accounts []string) output.Grid {
	return v.l.WithAccounts(g, accounts)
}

// accountSet is one set a regional list of a login of several accounts
// reads: an account in the region the list shows of it.
type accountSet struct {
	account, region string
	// c is the client bound to the account, nil until it is needed (and
	// with --offline).
	c *client
	// err is why the client of the account could not be opened: the set
	// is read from the inventory while it is fresh, else the account is a
	// warning and the others are still read.
	err error
}

// listedAccounts are the accounts a regional list of a login of several
// accounts reads, each in its region: the account of --account, else every
// enabled account. With --offline they come from the memo, and no client
// is opened. An account whose client cannot be opened is listed with the
// error, so that it does not stop the others.
func listedAccounts(ctx context.Context, rt *app.Runtime, prof, flagRegion string) ([]accountSet, error) {
	l, err := loginOf(ctx, rt, prof)
	if err != nil {
		return nil, err
	}
	regionOf := func(accountRegion string) string {
		switch {
		case flagRegion != "":
			return flagRegion
		case l.region != "":
			return l.region
		case accountRegion != "":
			return accountRegion
		}
		return DefaultRegion
	}
	if rt.Flags.Offline {
		var out []accountSet
		pin := l.PinnedID(rt)
		for _, a := range l.Accounts {
			if (pin != "" && a.ID == pin) || (pin == "" && !slices.Contains(l.Disabled, a.ID)) {
				out = append(out, accountSet{account: a.ID, region: regionOf(a.Region)})
			}
		}
		if pin != "" && len(out) == 0 {
			out = append(out, accountSet{account: pin, region: regionOf("")})
		}
		return out, nil
	}
	c, err := openNamed(rt, ctx, prof)
	if err != nil {
		return nil, err
	}
	if !c.multi() {
		// --account: that account alone, with its own client.
		return []accountSet{{account: c.account, region: regionOf(c.region), c: c}}, nil
	}
	accounts, err := c.enabledAccounts(ctx)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return nil, c.noAccounts()
	}
	out := make([]accountSet, 0, len(accounts))
	for _, a := range accounts {
		ac, err := c.inAccount(ctx, a.ID)
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		out = append(out, accountSet{account: a.ID, region: regionOf(a.Region), c: ac, err: err})
	}
	return out, nil
}

// regionalRows reads the cached rows of a regional list of type typ:
// for a login of one account the set of region (flagRegion, else the
// login's), for a login of several the set of each account it covers in
// the region of that account (listedAccounts), read with that account's
// client. An account whose set cannot be read is a warning while another
// one answers. regions are the regions read, in order.
// --region all (of a type whose sync covers every region) reads the set of
// every region instead, and names none.
func regionalRows(ctx context.Context, rt *app.Runtime, prof, flagRegion string, typ platform.ResourceType,
	fetch func(ctx context.Context, c *client, region string) ([]platform.Resource, error)) (rows []inventory.Resource, cached bool, regions []string, err error) {
	if flagRegion == app.EveryRegion {
		rows, cached, err := accountRows(ctx, rt, prof, typ, func(ctx context.Context, c *client) ([]platform.Resource, error) { return c.Sync(ctx, typ) })
		return rows, cached, nil, err
	}
	l, err := loginOf(ctx, rt, prof)
	if err != nil || !l.Multi {
		region, err := resolveRegion(rt, prof, flagRegion)
		if err != nil {
			return nil, false, nil, err
		}
		set := inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: typ, Scope: region}
		rows, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
			c, err := openNamed(rt, ctx, prof)
			if err != nil {
				return nil, err
			}
			return fetch(ctx, c, region)
		})
		return rows, cached, []string{region}, err
	}
	sets, err := listedAccounts(ctx, rt, prof, flagRegion)
	if err != nil {
		return nil, false, nil, err
	}
	var first error
	answered := 0
	cached = true
	for _, s := range sets {
		set := inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: typ, Scope: parentOf(s.account, s.region)}
		var got []inventory.Resource
		fromCache := false
		if slices.Contains(l.Disabled, s.account) {
			// A disabled account named with --account: read live, and
			// nothing of it is cached.
			got, err = liveRows(ctx, prof, s, fetch)
		} else {
			got, fromCache, err = rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
				if s.err != nil {
					return nil, s.err
				}
				if s.c == nil {
					return nil, app.ErrOffline
				}
				return s.c.stamp(fetch(ctx, s.c, s.region))
			})
		}
		if err != nil {
			if errors.Is(err, prompt.ErrAborted) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, false, nil, err
			}
			if first == nil {
				first = err
			}
			rt.Infof("warning: %s: %v", rowAt(ctx, rt, prof, s.account, s.region), err)
			continue
		}
		answered++
		cached = cached && fromCache
		rows = append(rows, got...)
		if !slices.Contains(regions, s.region) {
			regions = append(regions, s.region)
		}
	}
	if answered == 0 && first != nil {
		return nil, false, nil, first
	}
	return rows, cached && answered > 0, regions, nil
}

// liveRows reads the rows of one account and region without the
// inventory, as rows of profile.
func liveRows(ctx context.Context, prof string, s accountSet, fetch func(ctx context.Context, c *client, region string) ([]platform.Resource, error)) ([]inventory.Resource, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.c == nil {
		return nil, app.ErrOffline
	}
	return uncachedRows(prof)(s.c.stamp(fetch(ctx, s.c, s.region)))
}

// uncachedRows turns what was read live of one account into rows of
// profile, without the inventory. A part that failed (some regions) is
// left out.
func uncachedRows(prof string) func(res []platform.Resource, err error) ([]inventory.Resource, error) {
	return func(res []platform.Resource, err error) ([]inventory.Resource, error) {
		if err != nil && platform.AsRegionSyncError(err) == nil {
			return nil, err
		}
		out := make([]inventory.Resource, 0, len(res))
		for _, r := range res {
			data, err := json.Marshal(r.Data)
			if err != nil {
				return nil, err
			}
			out = append(out, inventory.Resource{Platform: platform.Aliyun, Profile: prof, Type: r.Type, ID: r.ID, Name: r.Name, ParentID: r.ParentID, Data: data})
		}
		return out, nil
	}
}

// accountRows reads the cached rows of an unscoped list of type typ (zones,
// registered domains, load balancers, certificates): a login of one
// account reads them with fetch, a login of several reads every enabled
// account (Sync) and keeps the rows in the scope of the call. A disabled
// account named with --account is read live, and nothing of it is cached;
// an enabled one is served from the inventory. An account the login does
// not reach (by the config and the memo) is opened, which names it not
// found, rather than listing nothing.
func accountRows(ctx context.Context, rt *app.Runtime, prof string, typ platform.ResourceType,
	fetch func(ctx context.Context, c *client) ([]platform.Resource, error)) ([]inventory.Resource, bool, error) {
	v := viewOf(ctx, rt, prof)
	// A disabled account named with --account (as the config and the
	// memo tell, without the network) is read live; an enabled one is
	// served from the inventory, as without --account.
	pinnedDisabled := func(v listView) bool {
		return v.multi() && rt.PinnedAccount() != "" && slices.Contains(v.l.Disabled, v.l.PinnedID(rt))
	}
	pinnedUnknown := func(v listView) bool {
		return v.multi() && rt.PinnedAccount() != "" && !v.l.Reaches(v.l.PinnedID(rt))
	}
	live := func() ([]inventory.Resource, bool, error) {
		if rt.Flags.Offline {
			return nil, false, app.ErrOffline
		}
		c, err := openNamed(rt, ctx, prof)
		if err != nil {
			return nil, false, err
		}
		rows, err := uncachedRows(prof)(c.Sync(ctx, typ))
		return rows, false, err
	}
	if pinnedDisabled(v) {
		return live()
	}
	set := inventory.Set{Platform: platform.Aliyun, Profile: prof, Type: typ}
	rows, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
		if v.multi() {
			c, err := openLogin(rt, ctx, prof)
			if err != nil {
				return nil, err
			}
			return c.Sync(ctx, typ)
		}
		c, err := openNamed(rt, ctx, prof)
		if err != nil {
			return nil, err
		}
		return fetch(ctx, c)
	})
	if err != nil || !v.multi() {
		return rows, cached, err
	}
	// The memo may have learned the accounts while the set was read.
	v = viewOf(ctx, rt, prof)
	if pinnedDisabled(v) || pinnedUnknown(v) {
		return live()
	}
	return slices.DeleteFunc(rows, func(r inventory.Resource) bool { return !v.keep(r) }), cached, nil
}

// noteOtherRegions says that the inventory holds rows of type typ in other
// regions than a list without --region read (Runtime.NoteOtherRegions):
// those that are not among read, and that wanted keeps (nil: every one).
// It reads the inventory only.
func noteOtherRegions(ctx context.Context, rt *app.Runtime, prof, flagRegion string, typ platform.ResourceType, one, many string,
	read []inventory.Resource, wanted func(inventory.Resource) bool) error {
	if flagRegion != "" {
		return nil
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	rows, err := db.List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: prof, Type: typ})
	if err != nil {
		return err
	}
	shown := make(map[string]bool, len(read))
	for _, r := range read {
		shown[r.ID] = true
	}
	v := viewOf(ctx, rt, prof)
	var elsewhere []string
	for _, r := range rows {
		if region := regionOfRow(r); region != "" && !shown[r.ID] && v.keep(r) && (wanted == nil || wanted(r)) {
			elsewhere = append(elsewhere, region)
		}
	}
	rt.NoteOtherRegions(platform.Aliyun, prof, one, many, elsewhere)
	return nil
}

// regionsLabel joins the regions a list read: "cn-hangzhou", or
// "cn-hangzhou, cn-beijing".
func regionsLabel(regions []string) string {
	out := ""
	for i, r := range regions {
		if i > 0 {
			out += ", "
		}
		out += r
	}
	return out
}

// resolveRow is rt.ResolveResource on Alibaba Cloud over the rows in the
// scope of the call: those of the account of --account, else of the
// enabled accounts.
func resolveRow(ctx context.Context, rt *app.Runtime, kind platform.ResourceType, ref string) (inventory.Resource, error) {
	views := map[string]listView{}
	return rt.ResolveResourceWith(ctx, app.ResourceLookup{Platform: platform.Aliyun, Kind: kind, Ref: ref,
		Keep: func(r inventory.Resource) bool {
			v, ok := views[r.Profile]
			if !ok {
				v = viewOf(ctx, rt, r.Profile)
				views[r.Profile] = v
			}
			return v.keep(r)
		}})
}

// settleHolding settles, for a login of several accounts, the account of
// profile whose cached rows of kinds hold ref (an id or a name), when one
// account does: a later oneAccount works there without asking. The sets of
// the zones, the registered domains, the load balancers and the
// certificates, which cover every region, are synced first when due.
func settleHolding(ctx context.Context, rt *app.Runtime, profile, ref string, kinds ...platform.ResourceType) {
	v := viewOf(ctx, rt, profile)
	if !v.multi() || ref == "" {
		return
	}
	norm := platform.NormalizeDomain(ref)
	var holders []string
	for _, kind := range kinds {
		var rows []inventory.Resource
		switch kind {
		case platform.ResZone, platform.ResDomain, platform.ResLoadBalancer, platform.ResCertificate:
			got, _, err := accountRows(ctx, rt, profile, kind, nil)
			if err != nil {
				continue
			}
			rows = got
		default:
			db, err := rt.DB()
			if err != nil {
				return
			}
			got, err := db.List(ctx, inventory.Query{Platform: platform.Aliyun, Profile: profile, Type: kind})
			if err != nil {
				continue
			}
			rows = got
		}
		for _, r := range rows {
			if !v.keep(r) || (r.ID != ref && r.Name != ref && (r.Name == "" || platform.NormalizeDomain(r.Name) != norm)) {
				continue
			}
			if a := rowAccount(r); a != "" && !slices.Contains(holders, a) {
				holders = append(holders, a)
			}
		}
	}
	if len(holders) == 1 && rt.SettledAccount(platform.Aliyun, profile) == "" {
		rt.SettleAccount(platform.Aliyun, profile, holders[0])
	}
}

// openHolding opens the selected profile (the one whose inventory holds
// ref, rt.ProfileHolding) in the account that holds ref: the account of
// --account, else the one whose cached rows of kinds hold it, else the
// account oneAccount settles on (what: "the DNS domain example.com").
func openHolding(ctx context.Context, rt *app.Runtime, ref, what string, kinds ...platform.ResourceType) (*client, platform.Profile, error) {
	if _, err := rt.ProfileHolding(ctx, platform.Aliyun, ref, kinds...); err != nil {
		return nil, platform.Profile{}, err
	}
	c, p, err := openClient(rt, ctx)
	if err != nil || !c.multi() {
		return c, p, err
	}
	settleHolding(ctx, rt, p.Name, ref, kinds...)
	c, err = oneAccount(ctx, rt, c, what)
	return c, p, err
}

// storeAccount is the account of a row a write stores in the inventory, for
// a login of several accounts: the account the run settled on. ok is false
// when the row is not to be stored: its account is not known, or disabled
// (the inventory holds the enabled accounts only; a sync reads it).
func storeAccount(ctx context.Context, rt *app.Runtime, profile string) (account string, ok bool) {
	l, err := loginOf(ctx, rt, profile)
	if err != nil || !l.Multi {
		return "", true
	}
	a := rt.SettledAccount(platform.Aliyun, profile)
	if a == "" || slices.Contains(l.Disabled, a) {
		return "", false
	}
	return a, true
}

// zoneAccount moves c, the client of profile, to the account that hosts
// the DNS domain zone: the account of --account, else the one whose cached
// zones hold it, else the enabled account Alibaba Cloud DNS answers for
// (findAccount). A client bound to one account is returned as it is.
func zoneAccount(ctx context.Context, rt *app.Runtime, c *client, profile, zone string) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	settleHolding(ctx, rt, profile, zone, platform.ResZone)
	return findAccount(ctx, rt, c, "DNS domain", zone, func(ctx context.Context, ac *client) (bool, error) {
		zones, err := ac.ListZones(ctx)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(zones, func(z platform.Zone) bool { return platform.NormalizeDomain(z.Name) == zone }), nil
	})
}

// domainAccount is zoneAccount for a domain registered with Alibaba Cloud.
func domainAccount(ctx context.Context, rt *app.Runtime, c *client, profile, domain string) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	settleHolding(ctx, rt, profile, domain, platform.ResDomain)
	return findAccount(ctx, rt, c, "registered domain", domain, func(ctx context.Context, ac *client) (bool, error) {
		domains, err := ac.ListDomains(ctx)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(domains, func(d platform.Domain) bool { return platform.NormalizeDomain(d.Name) == domain }), nil
	})
}
