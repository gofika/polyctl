package aws

import (
	"context"
	"strings"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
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

// sameLogin are the flags, with a space before them, that make a command
// about something that exists in the account of c (named by its id or ARN)
// look in the same login: --profile when there are several AWS logins, and
// --account for a disabled account, which is searched only when it is
// named. "" when it needs none. rt is nil for a caller that has none: then
// the profile is always named.
func (c *client) sameLogin(ctx context.Context, rt *app.Runtime) string {
	if c.cov == nil || c.cov.profile == "" {
		return ""
	}
	s := ""
	if rt == nil || severalLogins(rt) {
		s = " --profile " + shellquote.Arg(c.cov.profile)
	}
	if id := c.knownAccount(); id != "" && c.cov.src.multi() && c.cov.isDisabled(id) {
		s += " --account " + id
	}
	return s
}

// sameAccount is sameLogin for a command that creates something: the login
// and the account are named whenever it would have to choose them.
func (c *client) sameAccount(ctx context.Context, rt *app.Runtime) string {
	s := c.sameLogin(ctx, rt)
	if c.cov == nil || strings.Contains(s, " --account ") {
		return s
	}
	if v := viewOf(ctx, rt, c.cov.profile, ""); v.multi() && len(v.l.Enabled()) > 1 && c.knownAccount() != "" {
		s += " --account " + c.knownAccount()
	}
	return s
}

// severalLogins reports whether the config has several AWS logins.
func severalLogins(rt *app.Runtime) bool {
	cfg, err := rt.Config()
	return err == nil && len(cfg.ProfilesFor(platform.AWS)) > 1
}

// loginAt is the place of something of a login as a whole: with the
// account when the login has one only.
func loginAt(ctx context.Context, rt *app.Runtime, profile, region string) platform.Target {
	return rowAt(ctx, rt, profile, "", region)
}

// listPlace is what the title of a list of n rows names. c is the client
// that read them (nil for the inventory), region the --region of the call,
// and home the region of the home account without it ("" for the one of c).
//
// The ACCOUNT column names the accounts of a login of several, and folds
// into the heading when there is one; a list without rows has no column, so
// its title names the account when the list is of one only. The region is
// named when every account was read in the same one.
func listPlace(ctx context.Context, rt *app.Runtime, c *client, profile, region, home string, n int) platform.Target {
	explicit := region != ""
	if !explicit {
		if region = home; region == "" && c != nil {
			region = c.region
		}
	}
	v := viewOf(ctx, rt, profile, region)
	if !v.multi() {
		if c == nil {
			return loginAt(ctx, rt, profile, region)
		}
		return rt.Locate(ctx, c.at(profile, region))
	}
	account := v.only(c)
	region = v.sharedRegion(account, explicit)
	if n > 0 {
		account = ""
	}
	return rowAt(ctx, rt, profile, account, region)
}

// globalPlace is listPlace for what has no region.
func globalPlace(ctx context.Context, rt *app.Runtime, c *client, profile string, n int) platform.Target {
	t := listPlace(ctx, rt, c, profile, "", "", n)
	t.Region = ""
	return t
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
	return loginAt(ctx, rt, profile, region)
}
