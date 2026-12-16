package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// distWhat names a distribution in messages.
const distWhat = "CloudFront distribution"

// distRef is the <name> of a distribution command: an alias, the
// CloudFront domain, the id or the ARN.
type distRef struct {
	text string
	// id and account are those of an ARN.
	id, account string
}

// parseDistRef reads a <name>. Anything that begins with "arn:" must be
// the ARN of a distribution (arn:aws:cloudfront::<account>:distribution/<id>).
func parseDistRef(s string) (distRef, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return distRef{}, app.UsageErrf("the name of the CloudFront distribution is empty")
	}
	if !strings.HasPrefix(s, "arn:") {
		return distRef{text: s}, nil
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) == 6 && strings.HasPrefix(parts[1], "aws") && parts[2] == "cloudfront" && isAccountID(parts[4]) {
		if id, ok := strings.CutPrefix(parts[5], "distribution/"); ok && id != "" && !strings.ContainsAny(id, "/:") {
			return distRef{text: s, id: id, account: parts[4]}, nil
		}
	}
	return distRef{}, app.UsageErrf("%q is not the ARN of a CloudFront distribution (arn:aws:cloudfront::<account>:distribution/<id>)", s)
}

// names reports whether the reference names d: its id, or its CloudFront
// domain or one of its aliases, compared as domain names. A wildcard alias
// is named as it is written (*.example.com).
func (r distRef) names(d distribution) bool {
	if r.id != "" {
		return d.ID == r.id
	}
	if strings.EqualFold(d.ID, r.text) {
		return true
	}
	want := platform.NormalizeDomain(r.text)
	return d.Domain != "" && platform.NormalizeDomain(d.Domain) == want ||
		slices.ContainsFunc(d.Aliases, func(a string) bool { return platform.NormalizeDomain(a) == want })
}

// distOf decodes an inventory row of a distribution, with its account.
func distOf(r inventory.Resource) (distribution, bool) {
	var d distribution
	if r.Decode(&d) != nil || d.ID == "" {
		return distribution{}, false
	}
	if d.Account == "" {
		d.Account = rowAccount(r)
	}
	return d, true
}

// distOptionLabel: "www.example.com (+2)  d111.cloudfront.net  enabled
// Deployed  site-lb.example.com  E1ABC  aws/lab".
func distOptionLabel(profile string, d distribution) string {
	return prompt.Cells(moreCell(d.Aliases), d.Domain, d.state(), d.Status, originCell(d), d.ID, "aws/"+profile)
}

// locatedDist is a distribution read live for a command, with the client
// of the account that holds it.
type locatedDist struct {
	*cfRead
	c       *client
	profile string
}

// where names the login of the distribution, and its account when the
// login has several.
func (l *locatedDist) where() string {
	return strings.TrimSuffix(placeOf(l.c, l.profile, ""), "/")
}

// distArg is the distribution of a command: args[0], or, left out on a
// terminal, the one chosen from the list, of those keep accepts (nil: all;
// what then names them, "disabled CloudFront distribution"). The profile is
// the one of the row chosen, "" for a name given.
func distArg(ctx context.Context, rt *app.Runtime, args []string, what string, keep func(distribution) bool) (ref, profile string, err error) {
	if len(args) > 0 {
		return args[0], "", nil
	}
	id, err := rt.PickResource(ctx, app.ResourcePick{Platform: platform.AWS, Kind: platform.ResDistribution,
		Title: "Distribution", Arg: "<name>", What: what,
		Filter: func(r inventory.Resource) bool {
			d, ok := distOf(r)
			return ok && keepAccount(ctx, rt, r.Profile, d.Account) && (keep == nil || keep(d))
		},
		Label: func(r inventory.Resource) string {
			d, _ := distOf(r)
			return distOptionLabel(r.Profile, d)
		}})
	if err != nil {
		return "", "", err
	}
	// PickResource settled the profile of the row chosen.
	profile, err = rt.ProfileFor(platform.AWS)
	return id, profile, err
}

// distHit is a distribution and the profile that reaches it.
type distHit struct {
	profile string
	d       distribution
}

// findDist finds the distribution ref names in the inventory, in the
// accounts in the scope of the call (of profile, when not ""). A name
// nothing has lists every account once (one call each), so a distribution
// made since the last sync is found. Several are ambiguous (exit code 5),
// which a terminal asks about.
func findDist(ctx context.Context, rt *app.Runtime, ref distRef, profile string) (distHit, error) {
	hits := func(rows []inventory.Resource) (profiles, accounts []string) {
		for _, r := range rows {
			d, _ := distOf(r)
			profiles, accounts = append(profiles, r.Profile), append(accounts, d.Account)
		}
		return profiles, accounts
	}
	r, err := rt.ResolveResourceWith(ctx, app.ResourceLookup{Platform: platform.AWS, Kind: platform.ResDistribution, Ref: ref.text, What: distWhat, SyncMiss: true,
		Match: func(r inventory.Resource) bool {
			d, ok := distOf(r)
			return ok && ref.names(d)
		},
		Keep: func(r inventory.Resource) bool {
			d, ok := distOf(r)
			return ok && (profile == "" || r.Profile == profile) && keepAccount(ctx, rt, r.Profile, d.Account)
		},
		Hint: func(rows []inventory.Resource) string {
			profiles, accounts := hits(rows)
			return ambiguityHint(profiles, accounts, nil, "the id")
		},
		Candidate: func(r inventory.Resource) string {
			d, _ := distOf(r)
			return fmt.Sprintf("aws/%s/%s (%s)", r.Profile, d.Account, d.ID)
		},
		Option: func(r inventory.Resource) string {
			d, _ := distOf(r)
			return distOptionLabel(r.Profile, d)
		}})
	if err != nil {
		return distHit{}, err
	}
	d, _ := distOf(r)
	return distHit{profile: r.Profile, d: d}, nil
}

// pinnedDisabled reports whether --account names a disabled account of a
// profile's login, whose distributions the inventory does not hold.
func pinnedDisabled(ctx context.Context, rt *app.Runtime, profile string) bool {
	l, err := loginOf(ctx, rt, profile)
	return err == nil && rt.PinnedAccount() != "" && slices.Contains(l.Disabled, l.PinnedID(rt))
}

// resolveDist finds the distribution a <name> names and reads it live. An
// ARN says its account. Otherwise the inventory tells which account holds
// it (findDist); a row whose distribution is gone, or no longer has the
// alias it was named by, is dropped and the lookup repeated once, which
// lists the accounts again. profile narrows the lookup to the profile of a
// row chosen from a list ("" for none).
func resolveDist(ctx context.Context, rt *app.Runtime, name, profile string) (*locatedDist, error) {
	ref, err := parseDistRef(name)
	if err != nil {
		return nil, err
	}
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	if ref.account != "" {
		if profile, err = profileReaching(ctx, rt, ref.account); err != nil {
			return nil, err
		}
		c, err := openAccount(ctx, rt, profile, ref.account)
		if err != nil {
			return nil, err
		}
		return readDist(ctx, rt, c, profile, ref.id)
	}
	logins, err := awsAccounts(rt)
	if err != nil {
		return nil, err
	}
	for _, a := range logins {
		if (profile == "" || a.Profile == profile) && pinnedDisabled(ctx, rt, a.Profile) {
			return resolveDistLive(ctx, rt, a.Profile, ref)
		}
	}
	for attempt := 0; ; attempt++ {
		h, err := findDist(ctx, rt, ref, profile)
		if err != nil {
			return nil, err
		}
		sc, err := scopeOf(ctx, rt, h.profile, h.d.Account)
		if err != nil {
			return nil, err
		}
		l, err := readDist(ctx, rt, sc.c, h.profile, h.d.ID)
		if err == nil && ref.names(l.d) {
			return l, nil
		}
		if err != nil && !errors.Is(err, platform.ErrNotFound) {
			return nil, err
		}
		dropDist(ctx, rt, h.profile, h.d.ID)
		if attempt > 0 {
			return nil, fmt.Errorf("%w: %s %q (gone from aws/%s)", platform.ErrNotFound, distWhat, ref.text, h.profile)
		}
		rt.Infof("%s %s of aws/%s is gone or has other aliases now; looking again...", distWhat, h.d.ID, h.profile)
	}
}

// resolveDistLive finds the distribution in the list of the account of
// --account.
func resolveDistLive(ctx context.Context, rt *app.Runtime, profile string, ref distRef) (*locatedDist, error) {
	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	ds, err := c.listDistributions(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ds, ref.names)
	if i < 0 {
		return nil, fmt.Errorf("%w: %s %q in account %s of aws/%s", platform.ErrNotFound, distWhat, ref.text, rt.PinnedAccount(), profile)
	}
	return readDist(ctx, rt, c, profile, ds[i].ID)
}

// readDist reads a distribution by id and stores it.
func readDist(ctx context.Context, rt *app.Runtime, c *client, profile, id string) (*locatedDist, error) {
	r, err := c.getDistribution(ctx, id)
	if err != nil {
		return nil, err
	}
	l := &locatedDist{cfRead: r, c: c, profile: profile}
	l.store(ctx, rt)
	return l, nil
}

// distSet is the inventory set of the distributions of a profile.
func distSet(profile string) inventory.Set {
	return inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResDistribution}
}

// store writes the distribution as read to the inventory.
func (l *locatedDist) store(ctx context.Context, rt *app.Runtime) {
	if l.d.ID == "" || !l.c.cacheable(ctx) {
		return
	}
	idb, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = idb.Upsert(ctx, distSet(l.profile), l.c.stamp(ctx, []platform.Resource{l.d.resource()})[0], cfg.TTLFor(platform.ResDistribution))
}

// dropDist removes a distribution from the inventory.
func dropDist(ctx context.Context, rt *app.Runtime, profile, id string) {
	if idb, err := rt.DB(); err == nil {
		_ = idb.Delete(ctx, distSet(profile), platform.ResDistribution, id)
	}
}
