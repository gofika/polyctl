package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// zoneLabel is how a zone is shown in a pick, as cells:
// "example.com  active  <id>  account Acme  cloudflare/work". The status
// and the account ("" when the pick does not show accounts) keep their
// cell: a zone without one shows "-" there.
func zoneLabel(z platform.Zone, account, profile string) string {
	if account != "" {
		account = "account " + account
	}
	return prompt.Cells(z.Name, z.Status, z.ID, account, "cloudflare/"+profile)
}

// pickCachedZone asks for one of the zones of the scope of a profile (the
// <zone> of the commands that work on the profile's zones); zones of
// several accounts are shown with their account. No zone is nothing to do.
func pickCachedZone(rt *app.Runtime, zones []platform.Zone, sc acctScope) (string, error) {
	sorted := append([]platform.Zone(nil), zones...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	several := severalAccounts(sorted)
	var opts []prompt.Option
	for _, z := range sorted {
		account := ""
		if acc := zoneAccount(z); several && acc != "" {
			account = nonEmpty(zoneAccountName(z), acc)
		}
		opts = append(opts, prompt.Option{Label: zoneLabel(z, account, sc.profile), Value: z.ID})
	}
	what := "zone in cloudflare/" + sc.profile
	if sc.pin != "" {
		what = "zone in account " + sc.pin + " of cloudflare/" + sc.profile
	}
	return rt.Choose(app.Choice{Title: "Zone", Options: opts, Arg: "<zone>", What: what})
}

// pickLiveZone asks for one of the zones of every enabled account of
// every Cloudflare login, as the inventory knows them (the <zone> of the
// commands that route a zone among the logins). keep tells the rows in
// the scope of the call; a zone of a login whose zones are of several
// accounts is shown with its account.
func pickLiveZone(ctx context.Context, rt *app.Runtime, keep func(inventory.Resource) bool) (string, error) {
	// The profiles whose zones at hand are of more than one account.
	several := map[string]bool{}
	if db, err := rt.DB(); err == nil {
		first := map[string]string{}
		rows, _ := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Type: platform.ResZone})
		for _, r := range rows {
			if !keep(r) {
				continue
			}
			acc := rowAccount(r)
			if f, ok := first[r.Profile]; !ok {
				first[r.Profile] = acc
			} else if f != acc {
				several[r.Profile] = true
			}
		}
	}
	return rt.PickResource(ctx, app.ResourcePick{Platform: platform.Cloudflare, Kind: platform.ResZone, Title: "Zone", Arg: "<zone>",
		Filter: keep,
		Label: func(r inventory.Resource) string {
			z := rowZone(r)
			account := ""
			if acc := rowAccount(r); acc != "" && several[r.Profile] {
				account = nonEmpty(zoneAccountName(z), acc)
			}
			return zoneLabel(z, account, r.Profile)
		}})
}

// askPurge asks what cache purge removes: everything, or a list of URLs,
// hosts, tags or prefixes (the last three on Enterprise plans only).
func askPurge(rt *app.Runtime) (everything bool, urls, hosts, tags, prefixes []string, err error) {
	kind, err := rt.Choose(app.Choice{Title: "Purge what?", Arg: "--everything", Options: []prompt.Option{
		{Label: "Everything in the zone's cache", Value: "everything"},
		{Label: "URLs...", Value: "url"},
		{Label: "Hosts... (Enterprise)", Value: "host"},
		{Label: "Cache tags... (Enterprise)", Value: "tag"},
		{Label: "URL prefixes... (Enterprise)", Value: "prefix"},
	}})
	if err != nil || kind == "everything" {
		return kind == "everything", nil, nil, nil, nil, err
	}
	v, err := rt.AskInput("--"+kind, "Values to purge (separated by spaces or commas)", "", func(s string) error {
		if len(strings.Fields(strings.ReplaceAll(s, ",", " "))) == 0 {
			return errors.New("at least one value is required")
		}
		if kind == "url" {
			for _, u := range strings.Fields(strings.ReplaceAll(s, ",", " ")) {
				if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
					return fmt.Errorf("%q is not a URL (http:// or https://)", u)
				}
			}
		}
		return nil
	})
	if err != nil {
		return false, nil, nil, nil, nil, err
	}
	list := strings.Fields(strings.ReplaceAll(v, ",", " "))
	switch kind {
	case "url":
		urls = list
	case "host":
		hosts = list
	case "tag":
		tags = list
	default:
		prefixes = list
	}
	return false, urls, hosts, tags, prefixes, nil
}

// pickSetting asks for a setting of the zone of s: the settings the zone
// lists (only the editable ones for a change), with their current values
// as a second cell, plus argo_smart_routing and foundation_dns, which have
// endpoints of their own and show what they are as a third cell.
func pickSetting(ctx context.Context, rt *app.Runtime, s *zoneScope, editable bool) (string, error) {
	settings, err := s.c.api.listSettings(ctx, s.z.ID)
	if err != nil {
		return "", s.gone(ctx, rt, err)
	}
	sort.SliceStable(settings, func(i, j int) bool { return settings[i].ID < settings[j].ID })
	var opts []prompt.Option
	for _, st := range settings {
		if editable && !st.Editable {
			continue
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(st.ID, settingText(st.Value)), Value: st.ID})
	}
	opts = append(opts, prompt.Option{Label: prompt.Cells(settingArgo, "", "Argo Smart Routing"), Value: settingArgo},
		prompt.Option{Label: prompt.Cells(settingFoundationDNS, "", "Foundation DNS"), Value: settingFoundationDNS})
	return rt.Choose(app.Choice{Title: "Setting of " + s.name(), Options: opts, Arg: "<setting>"})
}

// settingEnums are the values of the settings that take one of a few.
var settingEnums = map[string][]string{
	"ssl":             {"off", "flexible", "full", "strict"},
	"min_tls_version": {"1.0", "1.1", "1.2", "1.3"},
	"security_level":  {"off", "essentially_off", "low", "medium", "high", "under_attack"},
	"cache_level":     {"basic", "simplified", "aggressive"},
}

// askSettingValue asks for the new value of a setting: on or off (the
// opposite of the current one preselected) for a switch, one of the values
// of a setting that takes a few, free text otherwise (the current value as
// default).
func askSettingValue(rt *app.Runtime, name string, current any) (string, error) {
	cur := settingText(current)
	values := settingEnums[name]
	switch {
	case name == settingArgo || name == settingFoundationDNS || cur == "on" || cur == "off" || cur == "true" || cur == "false":
		values = []string{"on", "off"}
	}
	if len(values) > 0 {
		def := cur
		if cur == "on" || cur == "true" {
			def = "off"
		} else if cur == "off" || cur == "false" {
			def = "on"
		}
		var opts []prompt.Option
		for _, v := range values {
			label := v
			if v == cur || (cur == "true" && v == "on") || (cur == "false" && v == "off") {
				label += "  (current)"
			}
			opts = append(opts, prompt.Option{Label: label, Value: v})
		}
		return rt.Choose(app.Choice{Title: "New value of " + name, Options: opts, Default: def, Arg: "<value>"})
	}
	return rt.AskInput("<value>", "New value of "+name, cur, app.RequireValue("a value"))
}

// bucketArgs fills in a missing <bucket> in the interactive flow with a
// bucket of the Cloudflare accounts the command may use (as the inventory
// knows them, synced when stale), labelled with its profile, and with its
// account when the profile lists the buckets of several. A name several of
// the listed accounts hold a bucket of is offered once per account, and
// picking one makes its account the one of --account for the call.
func bucketArgs(ctx context.Context, rt *app.Runtime, args []string) ([]string, error) {
	if len(args) > 0 {
		return args, nil
	}
	scopes, _, err := r2Scopes(ctx, rt)
	if err != nil {
		return nil, err
	}
	var found []r2BucketRow
	accounts := map[string][]string{} // profile -> the accounts of its buckets
	names := map[string]int{}
	for _, sc := range scopes {
		rows, _, _, err := scopeBuckets(ctx, rt, sc, "")
		if err != nil {
			rt.Infof("warning: buckets of cloudflare/%s: %v", sc.profile, err)
			continue
		}
		for _, r := range rows {
			if slices.ContainsFunc(found, func(f r2BucketRow) bool { return f.AccountID == r.AccountID && f.Name == r.Name }) {
				continue // the same account in two profiles
			}
			found = append(found, r)
			names[r.Name]++
			if !slices.Contains(accounts[r.Profile], r.AccountID) {
				accounts[r.Profile] = append(accounts[r.Profile], r.AccountID)
			}
		}
	}
	var opts []prompt.Option
	for _, r := range found {
		account := ""
		if len(accounts[r.Profile]) > 1 {
			account = rowTarget(ctx, rt, r).Holder()
		}
		label := prompt.Cells(r.Name, "cloudflare/"+r.Profile, account)
		value := r.Name
		if names[r.Name] > 1 {
			// A bucket name has no slash: the value cannot be a name.
			value = r.AccountID + "/" + r.Name
		}
		opts = append(opts, prompt.Option{Label: label, Value: value})
	}
	v, err := rt.Choose(app.Choice{Title: "R2 bucket", Options: opts, Arg: "<bucket>", What: "R2 bucket"})
	if err != nil {
		return nil, err
	}
	if account, name, shared := strings.Cut(v, "/"); shared {
		rt.Flags.Account = account
		return []string{name}, nil
	}
	return []string{v}, nil
}

// bucketDomainLabel is how a custom domain of a bucket is shown in a pick,
// as cells: "cdn.example.com  enabled  tls 1.2  zone example.com". A
// domain without a minimum TLS version shows "-" in its cell.
func bucketDomainLabel(d r2CustomDomain) string {
	state, tls, zone := "disabled", "", ""
	if d.Enabled {
		state = "enabled"
	}
	if d.MinTLS != "" {
		tls = "tls " + d.MinTLS
	}
	if d.ZoneName != "" {
		zone = "zone " + d.ZoneName
	}
	return prompt.Cells(d.Domain, state, tls, zone)
}

// pickBucketDomain asks for one of the custom domains bound to bucket.
func pickBucketDomain(ctx context.Context, rt *app.Runtime, a *r2Acct, bucket string) (string, error) {
	ds, err := a.api.listCustomDomains(ctx, a.account, bucket)
	if err != nil {
		return "", r2Err(err, a, bucket)
	}
	sort.SliceStable(ds, func(i, j int) bool { return ds[i].Domain < ds[j].Domain })
	var opts []prompt.Option
	for _, d := range ds {
		opts = append(opts, prompt.Option{Label: bucketDomainLabel(d), Value: d.Domain})
	}
	return rt.Choose(app.Choice{Title: "Custom domain of " + bucket, Options: opts, Arg: "<domain>", What: "custom domain of bucket " + bucket})
}

// askDomainUpdate asks what r2 domain update changes: switch the domain
// on or off (the opposite of now), or its minimum TLS version (the current
// one marked).
func askDomainUpdate(rt *app.Runtime, cur r2CustomDomain) (*bool, string, error) {
	toggle := "Disable the domain"
	if !cur.Enabled {
		toggle = "Enable the domain"
	}
	what, err := rt.Choose(app.Choice{Title: "What to change on " + cur.Domain, Arg: "--enabled / --min-tls", Options: []prompt.Option{
		{Label: toggle, Value: "toggle"},
		{Label: prompt.Cells("Minimum TLS version...", "now "+nonEmpty(cur.MinTLS, "default")), Value: "tls"},
	}})
	if err != nil {
		return nil, "", err
	}
	if what == "toggle" {
		on := !cur.Enabled
		return &on, "", nil
	}
	var opts []prompt.Option
	for _, v := range minTLSValues {
		label := v
		if v == cur.MinTLS {
			label += "  (current)"
		}
		opts = append(opts, prompt.Option{Label: label, Value: v})
	}
	v, err := rt.Choose(app.Choice{Title: "Minimum TLS version", Options: opts, Default: cur.MinTLS, Arg: "--min-tls"})
	return nil, v, err
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// anotherDomain is the value of the "Another domain..." option of
// newZoneDomain.
const anotherDomain = "\x00other"

// newZoneDomain fills in the <domain> of zone create / ensure in the
// interactive flow: the domains registered at any registrar the index knows
// that have no Cloudflare zone yet, or another name, checked as it is
// typed.
func newZoneDomain(ctx context.Context, rt *app.Runtime, args []string) (string, error) {
	if len(args) > 0 {
		return args[0], nil
	}
	if !rt.Interactive() {
		return "", app.UsageErrf("<domain> is required")
	}
	var opts []prompt.Option
	if db, err := rt.DB(); err == nil {
		entries, err := db.IndexEntries(ctx)
		if err == nil {
			entries, err = rt.ConfiguredEntries(entries)
		}
		if err == nil {
			zoned := map[string]bool{}
			for _, e := range entries {
				if e.Type == platform.ResZone && e.Platform == platform.Cloudflare {
					zoned[e.Domain] = true
				}
			}
			seen := map[string]bool{}
			for _, e := range entries {
				if e.Type != platform.ResDomain || zoned[e.Domain] || seen[e.Domain] {
					continue
				}
				seen[e.Domain] = true
				opts = append(opts, prompt.Option{Label: prompt.Cells(e.Domain, fmt.Sprintf("registered at %s/%s", e.Platform, e.Profile)), Value: e.Domain})
			}
		}
	}
	opts = append(opts, prompt.Option{Label: "Another domain...", Value: anotherDomain})
	v, err := rt.Choose(app.Choice{Title: "Domain of the new zone", Options: opts, Arg: "<domain>"})
	if err != nil || v != anotherDomain {
		return v, err
	}
	return rt.AskInput("<domain>", "Domain of the new zone (such as example.com)", "", func(s string) error {
		_, err := zoneDomainArg(s)
		if err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), app.ErrUsage.Error()+": "))
		}
		return nil
	})
}

// severalAccounts reports whether zones are of more than one account.
func severalAccounts(zones []platform.Zone) bool {
	for _, z := range zones[min(1, len(zones)):] {
		if zoneAccount(z) != zoneAccount(zones[0]) {
			return true
		}
	}
	return false
}
