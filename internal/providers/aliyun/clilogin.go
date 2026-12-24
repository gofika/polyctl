package aliyun

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// loginCLIConfig is the login of method aliyun_profile: it covers every
// account the profiles of the aliyun CLI config reach, read when used, and
// copies no key. It asks nothing: it checks which account each profile
// reaches now, says how many profiles and accounts the login covers, and
// stores the site, the region when --set gave one (else each account uses
// the region of its profile) and the disabled accounts (kept at a
// re-login unless --set replaces them).
func loginCLIConfig(ctx context.Context, in platform.LoginInput, io *prompt.IO, site string) (*platform.LoginResult, error) {
	if name := strings.TrimSpace(in.Opt(optCLIProfile, "")); name != "" {
		fmt.Fprintf(io.Err, "note: aliyun_profile=%s is not used: the login covers every profile of the aliyun CLI config\n", name)
	}
	path := cliConfigPath()
	region := strings.TrimSpace(in.Opt(metaRegion, ""))
	cov := &coverage{profile: in.ProfileName, region: region, site: site, path: path}
	accounts, unknown, err := cov.resolve(ctx, true, true)
	if err != nil {
		return nil, err
	}
	var left []string
	for _, p := range append(append([]platform.ReachState(nil), cov.unusable...), unknown...) {
		left = append(left, p.Name+" ("+p.Error+")")
	}
	sort.Strings(left)
	if len(accounts) == 0 {
		return nil, fmt.Errorf("%w: no profile of the aliyun CLI config %s reaches an account: %s", platform.ErrUnauthorized, path, strings.Join(left, "; "))
	}
	ids := platform.SplitIDs(in.Existing[app.MetaDisabledAccounts])
	if v, set := in.Options[app.MetaDisabledAccounts]; set {
		ids = platform.SplitIDs(v)
		for _, a := range ids {
			if !isAccountID(a) {
				return nil, app.UsageErrf("--set disabled_accounts: %q is not an Alibaba Cloud account id (digits)", a)
			}
		}
	}
	enabled := 0
	for _, a := range accounts {
		if !slices.Contains(ids, a.ID) {
			enabled++
		}
	}
	if enabled == 0 {
		return nil, app.UsageErrf("--set disabled_accounts disables every account the aliyun CLI profiles reach: a login needs one enabled")
	}
	// The site is the login's: checked with the first enabled account.
	for _, a := range accounts {
		if slices.Contains(ids, a.ID) {
			continue
		}
		if c, err := cov.open(ctx, a); err == nil {
			if id, err := c.Verify(ctx); err == nil {
				c.checkSite(ctx, id.Extra["identity_type"], site, in.ProfileName, io.Err)
			}
		}
		break
	}
	profiles := 0
	for _, a := range accounts {
		profiles += len(a.Profiles)
	}
	names := make([]string, 0, len(accounts))
	for _, a := range accounts {
		names = append(names, a.ID+" ("+a.Profile+")")
	}
	fmt.Fprintf(io.Err, "This login works on the %s that %s of %s reach: %s.\n",
		output.Count(len(accounts), "Alibaba Cloud account", "Alibaba Cloud accounts"), output.Count(profiles, "profile", "profiles"), path, strings.Join(names, ", "))
	if len(ids) > 0 {
		fmt.Fprintf(io.Err, "Disabled: %s.\n", strings.Join(ids, ", "))
	}
	if len(left) > 0 {
		fmt.Fprintf(io.Err, "Left out: %s.\n", strings.Join(left, "; "))
	}
	fmt.Fprintln(io.Err, "A profile added to the aliyun CLI later is covered too; polyctl aliyun account list shows the accounts.")
	meta := map[string]string{metaMethod: methodCLIProfile, metaSite: site}
	if region != "" {
		meta[metaRegion] = region
	}
	if len(ids) > 0 {
		sort.Strings(ids)
		meta[app.MetaDisabledAccounts] = strings.Join(ids, ",")
	}
	return &platform.LoginResult{
		Secret:   map[string]string{},
		Metadata: meta,
		Label:    fmt.Sprintf("%s via the aliyun CLI config", output.Count(len(accounts), "account", "accounts")),
	}, nil
}

var _ platform.CoverageChanger = (*provider)(nil)

// CoverageChange tells, after a re-login, the accounts newly disabled (the
// trees of their rows) and whether what the login covers changed: its
// method, or its disabled accounts.
func (*provider) CoverageChange(before, after map[string]string) (dropped []string, changed bool) {
	if !coversCLIConfig(after) {
		return nil, coversCLIConfig(before)
	}
	was, is := app.DisabledAccounts(before), app.DisabledAccounts(after)
	for _, a := range is {
		if !slices.Contains(was, a) {
			dropped = append(dropped, a)
		}
	}
	return dropped, len(dropped) > 0 || len(was) != len(is) || !coversCLIConfig(before)
}

var _ app.CoverageForgetter = (*provider)(nil)

// ForgetUncovered drops, after a re-login that moved between a login of one
// account and a login of the aliyun CLI config (either way), everything the
// inventory cached of the profile: the parents of the rows change shape
// (a region alone, or "<account>/<region>"), so the old rows would name no
// account, or accounts the login no longer covers.
func (*provider) ForgetUncovered(ctx context.Context, rt *app.Runtime, profile string, before, after map[string]string) error {
	if coversCLIConfig(before) == coversCLIConfig(after) {
		return nil
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	return db.Purge(ctx, platform.Aliyun, profile)
}
