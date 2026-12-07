package app

import (
	"context"
	"slices"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/spf13/cobra"
)

// NewRegion is the region a new resource of a regional platform goes to,
// as far as it is known before the account is open: --region, else
// defaults.<platform>.region of config.yaml. The region of the login is no
// default: everything the create asks next (subnets, zones, sizes) depends
// on the region, so it is a decision of its own. Without one the
// non-interactive flow is a usage error; the interactive flow gets "" and
// asks with ChooseRegion once the account is open.
func (rt *Runtime) NewRegion(profile string, id platform.ID, given string) (string, error) {
	v, err := rt.Setting(profile, id, "region", given)
	if err != nil || v != "" || rt.Interactive() {
		return v, err
	}
	return "", UsageErrf("--region is required: pass --region <region>, or set defaults.%s.region in config.yaml", id)
}

// RegionPick is the question of ChooseRegion.
type RegionPick struct {
	// Regions lists the regions the account may use.
	Regions func(ctx context.Context) ([]string, error)
	// Platform, Profile and Kind select the cached resources whose regions
	// decide the preselection: the region most of them are in ("" for
	// every profile or kind). RegionOf
	// returns the region of one ("" to leave it out, as one of another
	// account).
	Platform platform.ID
	Profile  string
	Kind     platform.ResourceType
	RegionOf func(r inventory.Resource) string
	// Fallback is preselected when no cached resource has a region: the
	// region of the login.
	Fallback string
	// What names what is created ("instance").
	What string
}

// ChooseRegion asks for the region of a new resource on a terminal: the
// regions of the account, the one most resources of the kind are in
// preselected, else Fallback. The only region of an account is no
// question.
func (rt *Runtime) ChooseRegion(ctx context.Context, p RegionPick) (string, error) {
	regions, err := p.Regions(ctx)
	if err != nil || len(regions) == 1 {
		// One region is no choice.
		if err == nil {
			return regions[0], nil
		}
		return "", err
	}
	want := rt.usualRegion(ctx, p)
	if want == "" {
		want = p.Fallback
	}
	opts := make([]prompt.Option, 0, len(regions))
	def := ""
	for _, r := range regions {
		opts = append(opts, prompt.Option{Label: r, Value: r})
		if r == want {
			def = r
		}
	}
	title := "Region"
	if p.What != "" {
		title += " of the new " + p.What
	}
	return rt.Choose(Choice{Title: title, Options: opts, Default: def, Arg: "--region", Required: true, What: "region"})
}

// usualRegion is the region most cached resources of p are in, "" when
// none is known. It only preselects: an inventory that cannot be read is
// no error.
func (rt *Runtime) usualRegion(ctx context.Context, p RegionPick) string {
	if p.RegionOf == nil {
		return ""
	}
	db, err := rt.DB()
	if err != nil {
		return ""
	}
	rows, err := db.List(ctx, inventory.Query{Platform: p.Platform, Profile: p.Profile, Type: p.Kind})
	if err != nil {
		return ""
	}
	counts := map[string]int{}
	for _, r := range rows {
		counts[p.RegionOf(r)]++
	}
	return MostUsed(counts)
}

// MostUsed returns the value counts holds most often, "" when it is empty;
// a tie goes to the smaller value.
func MostUsed(counts map[string]int) string {
	best, n := "", 0
	for v, c := range counts {
		if v != "" && (c > n || (c == n && v < best)) {
			best, n = v, c
		}
	}
	return best
}

// RegionAsker is the FlagAsker of --region given bare on the commands of
// platform id: the regions of the accounts of every profile (of --profile
// alone) that regions reads, the region most of their cached resources
// are in preselected, else the region of the first login. regions returns
// the enabled regions of a profile and the region of its login; regionOf
// the region of a cached resource.
func (rt *Runtime) RegionAsker(id platform.ID, regions func(ctx context.Context, profile string) (list []string, login string, err error), regionOf func(inventory.Resource) string) FlagAsker {
	return func(ctx context.Context, _ *cobra.Command) (string, error) {
		accounts, err := rt.Accounts()
		if err != nil {
			return "", err
		}
		login := ""
		p := RegionPick{Platform: id, Profile: rt.Flags.Profile, RegionOf: regionOf}
		p.Regions = func(ctx context.Context) ([]string, error) {
			seen := map[string]bool{}
			var out []string
			var firstErr error
			for _, a := range accounts {
				if a.Platform != id {
					continue
				}
				list, l, err := regions(ctx, a.Profile)
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
				if login == "" {
					login = l
				}
				for _, r := range list {
					if !seen[r] {
						seen[r] = true
						out = append(out, r)
					}
				}
			}
			if len(out) == 0 && firstErr != nil {
				return nil, firstErr
			}
			slices.Sort(out)
			return out, nil
		}
		regs, err := p.Regions(ctx)
		if err != nil {
			return "", err
		}
		p.Regions = func(context.Context) ([]string, error) { return regs, nil }
		p.Fallback = login
		return rt.ChooseRegion(ctx, p)
	}
}
