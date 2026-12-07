package aliyun

import (
	"context"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// newRegion is the region of a new resource of kind in the account of c:
// region when it is known (--region or defaults.aliyun.region, see
// app.NewRegion), else the one chosen on a terminal of the enabled
// regions, the region most such resources of the account are in
// preselected.
func newRegion(ctx context.Context, rt *app.Runtime, c *client, profile, region string, kind platform.ResourceType, what string) (string, error) {
	if region != "" {
		return region, nil
	}
	return rt.ChooseRegion(ctx, app.RegionPick{
		Regions: c.enabledRegions, Platform: platform.Aliyun, Profile: profile, Kind: kind,
		RegionOf: func(r inventory.Resource) string {
			if a := rowAccount(r); c.account != "" && a != "" && a != c.account {
				return ""
			}
			return regionOfRow(r)
		},
		Fallback: c.region, What: what,
	})
}
