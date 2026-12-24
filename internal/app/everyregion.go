package app

import (
	"slices"
	"strings"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// EveryRegion is the --region of a list that shows every region of the
// login: those of the resources the inventory holds of every region.
const EveryRegion = "all"

// NoteOtherRegions says that the inventory holds more than the region a
// list shows when no region is named: regions are those of the rows left
// out, one per row. one and many name the rows.
func (rt *Runtime) NoteOtherRegions(id platform.ID, profile, one, many string, regions []string) {
	if len(regions) == 0 {
		return
	}
	more := output.Count(len(regions), "more "+one, "more "+many)
	slices.Sort(regions)
	rt.Infof("note: the inventory of %s/%s holds %s in %s; --region %s lists every region",
		id, profile, more, strings.Join(slices.Compact(regions), ", "), EveryRegion)
}
