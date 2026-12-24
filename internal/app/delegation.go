package app

import (
	"context"
	"strings"
	"time"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// NoteUnserved says when the registrar of the domain of zone t sends it to
// other nameservers than those of t, so that nothing of the zone is served:
// a record that was written and never shows up. It reads the local inventory
// alone, and says nothing unless it knows both sides.
func (rt *Runtime) NoteUnserved(ctx context.Context, t *Target) {
	if t == nil || t.Type != platform.ResZone {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	var z platform.Zone
	r, err := db.Get(ctx, inventory.Set{Platform: t.Platform, Profile: t.Profile, Type: platform.ResZone}, platform.ResZone, t.ResourceID)
	if err != nil || r.Decode(&z) != nil || z.Status == "private" {
		return
	}
	entries, err := db.LookupDomain(ctx, []string{t.Domain}, platform.ResDomain)
	if err == nil {
		entries, err = rt.ConfiguredEntries(entries)
	}
	if err != nil {
		return
	}
	zone := platform.NormalizeNS(z.Nameservers)
	for _, e := range entries {
		var d platform.Domain
		r, err := db.Get(ctx, inventory.Set{Platform: e.Platform, Profile: e.Profile, Type: platform.ResDomain}, platform.ResDomain, e.ResourceID)
		if err != nil || r.Decode(&d) != nil {
			continue
		}
		reg := platform.NormalizeNS(d.Nameservers)
		if len(zone) == 0 || len(reg) == 0 || platform.OverlapNS(reg, zone) {
			return
		}
		rt.Infof("note: nobody is sent to this zone: %s has other nameservers for %s, %s (read %s)\n  to check it live: polyctl domain ns check %s\n  to use this zone: polyctl domain ns set %s %s",
			rt.LocateEntry(ctx, e).Login(), t.Domain, strings.Join(reg, ", "), Ago(r.UpdatedAt, time.Now()), t.Domain, t.Domain, strings.Join(zone, " "))
		return
	}
}
