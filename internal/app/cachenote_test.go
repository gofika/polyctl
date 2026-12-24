package app

import (
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// The note tells the age of the oldest set of the type read last: that of
// the records, not of the zone looked up before them.
func TestCacheNote(t *testing.T) {
	rt := &Runtime{}
	if got := rt.CacheNote(true); got != " (local inventory)" {
		t.Errorf("without a record of the age = %q", got)
	}
	rt.served = &servedAge{}
	ago := func(typ platform.ResourceType, d time.Duration) {
		rt.served.note(inventory.Set{Type: typ}, &inventory.State{SyncedAt: time.Now().Add(-d)})
	}
	ago(platform.ResZone, 3*time.Hour)
	if got := rt.CacheNote(true); got != " (local inventory, synced 3h ago)" {
		t.Errorf("zone = %q", got)
	}
	ago(platform.ResDNSRecord, time.Minute)
	ago(platform.ResDNSRecord, 4*time.Minute)
	ago(platform.ResDNSRecord, 2*time.Minute)
	if got := rt.CacheNote(true); got != " (local inventory, synced 4m ago)" {
		t.Errorf("records = %q", got)
	}
	if got := rt.CacheNote(false); got != "" {
		t.Errorf("read live = %q", got)
	}
}
