package registrar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/platform"
)

func TestRecordGridShowsDefaultInsteadOfZeroTTL(t *testing.T) {
	c := &commands{Platform: Platform{ID: platform.GoDaddy}}
	g := c.recordGrid([]platform.Record{
		{ID: "a", Name: "example.com", Type: "A", Value: "192.0.2.1"},
		{ID: "b", Name: "www.example.com", Type: "A", Value: "192.0.2.2", TTL: 600},
	})
	if g.Headers[3] != "TTL" {
		t.Fatalf("headers: %v", g.Headers)
	}
	if g.Rows[0][3] != "default" || g.Rows[1][3] != "600" {
		t.Fatalf("TTL column: %q, %q", g.Rows[0][3], g.Rows[1][3])
	}
}

// A column that is blank on every domain (a listing that names no
// nameservers) leaves the table; STATUS stays when every domain agrees.
func TestDomainGridFoldsBlankColumns(t *testing.T) {
	yes := true
	g, folded := domainGrid([]platform.Domain{
		{Name: "example.com", Status: "ACTIVE", ExpiresAt: "2027-01-02T00:00:00Z", AutoRenew: &yes},
		{Name: "example.net", Status: "ACTIVE", ExpiresAt: "2027-03-04T00:00:00Z"},
	}).Fold()
	if len(g.Headers) != 4 || g.Headers[1] != "STATUS" || g.Headers[3] != "AUTORENEW" || folded != "" {
		t.Fatalf("headers %v, folded %q", g.Headers, folded)
	}
}

// fakeServices holds three zones: one is served, with a record, one has no
// zone at the platform, and one is dormant.
type fakeServices struct {
	Services
	read []string
}

func (f *fakeServices) ListDomains(context.Context) ([]platform.Domain, error) {
	return []platform.Domain{{Name: "a.example"}, {Name: "b.example"}, {Name: "c.example"}}, nil
}

func (f *fakeServices) ListZones(context.Context) ([]platform.Zone, error) {
	return []platform.Zone{
		{ID: "a.example", Name: "a.example", Status: ZoneActive},
		{ID: "b.example", Name: "b.example", Status: ZoneInactive},
		{ID: "c.example", Name: "c.example", Status: ZoneActive},
	}, nil
}

func (f *fakeServices) ListRecords(_ context.Context, zone string) ([]platform.Record, error) {
	f.read = append(f.read, zone)
	if zone == "a.example" {
		return nil, fmt.Errorf("no zone: %w", platform.ErrNotFound)
	}
	return []platform.Record{{ID: "r1", ZoneID: zone, Name: "www." + zone, Type: "A", Value: "192.0.2.1"}}, nil
}

// Only the zones the platform serves are indexed, with their records; a
// domain without a zone is passed over.
func TestSyncKeepsToServedZones(t *testing.T) {
	ctx := context.Background()
	f := &fakeServices{}
	ids := func(typ platform.ResourceType) []string {
		t.Helper()
		rs, err := Sync(ctx, f, typ, 0)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		var out []string
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return out
	}
	if got := ids(platform.ResDomain); len(got) != 3 {
		t.Errorf("domains: %v", got)
	}
	if got := ids(platform.ResZone); !slices.Equal(got, []string{"a.example", "c.example"}) {
		t.Errorf("zones: %v", got)
	}
	if got := ids(platform.ResDNSRecord); !slices.Equal(got, []string{"r1"}) || !slices.Equal(f.read, []string{"a.example", "c.example"}) {
		t.Errorf("records: %v of %v", got, f.read)
	}
	if _, err := Sync(ctx, f, "instance", 0); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("a type without a service: %v", err)
	}
	// The wait between two zones ends with the command.
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Sync(done, f, platform.ResDNSRecord, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
