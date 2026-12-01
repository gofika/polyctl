package godaddy

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func TestRecordGridShowsDefaultInsteadOfZeroTTL(t *testing.T) {
	g := recordGrid([]platform.Record{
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
