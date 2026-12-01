package namecom

import (
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// A column that is blank on every domain (a listing that names no
// nameservers) leaves the table.
func TestDomainGridFoldsBlankColumns(t *testing.T) {
	yes := true
	g, folded := domainGrid([]platform.Domain{
		{Name: "example.com", ExpiresAt: "2027-01-02T00:00:00Z", AutoRenew: &yes, Locked: &yes},
		{Name: "example.net", ExpiresAt: "2027-03-04T00:00:00Z"},
	}).Fold()
	if want := []string{"DOMAIN", "EXPIRES", "AUTORENEW", "LOCKED"}; !reflect.DeepEqual(g.Headers, want) || folded != "" {
		t.Fatalf("headers %v, folded %q", g.Headers, folded)
	}
}
