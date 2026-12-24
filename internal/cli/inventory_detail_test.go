package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// inventory list says what a resource is besides its name: the type and
// value of a record, when a domain or a certificate expires.
func TestInventoryListDetail(t *testing.T) {
	dir, cfgPath := setup(t, true)
	ctx := context.Background()
	db := openInventory(t, dir)
	prio := 10
	for _, c := range []struct {
		typ   platform.ResourceType
		scope string
		res   []platform.Resource
	}{
		{platform.ResDomain, "", app.DomainResources([]platform.Domain{{Name: "example.com", Status: "active", ExpiresAt: "2030-01-02T03:04:05Z"}})},
		{platform.ResDNSRecord, "z1", []platform.Resource{
			{Type: platform.ResDNSRecord, ID: "r1", Name: "www.example.com", ParentID: "z1", Data: platform.Record{ID: "r1", Name: "www.example.com", Type: "A", Value: "203.0.113.10"}},
			{Type: platform.ResDNSRecord, ID: "r2", Name: "example.com", ParentID: "z1", Data: platform.Record{ID: "r2", Name: "example.com", Type: "MX", Value: "mail.example.com", Priority: &prio}},
			{Type: platform.ResDNSRecord, ID: "r3", Name: "k1._domainkey.example.com", ParentID: "z1", Data: platform.Record{ID: "r3", Name: "k1._domainkey.example.com", Type: "TXT", Value: strings.Repeat("k", 300)}},
		}},
		{platform.ResCertificate, "", []platform.Resource{{Type: platform.ResCertificate, ID: "c1", Name: "example.com", Data: map[string]any{"not_after": "2027-03-04T00:00:00Z"}}}},
	} {
		if err := db.Replace(ctx, inventory.Set{Platform: fakePlatform, Profile: "a", Type: c.typ, Scope: c.scope}, c.res, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	stdout, _, err := run(t, cfgPath, "inventory", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NAME", "DETAIL", "active, expires 2030-01-02 ", "A 203.0.113.10 ", "MX 10 mail.example.com ", "  expires 2027-03-04 "} {
		if !strings.Contains(stdout, want) {
			t.Errorf("inventory list lacks %q:\n%s", want, stdout)
		}
	}
	for line := range strings.Lines(stdout) {
		if len(line) > 200 {
			t.Errorf("a long value is not cut: %q", line)
		}
	}
	// The whole value is in the JSON.
	if stdout, _, err = run(t, cfgPath, "inventory", "list", "--type", "dns_record", "-o", "json"); err != nil || !strings.Contains(stdout, strings.Repeat("k", 300)) {
		t.Errorf("inventory list -o json = %v\n%s", err, stdout)
	}
}
