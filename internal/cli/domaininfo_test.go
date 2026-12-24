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

// domain info says in a few words which part none of the accounts holds.
func TestDomainInfoNamesTheMissingPart(t *testing.T) {
	dir, cfgPath := setupMulti(t)
	ctx := context.Background()
	db := openInventory(t, dir)
	err := db.Replace(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResZone},
		app.ZoneResources([]platform.Zone{{ID: "z1", Name: "example.org"}}), time.Hour)
	if err == nil {
		err = db.Replace(ctx, inventory.Set{Platform: fakePlatform2, Profile: "b", Type: platform.ResDomain},
			app.DomainResources([]platform.Domain{{Name: "example.net", ExpiresAt: "2090-01-02T03:04:05Z"}}), time.Hour)
	}
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]string{
		"example.org": "note: none of your accounts holds the registration of example.org\n",
		"example.net": "note: none of your accounts hosts a DNS zone of example.net\n",
	} {
		if _, stderr, err := run(t, cfgPath, "domain", "info", domain); err != nil || !strings.HasSuffix(stderr, want) {
			t.Errorf("domain info %s = %v, stderr %q, want %q", domain, err, stderr, want)
		}
	}
	// With flags that select accounts, those are the ones that were asked.
	if _, stderr, err := run(t, cfgPath, "domain", "info", "example.org", "--profile", "b"); err != nil || !strings.HasSuffix(stderr, "note: none of the selected accounts holds the registration of example.org\n") {
		t.Errorf("domain info --profile b = %v, stderr %q", err, stderr)
	}
	// The expiry is written for a person, and the source says its age.
	stdout, _, err := run(t, cfgPath, "domain", "info", "example.net")
	if err != nil || !strings.Contains(stdout, "2090-01-02 03:04 UTC (in ") || !strings.Contains(stdout, "local inventory, synced just now (use --refresh to re-fetch)") {
		t.Errorf("domain info = %q, %v", stdout, err)
	}
}
