package namecom

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// The account of a name.com login is its username, for a zone and for a
// registered domain alike; a login stored without one names none.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	for _, kind := range []platform.ResourceType{platform.ResZone, platform.ResDomain} {
		if got := p.OwnerAccount(map[string]string{metaUsername: "acme"}, kind, "example.com", "", nil).ID; got != "acme" {
			t.Errorf("%s: account = %q, want acme", kind, got)
		}
	}
	if got := p.OwnerAccount(nil, platform.ResZone, "example.com", "", nil).ID; got != "" {
		t.Errorf("without metadata: account = %q", got)
	}
}

func TestLoginHolder(t *testing.T) {
	if kind, name := (&provider{}).LoginHolder(map[string]string{metaUsername: "acme"}); kind != "user" || name != "acme" {
		t.Errorf("LoginHolder = %q %q", kind, name)
	}
}
