package gcp

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// The account of a managed zone is its project: the first part of its id.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	if got := p.OwnerAccount(map[string]string{metaProject: "default-project"}, platform.ResZone, zoneID("acme-prod", "example-com"), "acme-prod", nil).ID; got != "acme-prod" {
		t.Errorf("account = %q, want acme-prod", got)
	}
	if got := p.OwnerAccount(nil, platform.ResZone, "example-com", "acme-prod", nil).ID; got != "acme-prod" {
		t.Errorf("a bare zone id: account = %q, want the parent", got)
	}
	if got := p.OwnerAccount(nil, platform.ResZone, "example-com", "", nil).ID; got != "" {
		t.Errorf("a row that names no project: account = %q", got)
	}
}
