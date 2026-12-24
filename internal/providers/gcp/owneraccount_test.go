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

// A login is told by its service account or its user, not by the project it
// was checked against: that is one of several.
func TestLoginHolder(t *testing.T) {
	p := &provider{}
	for _, tc := range []struct {
		meta       map[string]string
		kind, name string
	}{
		{map[string]string{"client_email": "ci@acme-prod.iam.gserviceaccount.com", metaProject: "acme-prod"}, "service account", "ci@acme-prod.iam.gserviceaccount.com"},
		{map[string]string{"email": "ops@example.com", metaProject: "acme-prod"}, "user", "ops@example.com"},
		{map[string]string{metaProject: "acme-prod"}, "user", ""},
	} {
		if kind, name := p.LoginHolder(tc.meta); kind != tc.kind || name != tc.name {
			t.Errorf("LoginHolder(%v) = %q %q, want %q %q", tc.meta, kind, name, tc.kind, tc.name)
		}
	}
}
