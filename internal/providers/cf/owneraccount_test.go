package cf

import (
	"encoding/json"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// The account of a cached zone is the one zone list shows, with its name
// when the row has one, and nothing for a row that names neither
// (stored before zones carried their account), whatever the default
// account of the login is.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	meta := map[string]string{metaAccountID: "acc-default", metaAccountName: "Default"}
	row := func(extra map[string]any) []byte {
		b, err := json.Marshal(platform.Zone{ID: "z1", Name: "example.com", Extra: extra})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name, parent string
		data         []byte
		want         platform.Owner
	}{
		{"name and id", "acc1", row(map[string]any{"account_id": "acc1", "account_name": "Acme"}), platform.Owner{ID: "acc1", Name: "Acme"}},
		{"id only", "acc1", row(map[string]any{"account_id": "acc1"}), platform.Owner{ID: "acc1"}},
		{"parent only", "acc1", row(nil), platform.Owner{ID: "acc1"}},
		{"an old row", "", row(nil), platform.Owner{}},
		{"no row", "", nil, platform.Owner{}},
	} {
		if got := p.OwnerAccount(meta, platform.ResZone, "z1", tc.parent, tc.data); got != tc.want {
			t.Errorf("%s: account = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// A login of one account is told by that account, any other by its user.
func TestLoginHolder(t *testing.T) {
	p := &provider{}
	for _, tc := range []struct {
		meta       map[string]string
		kind, name string
	}{
		{map[string]string{metaAccountID: "acc1", metaEmail: "ops@example.com"}, "account", "acc1"},
		{map[string]string{metaEmail: "ops@example.com"}, "user", "ops@example.com"},
		{nil, "user", ""},
	} {
		if kind, name := p.LoginHolder(tc.meta); kind != tc.kind || name != tc.name {
			t.Errorf("LoginHolder(%v) = %q %q, want %q %q", tc.meta, kind, name, tc.kind, tc.name)
		}
	}
}
