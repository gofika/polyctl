package app_test

import (
	"slices"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// What a registrar does not say of any domain leaves the table; a column
// with one value on every row stays, and the expiry is a date.
func TestDomainGrid(t *testing.T) {
	yes := true
	g, folded := app.DomainGrid([]platform.Domain{
		{Name: "example.com", Status: "ACTIVE", ExpiresAt: "2027-01-02T00:00:00Z", AutoRenew: &yes},
		{Name: "example.net", Status: "ACTIVE", ExpiresAt: "2027-03-04 05:06:07"},
	}).Fold()
	if !slices.Equal(g.Headers, []string{"DOMAIN", "STATUS", "EXPIRES", "AUTORENEW"}) || folded != "" {
		t.Errorf("headers %v, folded %q", g.Headers, folded)
	}
	if g.Rows[0][2] != "2027-01-02" || g.Rows[1][2] != "2027-03-04" {
		t.Errorf("rows %v", g.Rows)
	}
	g, _ = app.DomainGrid([]platform.Domain{{Name: "example.com", ExpiresAt: "2027-01-02T00:00:00Z"}}).Fold()
	if !slices.Equal(g.Headers, []string{"DOMAIN", "EXPIRES"}) {
		t.Errorf("headers without a status %v", g.Headers)
	}
}

// The particulars of a registrar are labelled as the common lines are, and
// those it leaves empty are not shown.
func TestDomainKV(t *testing.T) {
	g := app.DomainKV(&platform.Domain{Name: "example.com", Extra: map[string]any{"created_at": "2020-01-02", "renewalPrice": 12.99, "none": ""}})
	var keys []string
	for _, r := range g.Rows {
		keys = append(keys, r[0])
	}
	if !slices.Equal(keys, []string{"DOMAIN", "STATUS", "EXPIRES", "AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS", "CREATED AT", "RENEWAL PRICE"}) {
		t.Errorf("labels %q", keys)
	}
}

func TestAutoRenewNote(t *testing.T) {
	at := platform.Target{Platform: platform.GoDaddy, Profile: "main"}
	d := &platform.Domain{Name: "example.com", ExpiresAt: "2027-01-02T00:00:00Z"}
	for _, tc := range []struct {
		d    *platform.Domain
		on   bool
		want string
	}{
		{d, false, "automatic renewal of example.com is off via godaddy/main: it expires on 2027-01-02 unless you renew it"},
		{d, true, "automatic renewal of example.com is on via godaddy/main: it is renewed before it expires on 2027-01-02, and the account is charged"},
		{&platform.Domain{Name: "example.com"}, false, "automatic renewal of example.com is off via godaddy/main: it expires unless you renew it"},
		{&platform.Domain{Name: "example.com"}, true, "automatic renewal of example.com is on via godaddy/main"},
	} {
		if got := app.AutoRenewNote(tc.d, tc.on, at); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.on, got, tc.want)
		}
	}
}
