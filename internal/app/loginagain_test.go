package app

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

// Refused credentials name the login to do again: the only one the run
// used, else the only one the error names. Nothing is guessed.
func TestLoginAgain(t *testing.T) {
	refused := func(s string) error { return fmt.Errorf("%w: %s", platform.ErrUnauthorized, s) }
	acme := config.AccountRef{Profile: "acme", Platform: platform.Cloudflare}
	eu := config.AccountRef{Profile: "acme-eu", Platform: platform.Cloudflare}
	const again = "polyctl auth login cf --profile acme"
	for _, tc := range []struct {
		name string
		used []config.AccountRef
		err  error
		want string
	}{
		{"the only login", []config.AccountRef{acme}, refused("Invalid API Token"), again},
		{"used twice", []config.AccountRef{acme, acme}, refused("Invalid API Token"), again},
		{"one of two, named short", []config.AccountRef{acme, eu}, refused("cf/acme: Invalid API Token"), again},
		{"one of two, named in full", []config.AccountRef{acme, eu}, refused(`open cf profile "acme": Invalid API Token`), again},
		{"the longer name is not the shorter one", []config.AccountRef{acme, eu}, refused("cf/acme-eu: Invalid API Token"), "polyctl auth login cf --profile acme-eu"},
		{"two, none named", []config.AccountRef{acme, eu}, refused("Invalid API Token"), ""},
		{"two, both named", []config.AccountRef{acme, eu}, refused("cf/acme, cf/acme-eu"), ""},
		{"no login used", nil, refused("Invalid API Token"), ""},
		{"said already", []config.AccountRef{acme}, refused("no stored credentials (run `polyctl auth login cf --profile acme`)"), ""},
		{"a missing permission", []config.AccountRef{acme}, platform.ErrForbidden, ""},
		{"another error", []config.AccountRef{acme}, errors.New("dial tcp: refused"), ""},
		{"no error", []config.AccountRef{acme}, nil, ""},
	} {
		rt := &Runtime{logins: &usedLogins{}}
		for _, ref := range tc.used {
			rt.logins.add(ref)
		}
		if got := rt.LoginAgain(tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
