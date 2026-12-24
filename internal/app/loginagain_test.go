package app

import (
	"errors"
	"fmt"
	"strings"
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
		want string // "" for none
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
		if got := strings.Join(rt.LoginAgain(tc.err), "; "); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The logins refused while the run went on with the others are all named,
// each once, also when the run did not fail.
func TestLoginAgainRefused(t *testing.T) {
	acme := config.AccountRef{Profile: "acme", Platform: platform.Cloudflare}
	alice := config.AccountRef{Profile: "alice", Platform: platform.NameCom}
	rt := &Runtime{logins: &usedLogins{}, refused: &usedLogins{}}
	for _, ref := range []config.AccountRef{acme, alice} {
		rt.logins.add(ref)
		rt.refused.add(ref)
	}
	const want = "polyctl auth login cf --profile acme; polyctl auth login namecom --profile alice"
	for _, err := range []error{nil, errors.New("2 of 7"), fmt.Errorf("%w: cf/acme: Invalid API Token", platform.ErrUnauthorized)} {
		if got := strings.Join(rt.LoginAgain(err), "; "); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}
