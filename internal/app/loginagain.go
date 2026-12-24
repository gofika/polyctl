package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

// usedLogins are the accounts whose credentials a run loaded, each once.
type usedLogins struct {
	mu   sync.Mutex
	refs []config.AccountRef
}

func (u *usedLogins) add(ref config.AccountRef) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !slices.Contains(u.refs, ref) {
		u.refs = append(u.refs, ref)
	}
}

func (u *usedLogins) all() []config.AccountRef {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.refs)
}

// LoginCommand is the command that logs in to the account ref again.
func LoginCommand(ref config.AccountRef) string {
	return fmt.Sprintf("polyctl auth login %s --profile %s", ref.Platform, ref.Profile)
}

// LoginAgain is the command that puts right the error a run ended with, when
// a platform refused the credentials of a login: the one login the run
// used, or the one of several the error names. It is "" for any other
// error, for one that says how to log in already, and when it cannot be
// told which login was refused.
func (rt *Runtime) LoginAgain(err error) string {
	if !errors.Is(err, platform.ErrUnauthorized) {
		return ""
	}
	text := err.Error()
	if strings.Contains(text, "auth login") || strings.Contains(text, "log in again") {
		return ""
	}
	refs := rt.logins.all()
	if len(refs) > 1 {
		refs = slices.DeleteFunc(refs, func(ref config.AccountRef) bool { return !namesLogin(text, ref) })
	}
	if len(refs) != 1 {
		return ""
	}
	return LoginCommand(refs[0])
}

// namesLogin reports whether text names the login ref, in one of the two
// forms messages use: `cf/acme` and `cf profile "acme"`.
func namesLogin(text string, ref config.AccountRef) bool {
	if strings.Contains(text, fmt.Sprintf("%s profile %q", ref.Platform, ref.Profile)) {
		return true
	}
	short := string(ref.Platform) + "/" + ref.Profile
	for rest := text; ; {
		i := strings.Index(rest, short)
		if i < 0 {
			return false
		}
		rest = rest[i+len(short):]
		// `cf/acme` is not named by `cf/acme-eu`.
		if rest == "" || strings.ContainsRune(" ,:;)]\"'`\n", rune(rest[0])) {
			return true
		}
	}
}
