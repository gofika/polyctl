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

// usedLogins are accounts of a run, each once.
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

// LoginAgain returns the commands that log in again to the accounts whose
// credentials a platform refused in this run, which ended with err (nil
// when it did not fail): each account refused while the others were read
// (a sync, an index), and the one err is about, which is the only login
// the run used, or the only one of several that err names. It returns none
// for an error that says how to log in already, and when it cannot be told
// which login was refused.
func (rt *Runtime) LoginAgain(err error) []string {
	refs := rt.refused.all()
	if errors.Is(err, platform.ErrUnauthorized) && !saysLogin(err.Error()) {
		used := rt.logins.all()
		if len(used) > 1 {
			used = slices.DeleteFunc(used, func(ref config.AccountRef) bool { return !namesLogin(err.Error(), ref) })
		}
		if len(used) == 1 && !slices.Contains(refs, used[0]) {
			refs = append(refs, used[0])
		}
	}
	commands := make([]string, len(refs))
	for i, ref := range refs {
		commands[i] = LoginCommand(ref)
	}
	return commands
}

// saysLogin reports whether text says already how to log in again.
func saysLogin(text string) bool {
	return strings.Contains(text, "auth login") || strings.Contains(text, "log in again")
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
