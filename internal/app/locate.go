package app

import (
	"context"
	"maps"
	"strings"
	"sync"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// AccountNamer is implemented by providers whose accounts have a name: the
// Cloudflare account names, the profiles of the AWS files and of the aliyun
// CLI. It reads what polyctl has stored and requests nothing. showID says
// the name does not tell alone which account it is: another account of the
// login has it too, or it is the name of a local profile.
//
// The names of a login are read at once: a list names the account of each
// of its rows (accountNames).
type AccountNamer interface {
	AccountNames(ctx context.Context, rt *Runtime, profile string) func(id string) (name string, showID bool)
}

// accountNames keeps what the AccountNamer of each login told in this run.
type accountNames struct {
	mu     sync.Mutex
	logins map[string]loginNames
}

// loginNames are the names of one login. They hold while what they were
// read from does: the metadata of the login and the inventory.
type loginNames struct {
	meta   map[string]string
	writes uint64
	name   func(id string) (name string, showID bool)
}

// accountName is the name n has for the account of t.
func (rt *Runtime) accountName(ctx context.Context, n AccountNamer, t platform.Target) (name string, showID bool) {
	if rt.names == nil {
		return n.AccountNames(ctx, rt, t.Profile)(t.Account)
	}
	l := loginNames{meta: maps.Clone(rt.loginMeta(t))}
	if rt.db != nil {
		l.writes = rt.db.Writes()
	}
	rt.names.mu.Lock()
	kept, ok := rt.names.logins[t.Login()]
	rt.names.mu.Unlock()
	if ok && kept.writes == l.writes && maps.Equal(kept.meta, l.meta) {
		return kept.name(t.Account)
	}
	l.name = n.AccountNames(ctx, rt, t.Profile)
	rt.names.mu.Lock()
	defer rt.names.mu.Unlock()
	if rt.names.logins == nil {
		rt.names.logins = map[string]loginNames{}
	}
	rt.names.logins[t.Login()] = l
	return l.name(t.Account)
}

// Locate completes a target with what is known of its account without a
// request: the account itself, when t names none and the login reaches
// exactly one, and the name of the account. What is not known stays empty,
// and what t says already is kept. A command that knows the account of the
// thing it works on (from the open client or the inventory row) sets it in
// t first: the account of a login that covers several is never guessed.
func (rt *Runtime) Locate(ctx context.Context, t platform.Target) platform.Target {
	if t.Platform == "" || t.Profile == "" {
		return t
	}
	prov, err := platform.Get(t.Platform)
	if err != nil {
		return t
	}
	if t.Account == "" && t.Project == "" {
		if o, ok := prov.(platform.OwnerAccounter); ok {
			t = t.WithOwner(o.OwnerAccount(rt.loginMeta(t), "", "", "", nil))
		}
	}
	if n, ok := prov.(AccountNamer); ok && t.Account != "" {
		name, showID := rt.accountName(ctx, n, t)
		if t.AccountName == "" {
			t.AccountName = name
		}
		t.ShowID = t.ShowID || showID
	}
	return t
}

// LocateAccount is the target of something in account id of a login; ""
// for an account that is not known.
func (rt *Runtime) LocateAccount(ctx context.Context, id platform.ID, profile, account string) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: id, Profile: profile}.WithOwner(platform.Owner{ID: account}))
}

// LocateResource is the target of a resource as the inventory stores it:
// the login with the account that holds it. An empty r, for a resource
// that is not stored, leaves the account to what its id and the login say.
func (rt *Runtime) LocateResource(ctx context.Context, id platform.ID, profile string, kind platform.ResourceType, resourceID string, r inventory.Resource) platform.Target {
	t := platform.Target{Platform: id, Profile: profile}
	prov, err := platform.Get(id)
	if err != nil {
		return t
	}
	if o, ok := prov.(platform.OwnerAccounter); ok {
		owner := o.OwnerAccount(rt.loginMeta(t), kind, resourceID, r.ParentID, r.Data)
		owner.ID, owner.Name = strings.TrimSpace(owner.ID), strings.TrimSpace(owner.Name)
		t = t.WithOwner(owner)
	}
	return rt.Locate(ctx, t)
}

// loginMeta is the metadata of the login of t, nil when it is not in the
// config.
func (rt *Runtime) loginMeta(t platform.Target) map[string]string {
	cfg, err := rt.Config()
	if err != nil {
		return nil
	}
	a, err := cfg.Account(t.Profile, t.Platform)
	if err != nil {
		return nil
	}
	return a.Metadata
}

// saidLines keeps the status lines of a run that name a place, for
// saidPlace. Status lines can come from several goroutines.
type saidLines struct {
	mu    sync.Mutex
	lines []string
}

func (s *saidLines) add(line string) {
	if s == nil || !strings.Contains(line, "via ") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
}

// saidPlace reports whether a status line of this run named the login and
// the account of t already ("... via cloudflare/default, account Acme").
func (rt *Runtime) saidPlace(t platform.Target) bool {
	t.Region, t.Zone = "", ""
	via := t.Via()
	if rt.said == nil || via == "" {
		return false
	}
	rt.said.mu.Lock()
	defer rt.said.mu.Unlock()
	for _, l := range rt.said.lines {
		// "account Acme" is not named by "account Acme Two".
		_, rest, ok := strings.Cut(l, via)
		if ok && (rest == "" || strings.HasPrefix(rest, " (") || strings.ContainsRune(",:;)", rune(rest[0]))) {
			return true
		}
	}
	return false
}

// Via is the place of t as the end of a status line, with the space before
// it: " via cloudflare/default, account Acme". It is "" when a status line
// of this run named that place already, so that a command that works on one
// thing, or on several of one account, says it once.
func (rt *Runtime) Via(t platform.Target) string {
	via := t.Via()
	if via == "" || rt.saidPlace(t) {
		return ""
	}
	return " " + via
}

// ListTitle is the title of a list read from at: "3 volumes via aws/acme,
// account prod (123456789012), region us-east-1", with "(local inventory)"
// when the inventory answered. counted says how many of what
// (output.Count, output.CountOrNo). at names the account of a login that
// has one only: the ACCOUNT column names those of a login that has several.
func ListTitle(counted string, at platform.Target, cached bool) string {
	return counted + " " + at.Via() + output.CacheNote(cached)
}
