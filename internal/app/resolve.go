package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// ResolveResource finds the account that holds a resource named by the
// user (an instance, a load balancer, ...) without the user naming the
// account, the way domains are routed: the inventory rows of kind are
// searched by id and by name across the accounts able to hold kind,
// restricted to the platform id (when not "", else to --platform) and to
// --profile. An id match wins over name matches. One match is the answer;
// several are ambiguous (exit code 5) with a hint naming --profile (and
// --platform when they are on several platforms). None triggers one sync
// of the candidate accounts whose set of kind is missing or expired (all
// of them with --refresh, none with --offline), and the lookup is retried
// before it reports "not found" or, when an account could not be synced,
// the error of that sync (the resource may be in that account).
func (rt *Runtime) ResolveResource(ctx context.Context, id platform.ID, kind platform.ResourceType, ref string) (inventory.Resource, error) {
	return rt.ResolveResourceWith(ctx, ResourceLookup{Platform: id, Kind: kind, Ref: ref})
}

// ResourceLookup is a lookup of ResolveResource with what a platform knows
// about its rows. The zero value of each option keeps what ResolveResource
// does.
type ResourceLookup struct {
	// Platform restricts the lookup to one platform ("" = --platform, or
	// any), Kind is the type of the rows and Ref the id or name to find.
	Platform platform.ID
	Kind     platform.ResourceType
	Ref      string
	// What names the kind in messages ("CloudFront distribution"; "": the
	// platform and Kind).
	What string
	// Match tells the rows Ref names, for a kind with more names than the
	// id and the name of a row (the aliases of a distribution); nil: the
	// rows whose id is Ref, else those whose name is.
	Match func(inventory.Resource) bool
	// Keep tells the rows the lookup may match; the others are not there
	// for it, before and after a sync (nil: every row).
	Keep func(inventory.Resource) bool
	// Hint returns the hint of the ambiguity of the rows found, "" to
	// keep the one of ResolveResource (nil: always that one).
	Hint func(found []inventory.Resource) string
	// Candidate describes one of several rows found, in the error and in
	// the question (nil: "platform/profile, account, id").
	Candidate func(inventory.Resource) string
	// Option is the label of one of several rows found in the question,
	// as cells (see prompt.Cells), when the text of Candidate does not
	// line up as a list (nil: that of Candidate).
	Option func(inventory.Resource) string
	// SyncDue syncs the candidate accounts whose set of Kind is missing or
	// expired before the lookup answers, also when it found the resource:
	// for a lookup by a name that an account whose set is due may hold as
	// well (a Cloudflare login whose selection of accounts changed), where
	// answering from the old rows would hide the ambiguity.
	SyncDue bool
	// SyncMiss syncs every candidate account when nothing was found, the
	// ones whose set of Kind is fresh too: for a kind listed by one call
	// per account, so that what was made or renamed since the last sync is
	// found without --refresh.
	SyncMiss bool
}

// ResolveResourceWith is ResolveResource with the options of l.
func (rt *Runtime) ResolveResourceWith(ctx context.Context, l ResourceLookup) (inventory.Resource, error) {
	id, kind, ref := l.Platform, l.Kind, l.Ref
	accounts, err := rt.resourceAccounts(id, kind)
	if err != nil {
		return inventory.Resource{}, err
	}
	what := string(kind)
	if id != "" {
		what = string(id) + " " + what
	}
	if l.What != "" {
		what = l.What
	}
	if len(accounts) == 0 {
		return inventory.Resource{}, platform.Unanswered(fmt.Errorf("%w: no account selected by --profile is able to hold %ss", platform.ErrNotFound, what))
	}
	db, err := rt.DB()
	if err != nil {
		return inventory.Resource{}, err
	}
	lookup := func() ([]inventory.Resource, error) {
		var byID, byName []inventory.Resource
		for _, a := range accounts {
			rows, err := db.List(ctx, inventory.Query{Platform: a.Platform, Profile: a.Profile, Type: kind})
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				if l.Keep != nil && !l.Keep(r) {
					continue
				}
				if l.Match != nil {
					if l.Match(r) {
						byID = append(byID, r)
					}
					continue
				}
				switch ref {
				case r.ID:
					byID = append(byID, r)
				case r.Name:
					byName = append(byName, r)
				}
			}
		}
		if len(byID) > 0 {
			return byID, nil
		}
		return byName, nil
	}
	found, err := lookup()
	if err != nil {
		return inventory.Resource{}, err
	}
	if (len(found) == 0 || l.SyncDue) && !rt.Flags.Offline {
		var stale []config.AccountRef
		for _, a := range accounts {
			st, err := db.GetState(ctx, inventory.Set{Platform: a.Platform, Profile: a.Profile, Type: kind})
			if err != nil {
				return inventory.Resource{}, err
			}
			if rt.Flags.Refresh || !st.Fresh(time.Now()) || (l.SyncMiss && len(found) == 0) {
				stale = append(stale, a)
			}
		}
		if len(stale) > 0 {
			rt.Infof("looking up %s %q: syncing the %s of %s...", what, ref, kind.Words(), output.Count(len(stale), "account", "accounts"))
			var syncErr error
			for _, a := range stale {
				reps, err := rt.SyncAccount(ctx, a, []platform.ResourceType{kind})
				if err == nil {
					// A failed resource type is reported in the sync
					// report, not as the error of the account.
					for _, r := range reps {
						if r.Err != nil {
							err = r.Err
							break
						}
					}
				}
				if err != nil {
					rt.Infof("warning: sync %s: %v", a.Label(), err)
					if syncErr == nil {
						syncErr = fmt.Errorf("sync %s: %w", a.Label(), err)
					}
				}
			}
			if found, err = lookup(); err != nil {
				return inventory.Resource{}, err
			}
			if len(found) == 0 && syncErr != nil {
				// An account that could not be listed may hold it: that
				// is not "not found".
				return inventory.Resource{}, platform.Unanswered(fmt.Errorf("cannot tell where %s %q is: %w", what, ref, syncErr))
			}
		}
	}
	switch len(found) {
	case 0:
		hint := "retry with --refresh, or pass the id"
		switch {
		case rt.Flags.Offline:
			hint = "it is not in the local inventory; retry without --offline"
		case l.SyncMiss:
			hint = "the accounts were listed just now"
		}
		return inventory.Resource{}, fmt.Errorf("%w: %s %q in the selected accounts (%s)", platform.ErrNotFound, what, ref, hint)
	case 1:
		return found[0], nil
	}
	var names []string
	accountsHit := map[string]bool{}
	platformsHit := map[platform.ID]bool{}
	for _, r := range found {
		if l.Candidate != nil {
			names = append(names, l.Candidate(r))
		} else {
			where := rt.LocateResource(ctx, r.Platform, r.Profile, r.Type, r.ID, r)
			where.ShowID = true // the account is what chooses
			names = append(names, fmt.Sprintf("%s, id %s", where, r.ID))
		}
		accountsHit[string(r.Platform)+"/"+r.Profile] = true
		platformsHit[r.Platform] = true
	}
	hint := "pass --profile <name> to choose"
	switch {
	case len(accountsHit) == 1:
		hint = "the account holds several of them with this name; pass the id"
	case len(platformsHit) > 1:
		hint = "pass --profile <name> and/or --platform <name> to choose"
	}
	if l.Hint != nil {
		if h := l.Hint(found); h != "" {
			hint = h
		}
	}
	amb := &AmbiguousError{What: fmt.Sprintf("%s %q", what, ref), Candidates: names, Hint: hint}
	// The interactive flow asks which one; the non-interactive flow keeps
	// the error (exit code 5).
	return OneOf(rt, amb, found, func(r inventory.Resource) string {
		switch {
		case l.Option != nil:
			return l.Option(r)
		case l.Candidate != nil:
			return l.Candidate(r)
		}
		at := rt.LocateResource(ctx, r.Platform, r.Profile, r.Type, r.ID, r)
		at.ShowID = true
		return candidateLabel(r, at)
	})
}

// resourceAccounts returns the accounts able to hold kind on platform id
// ("" = any), restricted to --profile (an unknown profile is an error).
func (rt *Runtime) resourceAccounts(id platform.ID, kind platform.ResourceType) ([]config.AccountRef, error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	if rt.Flags.Profile != "" {
		if _, err := cfg.Profile(rt.Flags.Profile); err != nil {
			return nil, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
		}
	}
	// --platform narrows the search of a platform-neutral command, as it
	// narrows domain routing.
	if id == "" && rt.Flags.Platform != "" {
		if id, err = platform.Parse(rt.Flags.Platform); err != nil {
			return nil, UsageErrf("--platform: %v", err)
		}
	}
	var out []config.AccountRef
	for _, ref := range cfg.Accounts(rt.Flags.Profile) {
		if id != "" && ref.Platform != id {
			continue
		}
		prov, err := platform.Get(ref.Platform)
		if err != nil || !platform.Supports(prov, kind) {
			continue
		}
		out = append(out, ref)
	}
	return out, nil
}

// candidateLabel shows a candidate of an ambiguous lookup as the cells
// "platform/profile, account ...  id  name  in <parent>", at being the place
// of the row (LocateResource). The candidates share the name
// or the id that was asked for, and one resource reached through two
// profiles shares both: what tells them apart, the login with the account and then the id,
// comes first, because a label is cut at its end when the terminal is
// narrower than its cells. A row whose id is its name has "-" for the name.
func candidateLabel(r inventory.Resource, at platform.Target) string {
	name, parent := r.Name, ""
	if name == r.ID {
		name = ""
	}
	// The parent of a row of a login of several accounts starts with the
	// account, which at names already: "123456789012/ap-east-1".
	in := r.ParentID
	for _, holder := range []string{at.Account, at.Project} {
		if rest, ok := strings.CutPrefix(in, holder); holder != "" && ok && (rest == "" || rest[0] == '/') {
			in = strings.TrimPrefix(rest, "/")
		}
	}
	if in != "" {
		parent = "in " + in
	}
	return prompt.Cells(at.String(), r.ID, name, parent)
}
