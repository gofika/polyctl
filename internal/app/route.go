package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Target is the resolved owner of a domain for a given kind of operation.
type Target struct {
	Platform platform.ID           `json:"platform" yaml:"platform"`
	Profile  string                `json:"profile" yaml:"profile"`
	Type     platform.ResourceType `json:"resource_type" yaml:"resource_type"`
	// Project, Account and AccountName are the account that holds the zone
	// or the registered domain, as in platform.Target; empty when polyctl
	// does not know it.
	Project     string `json:"project,omitempty" yaml:"project,omitempty"`
	Account     string `json:"account,omitempty" yaml:"account,omitempty"`
	AccountName string `json:"account_name,omitempty" yaml:"account_name,omitempty"`
	// ResourceID is the zone id (for zones) or the domain name (for domains).
	ResourceID string `json:"resource_id" yaml:"resource_id"`
	// Domain is the matched zone / registered domain name.
	Domain string `json:"domain" yaml:"domain"`

	showID bool // platform.Target.ShowID
}

// Where is the place of t: the login with the account.
func (t Target) Where() platform.Target {
	return platform.Target{Platform: t.Platform, Profile: t.Profile, Project: t.Project, Account: t.Account, AccountName: t.AccountName, ShowID: t.showID}
}

// ReportTarget is the target of a change report about t.
func (t Target) ReportTarget() platform.Target {
	r := t.Where()
	r.Domain = t.Domain
	return r
}

// String names the place: "cf/default, account Acme".
func (t Target) String() string { return t.Where().String() }

// Via is the place as the end of a message: "via cf/default,
// account Acme".
func (t Target) Via() string { return t.Where().Via() }

// targetAt is the routing target of a zone or registered domain of the
// index that is at where.
func targetAt(e inventory.IndexEntry, where platform.Target) *Target {
	return &Target{Platform: e.Platform, Profile: e.Profile, Type: e.Type, Project: where.Project, Account: where.Account,
		AccountName: where.AccountName, ResourceID: e.ResourceID, Domain: e.Domain, showID: where.ShowID}
}

// indexTarget is the routing target of an entry of the index, with the
// account its inventory row names.
func (rt *Runtime) indexTarget(ctx context.Context, e inventory.IndexEntry) *Target {
	return targetAt(e, rt.LocateEntry(ctx, e))
}

// LocateEntry is the place of the zone or registered domain of an entry of
// the index, with the account its inventory row names.
func (rt *Runtime) LocateEntry(ctx context.Context, e inventory.IndexEntry) platform.Target {
	_, where := rt.indexRow(ctx, e)
	return where
}

// indexRow is the inventory row behind an entry of the index, empty when
// there is none, and the place it is at.
func (rt *Runtime) indexRow(ctx context.Context, e inventory.IndexEntry) (inventory.Resource, platform.Target) {
	var row inventory.Resource
	if db, err := rt.DB(); err == nil {
		if r, err := db.Get(ctx, inventory.Set{Platform: e.Platform, Profile: e.Profile, Type: e.Type}, e.Type, e.ResourceID); err == nil {
			row = *r
		}
	}
	return row, rt.LocateResource(ctx, e.Platform, e.Profile, e.Type, e.ResourceID, row)
}

// ErrDomainUnknown is returned when no profile owns the domain.
var ErrDomainUnknown = errors.New("domain not found in local index")

// ResolveDomain finds which profile owns domain for the requested resource
// kind (ResZone for DNS operations, ResDomain for registrar operations).
//
// Precedence: --profile and --platform restrict the search; otherwise the
// longest matching domain in the index wins. Index rows of accounts that are
// no longer in the config (kept by `auth logout --keep-inventory`, or left by
// a hand edit) take no part. If several accounts (or several resources of
// one account) own the same best match, an AmbiguousError is returned; a
// zone that several logins of one account see is one owner (onePlace).
// With --refresh the candidate accounts are indexed before the lookup, once
// per run and kind. Without it, the candidate accounts whose set of kind
// was marked due (see IndexDue) are indexed before the lookup, once per run;
// after that a miss indexes the candidates that have never been indexed, and
// the lookup is retried. A set that merely ran past its TTL is not indexed
// again by a lookup. A miss while a candidate could not be asked is the error
// of that account, not "unknown domain".
func (rt *Runtime) ResolveDomain(ctx context.Context, domain string, kind platform.ResourceType) (*Target, error) {
	if err := platform.CheckDomain(domain); err != nil {
		return nil, UsageErrf("%v", err)
	}
	domain = platform.NormalizeDomain(domain)
	cands := platform.Candidates(domain)
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	// The accounts able to hold kind, restricted to --profile / --platform.
	// This reads the config only, so it works offline too; an unknown
	// --profile or --platform fails here.
	profiles, err := rt.indexCandidates(ctx, kind)
	if err != nil {
		return nil, err
	}
	selected := map[config.AccountRef]bool{}
	for _, p := range profiles {
		selected[p] = true
	}
	lookup := func() (*Target, error) {
		entries, err := db.LookupDomain(ctx, cands, kind)
		if err != nil {
			return nil, err
		}
		var filtered []inventory.IndexEntry
		for _, e := range entries {
			if selected[config.AccountRef{Profile: e.Profile, Platform: e.Platform}] {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
		if len(entries) == 0 {
			return nil, nil
		}
		// Compared in one form: a name the index holds in punycode for one
		// account and in its own letters for another is the same name.
		best := platform.CanonicalDomain(entries[0].Domain)
		var owners []inventory.IndexEntry
		seen := map[string]bool{}
		for _, e := range entries {
			if platform.CanonicalDomain(e.Domain) != best {
				break
			}
			// Two resources of the same profile (e.g. two Route 53 hosted
			// zones with one name) are as ambiguous as two profiles.
			k := string(e.Platform) + "/" + e.Profile + "/" + e.ResourceID
			if !seen[k] {
				seen[k] = true
				owners = append(owners, e)
			}
		}
		owners = rt.onePlace(ctx, owners)
		if len(owners) > 1 {
			rows := make([]inventory.Resource, len(owners))
			wheres := make([]platform.Target, len(owners))
			placed := false
			profiles, platforms := map[string]bool{}, map[platform.ID]bool{}
			for i, o := range owners {
				rows[i], wheres[i] = rt.indexRow(ctx, o)
				// What chooses is the account: its id is always there.
				wheres[i].ShowID = true
				placed = placed || wheres[i].Holder() != ""
				profiles[o.Profile], platforms[o.Platform] = true, true
			}
			names, labels := make([]string, len(owners)), make([]string, len(owners))
			for i, o := range owners {
				id := o.ResourceID
				if p := wheres[i].Project; p != "" {
					id = strings.TrimPrefix(id, p+"/")
				}
				names[i] = fmt.Sprintf("%s, %s %s", wheres[i], o.Type, id)
				cells := []string{wheres[i].Login()}
				if placed {
					cells = append(cells, wheres[i].Holder())
				}
				labels[i] = prompt.Cells(append(cells, string(o.Type), o.Domain, "id "+id)...)
			}
			// Name only the flags that actually narrow the candidates down.
			var hint string
			switch {
			case len(profiles) > 1 && len(platforms) > 1:
				hint = "pass --profile <name> and/or --platform <platform> to choose"
			case len(platforms) > 1:
				hint = "pass --platform <platform> to choose"
			case len(profiles) > 1:
				hint = "pass --profile <name> to choose"
			default:
				hint = "the account holds several resources with this name; use the platform's own command with the resource id"
				// The platform may know what tells them apart (the
				// projects of one Google Cloud account).
				if prov, err := platform.Get(owners[0].Platform); err == nil {
					if h, ok := prov.(platform.OwnerHinter); ok {
						ids := make([]string, 0, len(owners))
						for _, o := range owners {
							ids = append(ids, o.ResourceID)
						}
						if v := h.OwnerHint(kind, ids); v != "" {
							hint = v
						}
					}
					// And what each of them is, beyond its id (the status
					// of a Cloudflare zone). The options show those facts
					// in cells of their own, and only when every owner has
					// them: a list mixing them with the default cells
					// would put different facts in one column.
					if d, ok := prov.(platform.OwnerDescriber); ok {
						cd, _ := prov.(platform.OwnerCellDescriber)
						described := make([]string, len(owners))
						complete := true
						for i, o := range owners {
							row := rows[i]
							v := ""
							if row.ID != "" {
								v = d.DescribeOwner(o.Type, row.ID, row.ParentID, row.Data)
							}
							if v == "" {
								complete = false
								continue
							}
							names[i] = fmt.Sprintf("%s, %s", wheres[i], v)
							described[i] = prompt.Cells(wheres[i].Login(), wheres[i].Holder(), v)
							if cd != nil {
								if cells := cd.OwnerCells(o.Type, row.ID, row.ParentID, row.Data); len(cells) > 0 {
									described[i] = prompt.Cells(append([]string{wheres[i].Login()}, cells...)...)
								}
							}
						}
						if complete {
							labels = described
						}
					}
				}
			}
			amb := &AmbiguousError{What: fmt.Sprintf("owner of %s %q", kind, best), Candidates: names, Hint: hint}
			// The interactive flow asks which owner; the non-interactive
			// flow keeps the error (exit code 5).
			idx := make([]int, len(owners))
			for i := range idx {
				idx[i] = i
			}
			i, err := OneOf(rt, amb, idx, func(i int) string { return labels[i] })
			if err != nil {
				return nil, err
			}
			owners = owners[i : i+1]
		}
		return rt.indexTarget(ctx, owners[0]), nil
	}

	// --refresh re-indexes before the lookup, so that a zone moved to
	// another account or deleted is not served from the old row.
	if rt.Flags.Refresh && len(profiles) > 0 {
		_ = rt.refreshIndex(ctx, kind, profiles) // see missed
	}
	// A set marked due may miss what its account covers since then, or
	// hold only one of two zones of a name: it is indexed before the
	// lookup, so that neither a miss nor a hit is served from it.
	dueErr, err := rt.indexDue(ctx, kind, profiles)
	if err != nil {
		return nil, err
	}
	t, err := lookup()
	if err != nil || t != nil {
		return t, err
	}
	if dueErr != nil {
		// Not "unknown": no account marked due could be asked.
		return nil, dueErr
	}
	// Without --refresh a miss indexes the accounts that never were, such
	// as one that was just logged in: until then nobody has looked whether
	// they hold the domain. The others are not asked again, or every miss
	// would scan every platform.
	indexed, err := rt.indexNeverIndexed(ctx, kind, profiles)
	if err != nil {
		return nil, err
	}
	if indexed {
		if t, err := lookup(); err != nil || t != nil {
			return t, err
		}
	}
	return nil, rt.missed(ctx, domain, kind, profiles)
}

// onePlace keeps one entry of each zone or registered domain that several
// logins see: two profiles logged in to the same account of a platform hold
// the same zone, by its id, and it does not matter which of them writes. The
// first one in the order of the index stays. Logins whose account polyctl
// does not know are never taken for one: a domain name is the id of a
// registered domain, and says nothing about who holds it.
func (rt *Runtime) onePlace(ctx context.Context, owners []inventory.IndexEntry) []inventory.IndexEntry {
	if len(owners) < 2 {
		return owners
	}
	type place struct {
		platform platform.ID
		id       string
		project  string
		account  string
	}
	seen := map[place]bool{}
	var out []inventory.IndexEntry
	for _, o := range owners {
		w := rt.LocateEntry(ctx, o)
		if w.Project == "" && w.Account == "" {
			out = append(out, o)
			continue
		}
		p := place{o.Platform, o.ResourceID, w.Project, w.Account}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, o)
	}
	return out
}

// ErrNoAccount is part of the error of a lookup whose --profile / --platform
// select no account to look into.
var ErrNoAccount = errors.New("no account")

// Missed is the error of a lookup of domain in the index that found nothing
// of kind, for a caller that does not go through ResolveDomain. It is an
// answer (IsNone) when every account able to hold kind was looked into.
func (rt *Runtime) Missed(ctx context.Context, domain string, kind platform.ResourceType) error {
	profiles, err := rt.indexCandidates(ctx, kind)
	if err != nil {
		return err
	}
	return rt.missed(ctx, platform.NormalizeDomain(domain), kind, profiles)
}

// missed is Missed for the given candidates.
func (rt *Runtime) missed(ctx context.Context, domain string, kind platform.ResourceType, profiles []config.AccountRef) error {
	selected := rt.Flags.Profile != "" || rt.Flags.Platform != ""
	// Check the selection before blaming the index: a --profile /
	// --platform pair that names no account is not something indexing can
	// fix.
	if len(profiles) == 0 {
		if err := rt.NeedAccount(); err != nil {
			return err
		}
		if selected {
			return fmt.Errorf("%w: %q, and %w selected by --profile / --platform can hold %s", ErrDomainUnknown, domain, ErrNoAccount, kind.Words())
		}
		return fmt.Errorf("%w: %q, and no account can hold %s; if it is at %s, log in there with `polyctl auth login`",
			ErrDomainUnknown, domain, kind.Words(), orList(platform.Holding(kind)))
	}
	// An account that could not be asked in this run may hold the domain.
	var errs []error
	asked := 0
	for _, p := range profiles {
		err, done := rt.indexed[dueKey{p, kind}]
		if done {
			asked++
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	switch {
	case len(errs) == len(profiles):
		return IndexFailure(ctx, string(kind)+"s", errs, len(profiles))
	case len(errs) > 0:
		return fmt.Errorf("cannot tell whether %q is a %s of an account: %w", domain, kind, IndexFailure(ctx, string(kind)+"s", errs, len(profiles)))
	}
	hint := rt.MissHint(ctx, domain, kind)
	switch {
	case rt.Flags.Offline:
		err := fmt.Errorf("%w: %q (%s); run `polyctl domain index` when online%s", ErrDomainUnknown, domain, kind, hint)
		if never, serr := rt.neverIndexed(ctx, kind, profiles); serr != nil {
			return serr
		} else if len(never) > 0 {
			return platform.Unanswered(err) // nobody has looked into these
		}
		return err
	case asked < len(profiles):
		return fmt.Errorf("%w: %q (%s); run `polyctl domain index` or retry with --refresh%s", ErrDomainUnknown, domain, kind, hint)
	}
	where := "any configured account"
	if selected {
		where = "the accounts selected by --profile / --platform"
	}
	return fmt.Errorf("%w: %q is not a %s in %s%s", ErrDomainUnknown, domain, kind, where, hint)
}

// refreshIndex indexes kind in profiles for --refresh, once per run: a
// later call returns the outcome of the first.
func (rt *Runtime) refreshIndex(ctx context.Context, kind platform.ResourceType, profiles []config.AccountRef) error {
	if rt.routeRefreshed[kind] {
		return rt.routeRefreshErr[kind]
	}
	err := rt.indexKind(ctx, kind, profiles)
	if rt.routeRefreshed == nil {
		rt.routeRefreshed = map[platform.ResourceType]bool{}
		rt.routeRefreshErr = map[platform.ResourceType]error{}
	}
	rt.routeRefreshed[kind], rt.routeRefreshErr[kind] = true, err
	return err
}

// ForcedDue reports whether a set was marked due by the program and did
// not just run past its TTL: the data migration of an upgrade, a login that
// changed what the account covers, and the enable / disable / use commands
// of a platform set its expiry to the zero Unix time (inventory.DB.Expire),
// which no sync writes anew (a sync writes its own time plus the TTL, or
// its own time for a set that kept old rows; a set that was marked due and
// kept old rows, because some of its regions, projects or accounts failed,
// keeps the mark).
func ForcedDue(st *inventory.State) bool {
	return st != nil && st.ExpiresAt.Unix() == 0
}

// dueKey names one account and kind in Runtime.dueIndexed.
type dueKey struct {
	ref  config.AccountRef
	kind platform.ResourceType
}

// IndexDue indexes kind in the accounts selected by --profile / --platform
// whose set of kind was marked due (ForcedDue), each at most once per run.
// It does nothing with --offline. With --refresh it indexes every candidate
// instead, once per run as routing does before its lookup, so that a caller
// that reads the index itself does not serve a set marked due because of
// the flag. A failing account is a warning and stays marked
// for the next run; the error returned says that every account marked due
// that was tried in this run failed (the other candidates were not asked).
func (rt *Runtime) IndexDue(ctx context.Context, kind platform.ResourceType) error {
	profiles, err := rt.indexCandidates(ctx, kind)
	if err != nil {
		return err
	}
	if rt.Flags.Refresh {
		if rt.Flags.Offline || len(profiles) == 0 {
			return nil
		}
		return rt.refreshIndex(ctx, kind, profiles)
	}
	dueErr, err := rt.indexDue(ctx, kind, profiles)
	if err != nil {
		return err
	}
	return dueErr
}

// indexDue is IndexDue for the given candidates, for a caller that
// indexes them all itself with --refresh (nothing is done then). Its first
// error is the
// one of every account failing (the lookup may still be answered by
// another account), its second one stops the lookup.
func (rt *Runtime) indexDue(ctx context.Context, kind platform.ResourceType, profiles []config.AccountRef) (error, error) {
	if rt.Flags.Offline || rt.Flags.Refresh || len(profiles) == 0 {
		return nil, nil
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	var due []config.AccountRef
	for _, p := range profiles {
		if _, done := rt.dueIndexed[dueKey{p, kind}]; done {
			continue
		}
		st, err := db.GetState(ctx, inventory.Set{Platform: p.Platform, Profile: p.Profile, Type: kind})
		if err != nil {
			return nil, err
		}
		if ForcedDue(st) {
			due = append(due, p)
		}
	}
	if len(due) > 0 {
		rt.Infof("indexing the %s of %s whose cached inventory was marked due...", kind.Words(), output.Count(len(due), "account", "accounts"))
		if rt.dueIndexed == nil {
			rt.dueIndexed = map[dueKey]error{}
		}
		for _, p := range due {
			rt.dueIndexed[dueKey{p, kind}] = rt.indexAccount(ctx, p, kind)
		}
	}
	// The outcome of this run, so that a later lookup reports what the
	// first one did.
	tried, errs := rt.dueOutcome(kind, profiles)
	if tried == 0 || len(errs) < tried {
		return nil, nil
	}
	return indexFailure(ctx, string(kind)+"s", output.Count(tried, "account", "accounts")+" whose cached inventory was marked due", errs), nil
}

// dueOutcome returns how many of profiles indexDue tried in this run for
// kind, and the errors of the ones that failed.
func (rt *Runtime) dueOutcome(kind platform.ResourceType, profiles []config.AccountRef) (tried int, errs []error) {
	for _, p := range profiles {
		err, done := rt.dueIndexed[dueKey{p, kind}]
		if !done {
			continue
		}
		tried++
		if err != nil {
			errs = append(errs, err)
		}
	}
	return tried, errs
}

// indexKind syncs kind in each of profiles. A failing account is a
// warning while another one succeeds; when every one fails the error says
// so (see IndexFailure), because a lookup that finds nothing then means
// "could not ask", not "unknown domain".
func (rt *Runtime) indexKind(ctx context.Context, kind platform.ResourceType, profiles []config.AccountRef) error {
	rt.Infof("indexing the %s of %s...", kind.Words(), output.Count(len(profiles), "account", "accounts"))
	var errs []error
	for _, p := range profiles {
		if err := rt.indexAccount(ctx, p, kind); err != nil {
			errs = append(errs, err)
		}
	}
	if len(profiles) == 0 || len(errs) < len(profiles) {
		return nil
	}
	return IndexFailure(ctx, string(kind)+"s", errs, len(profiles))
}

// indexAccount syncs kind in the account p, warns when that fails, and
// keeps the outcome for the lookups of this run (see missed).
func (rt *Runtime) indexAccount(ctx context.Context, p config.AccountRef, kind platform.ResourceType) error {
	err := SyncError(rt.SyncAccount(ctx, p, []platform.ResourceType{kind}))
	if err != nil {
		rt.Infof("warning: index %s: %v", p.Label(), err)
		err = fmt.Errorf("%s: %w", p.Label(), err)
	}
	if rt.indexed == nil {
		rt.indexed = map[dueKey]error{}
	}
	rt.indexed[dueKey{p, kind}] = err
	return err
}

// SyncError is the error of a SyncAccount: its own, or else the first
// error of its reports (a type that failed does not stop the others, so
// SyncAccount itself does not return it).
func SyncError(reports []SyncReport, err error) error {
	if err != nil {
		return err
	}
	for _, r := range reports {
		if r.Err != nil {
			return r.Err
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
	}
	return nil
}

// IndexFailure is the error of an indexing in which errs failed out of
// total accounts: exit code 3 when every failure is a credential or
// permission one, 1 otherwise (the causes differ; the messages list them).
// A cancelled context is returned as is.
func IndexFailure(ctx context.Context, what string, errs []error, total int) error {
	which := "any account"
	if len(errs) < total {
		which = fmt.Sprintf("%d of %s", len(errs), output.Count(total, "account", "accounts"))
	}
	return indexFailure(ctx, what, which, errs)
}

// indexFailure is IndexFailure with the accounts that failed named by
// which.
func indexFailure(ctx context.Context, what, which string, errs []error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	auth := true
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
		if !errors.Is(e, platform.ErrUnauthorized) && !errors.Is(e, platform.ErrForbidden) {
			auth = false
		}
	}
	if auth {
		return fmt.Errorf("could not index the %s of %s: %w", what, which, errors.Join(errs...))
	}
	return fmt.Errorf("could not index the %s of %s: %s", what, which, strings.Join(msgs, "; "))
}

// IndexForLookup indexes kind for the lookup of a domain the index does
// not hold, as ResolveDomain would, but without resolving an owner (so it
// never asks which one): with --refresh every candidate account of kind,
// once per run, otherwise those that were never indexed. The accounts whose
// set was marked due are a matter of IndexDue, which the caller runs before
// its lookup. An account that could not be indexed is a warning here, and
// part of the error of Missed.
func (rt *Runtime) IndexForLookup(ctx context.Context, kind platform.ResourceType) error {
	profiles, err := rt.indexCandidates(ctx, kind)
	if err != nil || len(profiles) == 0 || rt.Flags.Offline {
		return err
	}
	if rt.Flags.Refresh {
		_ = rt.refreshIndex(ctx, kind, profiles)
		return ctx.Err()
	}
	_, err = rt.indexNeverIndexed(ctx, kind, profiles)
	return err
}

// indexNeverIndexed indexes kind in the accounts of profiles that never
// were, unless this run tried already, --refresh indexes them all or
// --offline forbids it. It reports whether the lookup is worth another try.
// What failed is a matter of missed.
func (rt *Runtime) indexNeverIndexed(ctx context.Context, kind platform.ResourceType, profiles []config.AccountRef) (bool, error) {
	if rt.Flags.Offline || rt.Flags.Refresh {
		return false, nil
	}
	never, err := rt.neverIndexed(ctx, kind, profiles)
	if err != nil {
		return false, err
	}
	never = slices.DeleteFunc(never, func(p config.AccountRef) bool {
		_, done := rt.indexed[dueKey{p, kind}]
		return done
	})
	if len(never) == 0 {
		return false, nil
	}
	_ = rt.indexKind(ctx, kind, never)
	return true, ctx.Err()
}

// neverIndexed are the accounts of profiles whose set of kind was never
// synced: whether they hold a domain is not known. An account whose sync
// keeps failing stays one of them.
func (rt *Runtime) neverIndexed(ctx context.Context, kind platform.ResourceType, profiles []config.AccountRef) ([]config.AccountRef, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	var out []config.AccountRef
	for _, p := range profiles {
		st, err := db.GetState(ctx, inventory.Set{Platform: p.Platform, Profile: p.Profile, Type: kind})
		if err != nil {
			return nil, err
		}
		if st == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// NoteUnindexed says which of the selected accounts a list read from the
// index as it stands may lack domains of: nothing of them was indexed yet,
// or a set was marked due (ForcedDue), as after a login that covers other
// accounts than the one before. command is the one that reads them.
func (rt *Runtime) NoteUnindexed(ctx context.Context, command string) error {
	db, err := rt.DB()
	if err != nil {
		return err
	}
	refs, err := rt.DomainAccounts()
	if err != nil {
		return err
	}
	var missing []string
	for _, ref := range refs {
		indexed, due := false, false
		for _, kind := range []platform.ResourceType{platform.ResZone, platform.ResDomain} {
			st, err := db.GetState(ctx, inventory.Set{Platform: ref.Platform, Profile: ref.Profile, Type: kind})
			if err != nil {
				return err
			}
			indexed, due = indexed || st != nil, due || ForcedDue(st)
		}
		if !indexed || due {
			missing = append(missing, ref.Label())
		}
	}
	if len(missing) > 0 {
		rt.Infof("note: domains may be missing, as these logins are not indexed yet or have changed since: %s\n  to read them: %s", strings.Join(missing, ", "), command)
	}
	return nil
}

// ConfiguredEntries keeps the index entries of accounts that are still in
// the config. Rows of an account that was logged out with --keep-inventory,
// or removed from the config by hand, stay in the index but take no part in
// routing, so pickers, domain which, domain list and completion leave them
// out as well.
func (rt *Runtime) ConfiguredEntries(entries []inventory.IndexEntry) ([]inventory.IndexEntry, error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	known := map[config.AccountRef]bool{}
	for _, ref := range cfg.Accounts("") {
		known[ref] = true
	}
	var out []inventory.IndexEntry
	for _, e := range entries {
		if known[config.AccountRef{Profile: e.Profile, Platform: e.Platform}] {
			out = append(out, e)
		}
	}
	return out, nil
}

// EntryAccounts returns entries with the account of the platform that
// holds each of them (IndexEntry.Account), and the day a registered domain
// expires (IndexEntry.ExpiresAt), for the lists that show where a domain
// is. Nothing is requested: the provider reads it from the metadata
// of the login and from the stored zone or domain (platform.OwnerAccounter).
// An entry stays without an account when its platform cannot name one or
// its row was stored before the platform recorded it.
func (rt *Runtime) EntryAccounts(ctx context.Context, entries []inventory.IndexEntry) ([]inventory.IndexEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	type key struct {
		platform platform.ID
		profile  string
		kind     platform.ResourceType
		id       string
	}
	rows := map[key]inventory.Resource{}
	kinds := map[platform.ResourceType]bool{}
	for _, e := range entries {
		kinds[e.Type] = true
	}
	for kind := range kinds {
		rs, err := db.List(ctx, inventory.Query{Type: kind})
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			rows[key{r.Platform, r.Profile, r.Type, r.ID}] = r
		}
	}
	out := make([]inventory.IndexEntry, len(entries))
	for i, e := range entries {
		out[i] = e
		r := rows[key{e.Platform, e.Profile, e.Type, e.ResourceID}]
		if e.Type == platform.ResDomain {
			var d platform.Domain
			if r.Decode(&d) == nil {
				out[i].ExpiresAt = d.ExpiresAt
			}
		}
		prov, err := platform.Get(e.Platform)
		if err != nil {
			continue
		}
		namer, ok := prov.(platform.OwnerAccounter)
		if !ok {
			continue
		}
		var meta map[string]string
		if a, err := cfg.Account(e.Profile, e.Platform); err == nil {
			meta = a.Metadata
		}
		out[i].Account = strings.TrimSpace(namer.OwnerAccount(meta, e.Type, e.ResourceID, r.ParentID, r.Data).String())
	}
	return out, nil
}

// indexCandidates returns the accounts able to hold kind, restricted to
// --profile and --platform when they are set.
func (rt *Runtime) indexCandidates(ctx context.Context, kind platform.ResourceType) ([]config.AccountRef, error) {
	return rt.AccountsFor(kind)
}

// OpenDNS opens the DNS client that owns t.
func (rt *Runtime) OpenDNS(ctx context.Context, t *Target) (platform.DNSService, error) {
	c, _, err := rt.Open(ctx, t.Profile, t.Platform)
	if err != nil {
		return nil, err
	}
	dns, ok := c.(platform.DNSService)
	if !ok {
		return nil, fmt.Errorf("%s: DNS %w", t.Platform, platform.ErrNotSupported)
	}
	return dns, nil
}

// OpenRegistrar opens the registrar client that owns t.
func (rt *Runtime) OpenRegistrar(ctx context.Context, t *Target) (platform.RegistrarService, error) {
	c, _, err := rt.Open(ctx, t.Profile, t.Platform)
	if err != nil {
		return nil, err
	}
	reg, ok := c.(platform.RegistrarService)
	if !ok {
		return nil, fmt.Errorf("%s: registrar %w", t.Platform, platform.ErrNotSupported)
	}
	return reg, nil
}

// ZoneRecords returns the records of a zone, from cache or remote per flags.
func (rt *Runtime) ZoneRecords(ctx context.Context, t *Target) ([]platform.Record, bool, error) {
	set := inventory.Set{Platform: t.Platform, Profile: t.Profile, Type: platform.ResDNSRecord, Scope: t.ResourceID}
	rows, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
		dns, err := rt.OpenDNS(ctx, t)
		if err != nil {
			return nil, err
		}
		recs, err := dns.ListRecords(ctx, t.ResourceID)
		if err != nil {
			return nil, err
		}
		return RecordResources(t.ResourceID, t.Domain, recs), nil
	})
	if err != nil {
		return nil, cached, err
	}
	out := make([]platform.Record, 0, len(rows))
	for _, r := range rows {
		var rec platform.Record
		if err := r.Decode(&rec); err != nil {
			return nil, cached, fmt.Errorf("decode cached record %s: %w", r.ID, err)
		}
		out = append(out, rec)
	}
	return out, cached, nil
}

// RecordResources converts records to inventory resources.
func RecordResources(zoneID, zoneName string, recs []platform.Record) []platform.Resource {
	out := make([]platform.Resource, 0, len(recs))
	for _, r := range recs {
		r.ZoneID = zoneID
		r.Name = platform.NormalizeDomain(r.Name)
		out = append(out, platform.Resource{Type: platform.ResDNSRecord, ID: r.ID, Name: r.Name, ParentID: zoneID, Domain: zoneName, Data: r})
	}
	return out
}

// ZoneResources converts zones to inventory resources.
func ZoneResources(zones []platform.Zone) []platform.Resource {
	out := make([]platform.Resource, 0, len(zones))
	for _, z := range zones {
		z.Name = platform.NormalizeDomain(z.Name)
		out = append(out, platform.Resource{Type: platform.ResZone, ID: z.ID, Name: z.Name, Domain: z.Name, Data: z})
	}
	return out
}

// DomainResources converts registered domains to inventory resources.
func DomainResources(domains []platform.Domain) []platform.Resource {
	out := make([]platform.Resource, 0, len(domains))
	for _, d := range domains {
		d.Name = platform.NormalizeDomain(d.Name)
		out = append(out, platform.Resource{Type: platform.ResDomain, ID: d.Name, Name: d.Name, Domain: d.Name, Data: d})
	}
	return out
}

// MatchRecords filters records by FQDN name, type and (optionally) value;
// the value is compared as platform.RecordValueMatches does.
func MatchRecords(recs []platform.Record, fqdn, typ, value string) []platform.Record {
	fqdn = platform.NormalizeDomain(fqdn)
	typ = strings.ToUpper(typ)
	var out []platform.Record
	for _, r := range recs {
		if platform.NormalizeDomain(r.Name) != fqdn {
			continue
		}
		if typ != "" && strings.ToUpper(r.Type) != typ {
			continue
		}
		if value != "" && !platform.RecordValueMatches(r, value) {
			continue
		}
		out = append(out, r)
	}
	return out
}
