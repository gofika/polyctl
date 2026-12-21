package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// No profile is the current one. Which profile a platform command works
// with follows one rule, by kind of command:
//
//   - A command that creates something, or that changes the settings of
//     one login, works with one profile: ProfileFor.
//   - A list covers every profile that has an account on the platform:
//     ListProfiles, EachProfile.
//   - A lookup of something that exists goes to the profile that holds it:
//     ProfileHolding when the inventory keeps it, ProfileFinding when it
//     may not (a live lookup in every profile).
//
// --profile always names the one profile, and a platform with an account in
// one profile only never asks.

// ListProfiles returns the profiles a list or a lookup covers on platform
// id: the one of --profile (which must have an account there), else every
// profile that has one, sorted. None is ErrUnauthorized naming the login.
func (rt *Runtime) ListProfiles(id platform.ID) ([]string, error) {
	if rt.Flags.Profile != "" {
		p, err := rt.ProfileFor(id)
		if err != nil {
			return nil, err
		}
		return []string{p}, nil
	}
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	names := cfg.ProfilesFor(id)
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no %s account configured (run `polyctl auth login %s`)", platform.ErrUnauthorized, id, id)
	}
	return names, nil
}

// EachProfile runs fn once for every profile of ListProfiles, in order.
// While fn runs, ProfileFor returns that profile, so that code written for
// one profile serves each of them. The first error stops the loop.
func (rt *Runtime) EachProfile(id platform.ID, fn func(profile string) error) error {
	names, err := rt.ListProfiles(id)
	if err != nil {
		return err
	}
	for _, p := range names {
		if err := rt.withProfile(id, p, func() error { return fn(p) }); err != nil {
			return err
		}
	}
	return nil
}

// withProfile runs fn with profile as the answer of ProfileFor(id).
func (rt *Runtime) withProfile(id platform.ID, profile string, fn func() error) error {
	if rt.chosenProfile == nil {
		rt.chosenProfile = map[platform.ID]string{}
	}
	if rt.inRound == nil {
		rt.inRound = map[platform.ID]int{}
	}
	prev, had := rt.chosenProfile[id]
	rt.chosenProfile[id] = profile
	rt.inRound[id]++
	defer func() {
		rt.inRound[id]--
		if had {
			rt.chosenProfile[id] = prev
		} else {
			delete(rt.chosenProfile, id)
		}
	}()
	return fn()
}

// fixedProfile is the profile that answers any question of profile on
// platform id without a lookup: the one of --profile, the round's while
// EachProfile or a list runs, the only one. ok is false when a lookup
// has to tell.
func (rt *Runtime) fixedProfile(id platform.ID) (profile string, names []string, ok bool, err error) {
	if rt.Flags.Profile != "" {
		p, err := rt.ProfileFor(id)
		return p, nil, true, err
	}
	if rt.inRound[id] > 0 {
		return rt.chosenProfile[id], nil, true, nil
	}
	names, err = rt.ListProfiles(id)
	if err != nil {
		return "", nil, true, err
	}
	if len(names) == 1 {
		return names[0], names, true, nil
	}
	return "", names, false, nil
}

// heldKey is the key of a resource in heldBy.
func heldKey(id platform.ID, ref string) string {
	return string(id) + "\x00" + ref
}

// settleHeld records that profile holds ref and makes it the answer of
// ProfileFor(id) for the rest of the run.
func (rt *Runtime) settleHeld(id platform.ID, ref, profile string) {
	if rt.heldBy == nil {
		rt.heldBy = map[string]string{}
	}
	rt.heldBy[heldKey(id, ref)] = profile
	rt.settleProfile(id, profile)
}

// chooseHolder settles the profile among hits, the profiles that hold ref
// on platform id: one is used without a question, several are a pick on a
// terminal and an AmbiguousError (exit code 5) naming them otherwise.
func (rt *Runtime) chooseHolder(id platform.ID, ref string, hits []string) (string, error) {
	amb := &AmbiguousError{What: fmt.Sprintf("profile of %s on %s", ref, id), Candidates: hits}
	p, err := OneOfBy(rt, amb, hits, func(n string) string { return n }, func(n string) string { return n + "  (" + string(id) + " account)" })
	if err != nil {
		return "", err
	}
	rt.settleHeld(id, ref, p)
	return p, nil
}

// inventoryHolders are the profiles whose local inventory holds ref, a
// name or an id of one of kinds on platform id (sets that are missing or
// expired are synced first, not with --offline).
func (rt *Runtime) inventoryHolders(ctx context.Context, id platform.ID, ref string, kinds []platform.ResourceType) ([]string, error) {
	norm := platform.NormalizeDomain(ref)
	seen := map[string]bool{}
	var hits []string
	for _, kind := range kinds {
		rows, err := rt.resourceRows(ctx, id, kind)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if seen[r.Profile] || !holds(r, ref, norm) {
				continue
			}
			seen[r.Profile] = true
			hits = append(hits, r.Profile)
		}
	}
	return hits, nil
}

// ProfileHolding settles the profile of a command that works on something
// that exists: ref, a name or an id of one of kinds on platform id. With
// --profile, in a round of EachProfile or a list, or with one profile on
// the platform, it is that profile and nothing is read. Otherwise the
// local inventory of every profile says which ones hold ref (sets that
// are missing or expired are synced first, not with --offline): one is
// used without a question; several are a choice, a pick on a terminal and
// an AmbiguousError (exit code 5) naming them otherwise. When none holds
// it, the choice is ProfileFor's among every profile, the one of a
// command that creates ref. The profile settled is the answer for ref for
// the rest of the run, and ProfileFor returns it; another ref is looked up
// on its own.
func (rt *Runtime) ProfileHolding(ctx context.Context, id platform.ID, ref string, kinds ...platform.ResourceType) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return rt.ProfileFor(id)
	}
	p, _, ok, err := rt.fixedProfile(id)
	if ok || err != nil {
		return p, err
	}
	if p, ok := rt.heldBy[heldKey(id, ref)]; ok {
		return p, nil
	}
	hits, err := rt.inventoryHolders(ctx, id, ref, kinds)
	if err != nil {
		return "", err
	}
	if len(hits) == 0 {
		return rt.ProfileFor(id)
	}
	return rt.chooseHolder(id, ref, hits)
}

// ProfileFinding settles the profile of a command that works on something
// that exists and that the inventory may not keep (a firewall rule, a
// listener, a VPC, or a resource the inventory does not know yet): what
// (a kind, "firewall rule") named ref on platform id. With --profile, in a
// round of EachProfile or a list, or with one profile on the platform, it
// is that profile and nothing is read. Otherwise the inventory of kinds
// answers first, as in ProfileHolding; when it holds ref nowhere, find, a
// lookup written for one profile (it reads its profile from ProfileFor and
// reports whether ref exists there, searching every enabled account or
// project of it), runs in every profile. A profile where find is
// ambiguous holds ref. One holder is used, several are a choice as in
// ProfileHolding. A profile whose find fails is a warning; when none holds
// ref, the first such error is returned, since whether ref exists is not
// known, else ErrNotFound (exit code 4). A question left or a cancelled
// command stops the search at once.
func (rt *Runtime) ProfileFinding(ctx context.Context, id platform.ID, what, ref string, find func(ctx context.Context) (bool, error), kinds ...platform.ResourceType) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return rt.ProfileFor(id)
	}
	p, names, ok, err := rt.fixedProfile(id)
	if ok || err != nil {
		return p, err
	}
	if p, ok := rt.heldBy[heldKey(id, ref)]; ok {
		return p, nil
	}
	hits, err := rt.inventoryHolders(ctx, id, ref, kinds)
	if err != nil {
		return "", err
	}
	if len(hits) > 0 {
		return rt.chooseHolder(id, ref, hits)
	}
	var first error
	for _, p := range names {
		var found bool
		err := rt.withProfile(id, p, func() error {
			var err error
			found, err = find(ctx)
			return err
		})
		var amb *AmbiguousError
		switch {
		case err == nil:
		case errors.As(err, &amb):
			found = true
		case stopsList(err):
			return "", err
		case errors.Is(err, platform.ErrNotFound):
		default:
			if first == nil {
				first = fmt.Errorf("%s/%s: %w", id, p, err)
			}
			rt.Infof("warning: %s/%s: %v", id, p, err)
		}
		if found {
			hits = append(hits, p)
		}
	}
	switch {
	case len(hits) > 0:
		return rt.chooseHolder(id, ref, hits)
	case first != nil:
		return "", platform.Unanswered(fmt.Errorf("%w; cannot tell whether %s %q exists", first, what, ref))
	}
	return "", fmt.Errorf("%w: %s %q in the %s profiles %s", platform.ErrNotFound, what, ref, id, strings.Join(names, ", "))
}

// ProfileEnsuring is the profile of an ensure of what named ref: the
// profile that holds it (ProfileFinding), else, for something that exists
// in no profile, ProfileFor's choice, the one of a create.
func (rt *Runtime) ProfileEnsuring(ctx context.Context, id platform.ID, what, ref string, find func(ctx context.Context) (bool, error), kinds ...platform.ResourceType) (string, error) {
	p, err := rt.ProfileFinding(ctx, id, what, ref, find, kinds...)
	if errors.Is(err, platform.ErrNotFound) {
		return rt.ProfileFor(id)
	}
	return p, err
}

// AnyProfile runs fn, a read-only command whose answer belongs to no
// account (a check of whether a domain can be registered), with one
// profile of platform id, which ProfileFor returns while fn runs: the one
// of --profile, of the round running, or the only one; else the profiles
// in order until one is let in. A profile whose credentials are refused
// is a warning and the next one is tried; any other error is fn's answer.
// When every profile is refused, the first refusal is returned.
func (rt *Runtime) AnyProfile(id platform.ID, fn func() error) error {
	_, names, ok, err := rt.fixedProfile(id)
	if err != nil {
		return err
	}
	if ok {
		return fn()
	}
	var first error
	for _, p := range names {
		err := rt.withProfile(id, p, fn)
		if !errors.Is(err, platform.ErrUnauthorized) && !errors.Is(err, platform.ErrForbidden) {
			return err
		}
		if first == nil {
			first = err
		}
		rt.Infof("warning: %s/%s: %v", id, p, err)
	}
	return first
}

// SettleProfile makes profile the answer of ProfileFor(id) for the rest of
// the run: a command that found which profile holds what it names (the
// one resource a routed list works on, ListRunEUnless) uses that profile
// in its later steps and renders its rows under it.
func (rt *Runtime) SettleProfile(id platform.ID, profile string) {
	rt.settleProfile(id, profile)
}

// KeepingProfile runs fn, the lookup of a value of something else (the load
// balancer a new distribution is put in front of, which may be of another
// login), without settling the profile of platform id: ProfileFor answers
// after fn as it did before.
func (rt *Runtime) KeepingProfile(id platform.ID, fn func() error) error {
	prev, had := rt.chosenProfile[id]
	defer func() {
		if had {
			rt.chosenProfile[id] = prev
		} else {
			delete(rt.chosenProfile, id)
		}
	}()
	return fn()
}

// settleProfile makes profile the answer of ProfileFor(id) for the rest of
// the run.
func (rt *Runtime) settleProfile(id platform.ID, profile string) {
	if rt.chosenProfile == nil {
		rt.chosenProfile = map[platform.ID]string{}
	}
	rt.chosenProfile[id] = profile
}

// SettleAccount makes account the account of profile on platform id for
// the rest of the run: a command that settled which account holds what it
// names (or that asked for one) does not ask again in a later step.
func (rt *Runtime) SettleAccount(id platform.ID, profile, account string) {
	if rt.settledAccount == nil {
		rt.settledAccount = map[string]string{}
	}
	rt.settledAccount[string(id)+"/"+profile] = account
}

// SettledAccount is the account SettleAccount settled, "" when none.
func (rt *Runtime) SettledAccount(id platform.ID, profile string) string {
	return rt.settledAccount[string(id)+"/"+profile]
}

// holds reports whether an inventory row is ref: its id, or its name (a
// domain name compared without case and trailing dot).
func holds(r inventory.Resource, ref, norm string) bool {
	if r.ID == ref || r.Name == ref {
		return true
	}
	return r.Name != "" && platform.NormalizeDomain(r.Name) == norm
}

// EachProfileList runs a list command once for every profile of
// ListProfiles; run is the command written for one profile, which reads
// its profile from ProfileFor, and renders its rows with RenderTitled.
// What the rounds render is printed once, at the end, as one result of
// one shape however many profiles are covered (one, with --profile):
// the rows of every profile, in the order of the profiles, each carrying
// its profile. In json and yaml it is one array of rows, each with a
// "profile" field (output.Rows); a result that is an object around its
// rows (output.Listed) gives its rows. A table is one table, with a
// PROFILE column when the rows are of several profiles (output.MergeGrids),
// under the titles of the rounds joined by "; ".
//
// A profile that fails is a warning while another one answers; when none
// answers, the first error is returned, after what was rendered. A call
// that names an account covers the profiles that know it (SetPinKnower). A
// question left (prompt.ErrAborted) or a cancelled command ends the list
// with that error at once, and nothing is printed.
func (rt *Runtime) EachProfileList(id platform.ID, run func() error) error {
	return rt.collectList(id, func() error { return rt.eachListRound(id, run) })
}

// eachListRound runs the rounds of EachProfileList.
func (rt *Runtime) eachListRound(id platform.ID, run func() error) error {
	if rt.Flags.Profile != "" {
		// The command checks --profile as it always did.
		return run()
	}
	names, err := rt.ListProfiles(id)
	if err != nil {
		return err
	}
	names = rt.knowingPin(id, names)
	if len(names) == 1 {
		rt.listing.profile = names[0]
		return rt.withProfile(id, names[0], run)
	}
	var first error
	answered := 0
	for _, p := range names {
		rt.listing.profile = p
		if err := rt.withProfile(id, p, run); err != nil {
			if stopsList(err) {
				return err
			}
			if first == nil {
				first = err
			}
			rt.Infof("warning: %s/%s: %v", id, p, err)
			continue
		}
		answered++
	}
	if answered == 0 {
		return first
	}
	return nil
}

// GoesOnWithout reports whether a lookup over the logins of a platform goes
// on when one of them (or one account of it) cannot be opened or read, err
// saying why: with several logins it does, and that login is a place whose
// lookups fail with err, a warning when it is asked while another one
// answers, and the reason the lookup cannot tell where a thing is when no
// other holds it. With one login, a question left or a cancelled command,
// the lookup ends with err.
func GoesOnWithout(err error, logins int) bool {
	return logins > 1 && !stopsList(err)
}

// stopsList reports whether err ends a list over several profiles at once:
// a question left or the command cancelled. No other profile is asked
// about, and the exit code says so.
func stopsList(err error) bool {
	return errors.Is(err, prompt.ErrAborted) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// collectList runs rounds, a list command on platform id, collecting what
// it renders, and prints it as one result (see EachProfileList). A round
// whose profile was not set beforehand (--profile, or a filter that finds
// its own profile) is of the profile ProfileFor settled.
func (rt *Runtime) collectList(id platform.ID, rounds func() error) error {
	if rt.listing != nil {
		// A list inside a list renders into the outer one.
		return rounds()
	}
	c := &listCollector{id: id}
	rt.listing = c
	err := rounds()
	rt.listing = nil
	if err != nil && stopsList(err) {
		return err
	}
	if rerr := rt.renderList(c); rerr != nil && err == nil {
		err = rerr
	}
	return err
}

// listCollector holds the rounds of a list command (collectList).
type listCollector struct {
	id platform.ID
	// profile is the profile of the round running, "" when ProfileFor
	// says it.
	profile string
	rounds  []listRound
}

// listRound is what one round of a list rendered.
type listRound struct {
	profile string
	title   string
	value   any
	grid    func() output.Grid
}

// add records what a round renders.
func (c *listCollector) add(rt *Runtime, title string, value any, grid func() output.Grid) error {
	p := c.profile
	if p == "" {
		var err error
		if p, err = rt.ProfileFor(c.id); err != nil {
			return err
		}
	}
	c.rounds = append(c.rounds, listRound{profile: p, title: title, value: value, grid: grid})
	return nil
}

// renderList prints the rounds of a list as one result.
func (rt *Runtime) renderList(c *listCollector) error {
	if len(c.rounds) == 0 {
		return nil
	}
	var titles []string
	rows := make(output.Rows, 0, len(c.rounds))
	for _, r := range c.rounds {
		if r.title != "" {
			titles = append(titles, r.title)
		}
		rows = append(rows, output.Part{Fields: []output.Field{{Key: "profile", Value: r.profile}}, Value: r.value})
	}
	return output.Render(rt.Stdout, rt.Stderr, rt.format, strings.Join(titles, "; "), rows, func() output.Grid {
		parts := make([]output.GridPart, 0, len(c.rounds))
		for _, r := range c.rounds {
			var g output.Grid
			if r.grid != nil {
				g = r.grid()
			}
			parts = append(parts, output.GridPart{Value: r.profile, Grid: g})
		}
		return output.MergeGrids(output.HeaderProfile, parts)
	})
}

// SetPinKnower tells the lists of platform id which profiles to cover when
// the call names one account (or project): knows reports, without the
// network, whether a profile knows the one named, true when none is.
func (rt *Runtime) SetPinKnower(id platform.ID, knows func(ctx context.Context, profile string) bool) {
	if rt.pinKnowers == nil {
		rt.pinKnowers = map[platform.ID]func(context.Context, string) bool{}
	}
	rt.pinKnowers[id] = knows
}

// knowingPin narrows the profiles of a list to those that know the account
// the call names (SetPinKnower), so that the others neither look it up nor
// warn that they do not have it. When none knows it, every profile is
// kept: each looks it up as it would alone.
func (rt *Runtime) knowingPin(id platform.ID, names []string) []string {
	knows := rt.pinKnowers[id]
	if knows == nil || len(names) < 2 {
		return names
	}
	var kept []string
	for _, p := range names {
		if knows(context.Background(), p) {
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		return names
	}
	return kept
}

// ListRunE is EachProfileList for the RunE of a cobra list command.
func ListRunE(rt *Runtime, id platform.ID, run func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		return rt.EachProfileList(id, func() error { return run(cmd, args) })
	}
}

// ListRunEUnless is ListRunE for a list with a filter that names one
// resource (--instance, --volume, --lb): while routed reports true, that
// resource finds its own profile and run runs once. run settles that
// profile (SettleProfile) before it renders: the rows carry it, and with
// several profiles and no --profile nothing asks for one.
func ListRunEUnless(rt *Runtime, id platform.ID, routed func() bool, run func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	list := ListRunE(rt, id, run)
	return func(cmd *cobra.Command, args []string) error {
		if routed() {
			// One round, of the profile the resource settles; it prints
			// what the list prints.
			return rt.collectList(id, func() error { return run(cmd, args) })
		}
		return list(cmd, args)
	}
}
