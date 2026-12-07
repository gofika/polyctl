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
//     ProfileHolding, then ProfileFor.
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
	prev, had := rt.chosenProfile[id]
	rt.chosenProfile[id] = profile
	defer func() {
		if had {
			rt.chosenProfile[id] = prev
		} else {
			delete(rt.chosenProfile, id)
		}
	}()
	return fn()
}

// ProfileHolding settles the profile of a command that works on something
// that exists: ref, a name or an id of one of kinds on platform id. With
// --profile, or with one profile on the platform, it is that profile and
// nothing is read. Otherwise the local inventory of every profile says which
// ones hold ref (sets that are missing or expired are synced first, not
// with --offline): one is used without a question; several are a choice, a
// pick on a terminal and an AmbiguousError (exit code 5) naming them
// otherwise. When none holds it, the choice is ProfileFor's among every
// profile. The profile settled holds for the rest of the run: ProfileFor
// returns it.
func (rt *Runtime) ProfileHolding(ctx context.Context, id platform.ID, ref string, kinds ...platform.ResourceType) (string, error) {
	ref = strings.TrimSpace(ref)
	if rt.Flags.Profile != "" || ref == "" {
		return rt.ProfileFor(id)
	}
	if p, ok := rt.chosenProfile[id]; ok {
		return p, nil
	}
	names, err := rt.ListProfiles(id)
	if err != nil {
		return "", err
	}
	if len(names) == 1 {
		return names[0], nil
	}
	norm := platform.NormalizeDomain(ref)
	seen := map[string]bool{}
	var hits []string
	for _, kind := range kinds {
		rows, err := rt.resourceRows(ctx, id, kind)
		if err != nil {
			return "", err
		}
		for _, r := range rows {
			if seen[r.Profile] || !holds(r, ref, norm) {
				continue
			}
			seen[r.Profile] = true
			hits = append(hits, r.Profile)
		}
	}
	if len(hits) == 0 {
		return rt.ProfileFor(id)
	}
	amb := &AmbiguousError{What: fmt.Sprintf("profile of %s on %s", ref, id), Candidates: hits}
	p, err := OneOfBy(rt, amb, hits, func(n string) string { return n }, func(n string) string { return n + "  (" + string(id) + " account)" })
	if err != nil {
		return "", err
	}
	rt.settleProfile(id, p)
	return p, nil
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
// its profile from ProfileFor. With one profile, run is all there is. With
// several, each round prints its table under its own heading, which names
// the profile, and json and yaml print one array of ProfileResult: the
// profile of each round with what it rendered. A profile that fails is a
// warning while another one answers; when none answers, the first error is
// returned. A call that names an account covers the profiles that know
// it (SetPinKnower). A question left (prompt.ErrAborted) or a cancelled command
// ends the list with that error at once.
func (rt *Runtime) EachProfileList(id platform.ID, run func() error) error {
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
		return rt.withProfile(id, names[0], run)
	}
	var values []any
	if rt.collected == nil {
		rt.collected = &values
		defer func() { rt.collected = nil }()
	}
	var first error
	answered := 0
	for _, p := range names {
		if answered > 0 && rt.format != output.JSON && rt.format != output.YAML {
			fmt.Fprintln(rt.Stdout)
		}
		rt.collecting = p
		if err := rt.withProfile(id, p, run); err != nil {
			// Leaving a question or the command ends the list: no other
			// profile is asked about, and the exit code says so.
			if errors.Is(err, prompt.ErrAborted) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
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
	if rt.collected == &values && (rt.format == output.JSON || rt.format == output.YAML) {
		rt.collected = nil
		return output.Render(rt.Stdout, rt.Stderr, rt.format, "", values, nil)
	}
	return nil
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

// ProfileResult is one element of a list over several profiles in json and
// yaml: the profile and what the list printed for it.
type ProfileResult struct {
	Profile string `json:"profile" yaml:"profile"`
	Result  any    `json:"result" yaml:"result"`
}

// ListRunE is EachProfileList for the RunE of a cobra list command.
func ListRunE(rt *Runtime, id platform.ID, run func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		return rt.EachProfileList(id, func() error { return run(cmd, args) })
	}
}

// ListRunEUnless is ListRunE for a list with a filter that names one
// resource (--instance, --volume, --lb): while routed reports true, that
// resource finds its own profile and run runs once.
func ListRunEUnless(rt *Runtime, id platform.ID, routed func() bool, run func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	list := ListRunE(rt, id, run)
	return func(cmd *cobra.Command, args []string) error {
		if routed() {
			return run(cmd, args)
		}
		return list(cmd, args)
	}
}
