package app

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login whose credentials reach several places of one kind (the projects
// of a Google Cloud account, the AWS accounts of the shared AWS files)
// covers every one of them that the user did not disable, and one of them is
// the default: where a create goes when nothing names a place. Only the
// default and the disabled ones are stored, in the metadata of the login.
// The helpers below are the common part of the commands that change them
// (use, enable, disable): a CoverageBook is what a platform tells them.

// CoverageItem is one place a login reaches, as a pick shows it.
type CoverageItem struct {
	ID string
	// Detail is what the pick shows next to the id (a name).
	Detail  string
	Enabled bool
	Default bool
	// Hidden marks a place the credentials do not show any more (one that
	// is disabled, or the default): it cannot become the default here.
	Hidden bool
}

// CoverageBook is what a platform tells the coverage helpers about one
// login.
type CoverageBook interface {
	// Target is the login, for the change report of --dry-run.
	Target() platform.Target
	// Noun names one place: "project", "account".
	Noun() string
	// Label names the login: "gcp/<profile>".
	Label() string
	// KeepOne ends the message that refuses to disable every place: why
	// one is needed and how to drop the login instead.
	KeepOne() string
	// Save stores the default and the disabled places in the metadata of
	// the login.
	Save(ctx context.Context, def string, disabled []string) error
	// Render prints the login as its current command does.
	Render(ctx context.Context) error
	// Resolve turns what --default names (an id, or a name the platform
	// takes for a place) into the id of a place; the error says why it
	// cannot (exit code 2 for what cannot name a place, 4 for a name no
	// place has, 5 for one several have).
	Resolve(ctx context.Context, ref string) (string, error)
	// Option is a place as a pick shows it: detail is what the caller
	// knows of it (CoverageItem.Detail, "" when nothing: the book may look
	// it up), mark its state ("default", "not visible"). PlaceOption is the
	// common form.
	Option(ctx context.Context, id, detail, mark string) prompt.Option
}

// PlaceOption is the option of a place in a pick: its id, then what is
// known of it and its state, as cells.
func PlaceOption(id, detail, mark string) prompt.Option {
	return prompt.Option{Label: prompt.Cells(id, detail, mark), Value: id}
}

// CoverageBookForgetter is a CoverageBook whose places hold inventory rows
// outside of their trees (rows stored before the rows had their place as
// parent): Forget drops those of the places that are disabled now.
type CoverageBookForgetter interface {
	Forget(ctx context.Context, off []string) error
}

// Coverage is what a login covers now: its default and its disabled
// places.
type Coverage struct {
	Default  string
	Disabled []string
}

// CoverageDiff tells the places that def and disabled disable (off) and
// enable again (on) against cur, each sorted.
func CoverageDiff(cur Coverage, def string, disabled []string) (off, on []string) {
	for _, p := range disabled {
		if p != def && !slices.Contains(cur.Disabled, p) && !slices.Contains(off, p) {
			off = append(off, p)
		}
	}
	for _, p := range cur.Disabled {
		if p == def || !slices.Contains(disabled, p) {
			on = append(on, p)
		}
	}
	sort.Strings(off)
	sort.Strings(on)
	return off, on
}

// FinishCoverage is the common end of use, enable and disable: nothing to
// do when def and disabled are what cur holds, the change report with
// --dry-run (nothing is saved, purged or made due), and otherwise the new
// default and disabled places are saved (SaveCoverage), what changed is
// told and the login is printed.
func FinishCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, def string, disabled []string) error {
	off, on := CoverageDiff(cur, def, disabled)
	if len(off)+len(on) == 0 && def == cur.Default {
		return NothingToDof("the enabled %ss and the default %s of %s are unchanged", b.Noun(), b.Noun(), b.Label())
	}
	var changes []platform.Change
	for _, p := range off {
		changes = append(changes, ResourceChange(b.Noun(), p, platform.Updated, "disabled"))
	}
	for _, p := range on {
		changes = append(changes, ResourceChange(b.Noun(), p, platform.Updated, "enabled"))
	}
	if def != cur.Default {
		changes = append(changes, ResourceChange(b.Noun(), def, platform.Updated, "default"))
	}
	if done, err := rt.WouldWrite(b.Target(), changes...); done || err != nil {
		return err
	}
	if err := SaveCoverage(ctx, rt, b, cur, def, disabled); err != nil {
		return err
	}
	if len(off) > 0 {
		rt.Infof("disabled %s for %s", strings.Join(off, ", "), b.Label())
	}
	if i := slices.Index(on, def); i >= 0 {
		rt.Infof("%s %s was disabled and is enabled again", b.Noun(), def)
		on = slices.Delete(slices.Clone(on), i, i+1)
	}
	if len(on) > 0 {
		rt.Infof("enabled %s for %s", strings.Join(on, ", "), b.Label())
	}
	if def != cur.Default {
		rt.Infof("%s %s is now the default %s of %s", b.Noun(), def, b.Noun(), b.Label())
	}
	return b.Render(ctx)
}

// CoverageReacher is a CoverageBook that tells whether its credentials
// reach a place, which the syncs then cover whether it is the default or
// not.
type CoverageReacher interface {
	Reaches(id string) bool
}

// UseCoverage is the end of use: def becomes the default, and is enabled
// again when it was disabled (FinishCoverage).
func UseCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, def string) error {
	disabled := slices.DeleteFunc(slices.Clone(cur.Disabled), func(p string) bool { return p == def })
	return FinishCoverage(ctx, rt, b, cur, def, disabled)
}

// SaveCoverage stores a new default and new disabled places for a login
// (CoverageBook.Save). What the inventory cached of the places that are
// disabled now is dropped (instance secrets stay). The cached sets of the
// login are made due when a place was enabled again or the default
// changed, so that the next read syncs what was added; a place that was
// only disabled leaves them as they are, its rows being gone, and so does
// a new default that a CoverageReacher reaches, which was covered already.
func SaveCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, def string, disabled []string) error {
	if err := b.Save(ctx, def, disabled); err != nil {
		return err
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	t := b.Target()
	off, on := CoverageDiff(cur, def, disabled)
	for _, p := range off {
		if err := db.PurgeTree(ctx, t.Platform, t.Profile, p); err != nil {
			return err
		}
	}
	if f, ok := b.(CoverageBookForgetter); ok && len(off) > 0 {
		if err := f.Forget(ctx, off); err != nil {
			return err
		}
	}
	reached := false
	if r, ok := b.(CoverageReacher); ok {
		reached = r.Reaches(def)
	}
	if len(on) == 0 && (def == cur.Default || reached) {
		return nil
	}
	return db.Expire(ctx, t.Platform, t.Profile)
}

// Listed is " (a, b)" for the names of a message, "" when there are
// none: with --offline, or with credentials that cannot list, the ones
// that stay enabled are not known.
func Listed(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return " (" + strings.Join(names, ", ") + ")"
}

// NewCoverageDefault tells the default of a login whose disabled places
// become disabled: the one it has, unless that is among them or --default
// (newDefault, any name b.Resolve takes) names another. rest are the places
// that stay enabled as far as the credentials tell, and complete says they
// tell all of them (not with --offline, nor with credentials that cannot
// list their places). A default that is disabled is replaced by --default,
// by the only place left or by the answer on a terminal, and is a usage
// error otherwise, as is disabling every place.
func NewCoverageDefault(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, disabled, rest []string, complete bool, newDefault string) (string, error) {
	def := cur.Default
	noun := b.Noun()
	newDefault = strings.TrimSpace(newDefault)
	gone := def != "" && slices.Contains(disabled, def)
	needDefault := func() error {
		if len(rest) == 0 {
			return UsageErrf("%s is the default %s of %s: pass --default <id> to name the one that replaces it", cur.Default, noun, b.Label())
		}
		return UsageErrf("%s is the default %s of %s: pass --default <id> to name the one that replaces it (one of: %s)", cur.Default, noun, b.Label(), strings.Join(rest, ", "))
	}
	switch {
	case complete && len(rest) == 0 && (gone || def == ""):
		return "", UsageErrf("this would disable every %s of %s; %s", noun, b.Label(), b.KeepOne())
	case newDefault != "":
		id, err := b.Resolve(ctx, newDefault)
		if err != nil {
			return "", err
		}
		// A list that is not complete does not tell every enabled place:
		// any place that is not disabled is taken then.
		if slices.Contains(disabled, id) || (complete && !slices.Contains(rest, id)) {
			return "", UsageErrf("--default %s: not one of the %ss that stay enabled%s", newDefault, noun, Listed(rest))
		}
		return id, nil
	case gone && len(rest) == 0:
		return "", needDefault()
	case gone && len(rest) == 1 && complete && rt.Interactive():
		return rest[0], nil
	case gone:
		var opts []prompt.Option
		for _, p := range rest {
			opts = append(opts, b.Option(ctx, p, "", ""))
		}
		return rt.Choose(Choice{Title: "New default " + noun, Options: opts, Arg: "--default", Missing: needDefault})
	}
	return def, nil
}

// PickCoverage is enable without arguments on a terminal: one list of
// every place the credentials reach, and of the disabled ones they do not
// show, in which the enabled ones are ticked. What is ticked at the end is
// enabled and the rest disabled; a default that was unticked is replaced
// as NewCoverageDefault says; complete says that items are every place
// the credentials reach. arg names the argument the non-interactive flow
// takes instead ("<project-id>").
func PickCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, items []CoverageItem, complete bool, newDefault, arg string) error {
	var opts []prompt.Option
	var ticked []string
	for _, r := range items {
		mark := ""
		switch {
		case r.Default:
			mark = "default"
		case r.Hidden:
			mark = "not visible"
		}
		opts = append(opts, b.Option(ctx, r.ID, r.Detail, mark))
		if r.Enabled {
			ticked = append(ticked, r.ID)
		}
	}
	keep, err := rt.ChooseMany(Choice{Title: fmt.Sprintf("Enabled %ss of %s (ticked: synced and searched)", b.Noun(), b.Label()),
		Options: opts, Selected: ticked, Arg: arg, What: b.Noun() + " visible to " + b.Label()})
	if err != nil {
		return err
	}
	// A place the credentials do not show cannot become the default here:
	// ticking it only forgets that it was disabled.
	var disabled, rest []string
	for _, r := range items {
		switch {
		case !slices.Contains(keep, r.ID):
			disabled = append(disabled, r.ID)
		case !r.Hidden || r.Default:
			rest = append(rest, r.ID)
		}
	}
	sort.Strings(disabled)
	sort.Strings(rest)
	def, err := NewCoverageDefault(ctx, rt, b, cur, disabled, rest, complete, newDefault)
	if err != nil {
		return err
	}
	return FinishCoverage(ctx, rt, b, cur, def, disabled)
}
