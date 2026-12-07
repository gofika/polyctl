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
// covers every one of them that the user did not disable. None of them is
// a default: a create asks where it goes (ChoosePlace). Only the disabled
// ones are stored, in the metadata of the login. The helpers below are the
// common part of the commands that change them (enable, disable): a
// CoverageBook is what a platform tells them.

// CoverageItem is one place a login reaches, as a pick shows it.
type CoverageItem struct {
	ID string
	// Detail is what the pick shows next to the id (a name).
	Detail  string
	Enabled bool
	// Hidden marks a disabled place the credentials do not show any more.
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
	// Save stores the disabled places in the metadata of the login.
	Save(ctx context.Context, disabled []string) error
	// Render prints the login as its current command does.
	Render(ctx context.Context) error
	// Option is a place as a pick shows it: detail is what the caller
	// knows of it (CoverageItem.Detail, "" when nothing: the book may look
	// it up), mark its state ("not visible"). PlaceOption is the common
	// form.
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

// Coverage is what a login covers now: its disabled places.
type Coverage struct {
	Disabled []string
}

// DisabledCell is the cell of the disabled places of a login in the table
// of a "current" command: joined by ", ", or "none".
func DisabledCell(disabled []string) string {
	if len(disabled) == 0 {
		return "none"
	}
	return strings.Join(disabled, ", ")
}

// CoverageDiff tells the places that disabled disables (off) and enables
// again (on) against cur, each sorted.
func CoverageDiff(cur Coverage, disabled []string) (off, on []string) {
	for _, p := range disabled {
		if !slices.Contains(cur.Disabled, p) && !slices.Contains(off, p) {
			off = append(off, p)
		}
	}
	for _, p := range cur.Disabled {
		if !slices.Contains(disabled, p) {
			on = append(on, p)
		}
	}
	sort.Strings(off)
	sort.Strings(on)
	return off, on
}

// FinishCoverage is the common end of enable and disable: nothing to do
// when disabled is what cur holds, the change report with --dry-run
// (nothing is saved, purged or made due), and otherwise the new disabled
// places are saved (SaveCoverage), what changed is told and the login is
// printed.
func FinishCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, disabled []string) error {
	off, on := CoverageDiff(cur, disabled)
	if len(off)+len(on) == 0 {
		return NothingToDof("the enabled %ss of %s are unchanged", b.Noun(), b.Label())
	}
	var changes []platform.Change
	for _, p := range off {
		changes = append(changes, ResourceChange(b.Noun(), p, platform.Updated, "disabled"))
	}
	for _, p := range on {
		changes = append(changes, ResourceChange(b.Noun(), p, platform.Updated, "enabled"))
	}
	if done, err := rt.WouldWrite(b.Target(), changes...); done || err != nil {
		return err
	}
	if err := SaveCoverage(ctx, rt, b, cur, disabled); err != nil {
		return err
	}
	if len(off) > 0 {
		rt.Infof("disabled %s for %s", strings.Join(off, ", "), b.Label())
	}
	if len(on) > 0 {
		rt.Infof("enabled %s for %s", strings.Join(on, ", "), b.Label())
	}
	return b.Render(ctx)
}

// SaveCoverage stores new disabled places for a login (CoverageBook.Save).
// What the inventory cached of the places that are disabled now is dropped
// (instance secrets stay). The cached sets of the login are made due when
// a place was enabled again, so that the next read syncs what was added; a
// place that was only disabled leaves them as they are, its rows being
// gone.
func SaveCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, disabled []string) error {
	if err := b.Save(ctx, disabled); err != nil {
		return err
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	t := b.Target()
	off, on := CoverageDiff(cur, disabled)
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
	if len(on) == 0 {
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

// KeepOneEnabled refuses to disable every place of a login: rest are the
// places that stay enabled as far as the credentials tell, and complete
// says they tell all of them (not with --offline, nor with credentials
// that cannot list their places). It is a usage error (exit code 2).
func KeepOneEnabled(b CoverageBook, rest []string, complete bool) error {
	if complete && len(rest) == 0 {
		return UsageErrf("this would disable every %s of %s; %s", b.Noun(), b.Label(), b.KeepOne())
	}
	return nil
}

// PickCoverage is enable without arguments on a terminal: one list of
// every place the credentials reach, and of the disabled ones they do not
// show, in which the enabled ones are ticked. What is ticked at the end is
// enabled and the rest disabled; complete says that items are every place
// the credentials reach, so that unticking all of them is refused
// (KeepOneEnabled). arg names the argument the non-interactive flow takes
// instead ("<project-id>").
func PickCoverage(ctx context.Context, rt *Runtime, b CoverageBook, cur Coverage, items []CoverageItem, complete bool, arg string) error {
	var opts []prompt.Option
	var ticked []string
	for _, r := range items {
		mark := ""
		if r.Hidden {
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
	// A place the credentials do not show does not count as one that
	// stays enabled: ticking it only forgets that it was disabled.
	var disabled, rest []string
	for _, r := range items {
		switch {
		case !slices.Contains(keep, r.ID):
			disabled = append(disabled, r.ID)
		case !r.Hidden:
			rest = append(rest, r.ID)
		}
	}
	sort.Strings(disabled)
	if err := KeepOneEnabled(b, rest, complete); err != nil {
		return err
	}
	return FinishCoverage(ctx, rt, b, cur, disabled)
}
