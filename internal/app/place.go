package app

import (
	"fmt"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login whose credentials reach several places of one kind (the projects
// of a Google Cloud account, the accounts of a Cloudflare login, the AWS
// accounts of the shared AWS files) has no default place: a command that
// creates something that has no place yet asks ChoosePlace where it goes,
// the one way every platform does it.

// Place is an account or a project a create may go to.
type Place struct {
	ID string
	// Name is what a person reads ("Acme Ltd", an AWS profile); "" when
	// it is not known.
	Name string
}

// label is the place as a candidate of a message: "Acme Ltd (acc1)", or
// the id alone.
func (p Place) label() string {
	return platform.Owner{ID: p.ID, Name: p.Name}.Full()
}

// option is the place as an option of a pick: its name first, then its id.
func (p Place) option() prompt.Option {
	if p.Name == "" || p.Name == p.ID {
		return prompt.Option{Label: prompt.Cells(p.ID), Value: p.ID}
	}
	return prompt.Option{Label: prompt.Cells(p.Name, p.ID), Value: p.ID}
}

// PlaceChoice is one question of ChoosePlace.
type PlaceChoice struct {
	// Noun names one place: "account", "project".
	Noun string
	// Login names the login: "aws/prod".
	Login string
	// Flag is the flag that names the place for one call, with what it
	// takes: "--account <name|id>".
	Flag string
	// For says what is created, for the question: "the new zone".
	For string
	// Places are the enabled places, in the order a pick shows them.
	Places []Place
	// Empty is the error when there is no place; nil is a usage error
	// naming Flag.
	Empty error
}

// flagName is the flag of c without what it takes: "--account".
func (c PlaceChoice) flagName() string {
	name, _, _ := strings.Cut(c.Flag, " ")
	return name
}

// ChoosePlace tells where a create goes when its command names no place
// (the caller resolves a place the flag names): the only enabled place,
// without a question; on a terminal the one picked from a list of the
// enabled places; in scripts an AmbiguousError (exit code 5) naming the
// candidates and the flag that chooses. --dry-run follows the same rule.
func (rt *Runtime) ChoosePlace(c PlaceChoice) (Place, error) {
	switch len(c.Places) {
	case 0:
		if c.Empty != nil {
			return Place{}, c.Empty
		}
		return Place{}, UsageErrf("%s has no enabled %s to create %s in: pass %s", c.Login, c.Noun, c.For, c.Flag)
	case 1:
		return c.Places[0], nil
	}
	cands := make([]string, 0, len(c.Places))
	for _, p := range c.Places {
		cands = append(cands, p.label())
	}
	amb := &AmbiguousError{What: fmt.Sprintf("%s of %s for %s", c.Noun, c.Login, c.For), Candidates: cands, Hint: "pass " + c.Flag + " to choose"}
	if !rt.Interactive() {
		return Place{}, amb
	}
	opts := make([]prompt.Option, 0, len(c.Places))
	for _, p := range c.Places {
		opts = append(opts, p.option())
	}
	title := fmt.Sprintf("%s of %s for %s", strings.ToUpper(c.Noun[:1])+c.Noun[1:], c.Login, c.For)
	id, err := rt.Choose(Choice{Title: title, Options: opts, Arg: c.flagName(), Missing: func() error { return amb }})
	if err != nil {
		return Place{}, err
	}
	for _, p := range c.Places {
		if p.ID == id {
			rt.Infof("note: to skip this question pass %s %s", c.flagName(), p.ID)
			return p, nil
		}
	}
	return Place{}, fmt.Errorf("unexpected choice %q", id)
}
