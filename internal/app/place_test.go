package app_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestChoosePlace(t *testing.T) {
	two := []app.Place{{ID: "acc1", Name: "Acme"}, {ID: "acc2"}}
	choice := func(places []app.Place) app.PlaceChoice {
		return app.PlaceChoice{Noun: "account", Login: "cloudflare/p", Flag: "--account <name|id>", For: "the new zone", Places: places}
	}

	// One enabled place is used without a question, on a terminal too.
	rt, p := interactiveRT(t)
	if got, err := rt.ChoosePlace(choice(two[:1])); err != nil || got.ID != "acc1" {
		t.Errorf("one place = %+v, %v", got, err)
	}
	p.Done()

	// Several on a terminal: a list, the name first.
	var errb bytes.Buffer
	t.Setenv(app.EnvNonInteractive, "")
	rt = app.New(app.Flags{}, strings.NewReader(""), &bytes.Buffer{}, &errb)
	p = prompttest.New(t, "acc2")
	rt.Picker = p
	got, err := rt.ChoosePlace(choice(two))
	if err != nil || got.ID != "acc2" {
		t.Fatalf("pick = %+v, %v", got, err)
	}
	a := p.Find("Account of cloudflare/p for the new zone")
	if a == nil || prompttest.Values(a.Options) != "acc1 acc2" || a.Options[0].Label != "Acme  acc1" {
		t.Errorf("asked %+v", a)
	}
	if !strings.Contains(errb.String(), "pass --account acc2") {
		t.Errorf("note = %q", errb.String())
	}

	// None is a usage error naming the flag, unless the caller says more.
	if _, err := rt.ChoosePlace(choice(nil)); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--account <name|id>") {
		t.Errorf("no place = %v", err)
	}

	// Several in scripts: exit code 5, with the candidates and the flag.
	t.Setenv(app.EnvNonInteractive, "1")
	rt = app.New(app.Flags{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	_, err = rt.ChoosePlace(choice(two))
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || !strings.Contains(err.Error(), "Acme (acc1)") || !strings.Contains(err.Error(), "--account <name|id>") {
		t.Errorf("non-interactive = %v", err)
	}
}
