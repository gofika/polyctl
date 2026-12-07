package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// Lists cover every profile with an account on the platform, or the one of
// --profile.
func TestListProfilesAndEachProfile(t *testing.T) {
	h := newHarness(t, app.Flags{}, nil)
	if got, err := h.rt.ListProfiles(platform.NameCom); err != nil || !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("ListProfiles = %v, %v", got, err)
	}
	var seen []string
	err := h.rt.EachProfile(platform.NameCom, func(p string) error {
		// ProfileFor answers with the profile of the round, without asking.
		got, err := h.rt.ProfileFor(platform.NameCom)
		if err != nil || got != p {
			t.Errorf("ProfileFor in the round of %s = %q, %v", p, got, err)
		}
		seen = append(seen, p)
		return nil
	})
	if err != nil || !slices.Equal(seen, []string{"a", "b"}) {
		t.Errorf("EachProfile = %v, %v", seen, err)
	}
	// After the loop nothing is settled: two profiles are ambiguous again.
	var amb *app.AmbiguousError
	if _, err := h.rt.ProfileFor(platform.NameCom); !errors.As(err, &amb) {
		t.Errorf("ProfileFor after EachProfile = %v, want ambiguous", err)
	}
	if _, err := h.rt.ListProfiles(platform.Cloudflare); !errors.Is(err, platform.ErrUnauthorized) {
		t.Errorf("ListProfiles without an account = %v", err)
	}
	h.rt.Flags.Profile = "b"
	if got, err := h.rt.ListProfiles(platform.NameCom); err != nil || !slices.Equal(got, []string{"b"}) {
		t.Errorf("ListProfiles --profile b = %v, %v", got, err)
	}
	if _, err := h.rt.ListProfiles(platform.GoDaddy); !errors.Is(err, platform.ErrUnauthorized) {
		t.Errorf("ListProfiles --profile without the platform = %v", err)
	}
}

// A lookup goes to the profile whose inventory holds what it names; several
// holders are ambiguous, none leaves the choice to ProfileFor.
func TestProfileHolding(t *testing.T) {
	h := newHarness(t, app.Flags{}, nil)
	clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z1", Name: "example.com"}, {ID: "z3", Name: "both.org"}}
	clientFor("b", platform.NameCom).zones = []platform.Zone{{ID: "z2", Name: "example.net"}, {ID: "z4", Name: "both.org"}}

	if got, err := h.rt.ProfileHolding(ctx, platform.NameCom, "Example.NET.", platform.ResZone); err != nil || got != "b" {
		t.Fatalf("ProfileHolding example.net = %q, %v", got, err)
	}
	// Settled for the run.
	if got, err := h.rt.ProfileFor(platform.NameCom); err != nil || got != "b" {
		t.Errorf("ProfileFor after ProfileHolding = %q, %v", got, err)
	}

	h2 := newHarness(t, app.Flags{}, nil)
	clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z1", Name: "example.com"}, {ID: "z3", Name: "both.org"}}
	clientFor("b", platform.NameCom).zones = []platform.Zone{{ID: "z4", Name: "both.org"}}
	if got, err := h2.rt.ProfileHolding(ctx, platform.NameCom, "z1", platform.ResZone); err != nil || got != "a" {
		t.Errorf("ProfileHolding by id = %q, %v", got, err)
	}
	h3 := newHarness(t, app.Flags{}, nil)
	clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z3", Name: "both.org"}}
	clientFor("b", platform.NameCom).zones = []platform.Zone{{ID: "z4", Name: "both.org"}}
	var amb *app.AmbiguousError
	_, err := h3.rt.ProfileHolding(ctx, platform.NameCom, "both.org", platform.ResZone)
	if !errors.As(err, &amb) || !slices.Equal(amb.Candidates, []string{"a", "b"}) || !strings.Contains(err.Error(), "both.org") {
		t.Errorf("two holders = %v", err)
	}
	if _, err := h3.rt.ProfileHolding(ctx, platform.NameCom, "new.org", platform.ResZone); !errors.As(err, &amb) || !strings.Contains(err.Error(), "profile for namecom") {
		t.Errorf("no holder = %v, want ProfileFor's question", err)
	}
	// --profile and a sole profile read nothing.
	h4 := newHarness(t, app.Flags{Profile: "a"}, nil)
	if got, err := h4.rt.ProfileHolding(ctx, platform.NameCom, "anything.org", platform.ResZone); err != nil || got != "a" || clientFor("a", platform.NameCom).count("Sync") != 0 {
		t.Errorf("--profile = %q, %v", got, err)
	}
	if got, err := h4.rt.ProfileHolding(ctx, platform.GoDaddy, "anything.org", platform.ResZone); err == nil {
		t.Errorf("--profile without the platform = %q", got)
	}
	h5 := newHarness(t, app.Flags{}, nil)
	if got, err := h5.rt.ProfileHolding(ctx, platform.GoDaddy, "anything.org", platform.ResZone); err != nil || got != "c" || clientFor("c", platform.GoDaddy).count("Sync") != 0 {
		t.Errorf("sole profile = %q, %v", got, err)
	}
}

// A list runs once per profile: tables one after another, json one array
// that names the profile of each result; a profile that fails is a warning
// while another answers.
func TestEachProfileList(t *testing.T) {
	list := func(h *harness, fail string) func() error {
		return func() error {
			p, err := h.rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			if p == fail {
				return errors.New("boom")
			}
			return h.rt.RenderTitled("1 thing via namecom/"+p, []string{"x-" + p}, func() output.Grid {
				return output.Grid{Headers: []string{"NAME"}, Rows: [][]string{{"x-" + p}}}
			})
		}
	}
	h := newHarness(t, app.Flags{Output: "json"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil {
		t.Fatal(err)
	}
	var got []struct {
		Profile string   `json:"profile"`
		Result  []string `json:"result"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &got); err != nil || len(got) != 2 || got[0].Profile != "a" || got[1].Result[0] != "x-b" {
		t.Errorf("json = %s (%v)", h.stdout, err)
	}

	h = newHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "a")); err != nil {
		t.Fatal(err)
	}
	if out, errOut := h.stdout.String(), h.stderr.String(); strings.Contains(out, "x-a") || !strings.Contains(out, "x-b") ||
		!strings.Contains(errOut, "warning: namecom/a: boom") || !strings.Contains(errOut, "via namecom/b") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
	}
	h = newHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, func() error { return errors.New("down") }); err == nil {
		t.Error("no profile answered, want the error")
	}
	// Leaving a question or cancelling ends the list after an answer too.
	for _, stop := range []error{prompt.ErrAborted, context.Canceled, context.DeadlineExceeded} {
		h = newHarness(t, app.Flags{Output: "table"}, nil)
		rounds := 0
		err := h.rt.EachProfileList(platform.NameCom, func() error {
			if rounds++; rounds == 1 {
				return list(h, "")()
			}
			return fmt.Errorf("round %d: %w", rounds, stop)
		})
		if !errors.Is(err, stop) || rounds != 2 || strings.Contains(h.stderr.String(), "warning") {
			t.Errorf("%v: err %v after %d rounds; stderr:\n%s", stop, err, rounds, h.stderr)
		}
	}
	// One profile: the list as it always was.
	h = newHarness(t, app.Flags{Output: "json", Profile: "b"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil || strings.TrimSpace(h.stdout.String()) != "[\n  \"x-b\"\n]" {
		t.Errorf("--profile b: %v\n%s", err, h.stdout)
	}
}

// A domain given to a domain command settles the profile that holds it; a
// domain picked settles the profile of the row picked, and the same name
// in two profiles is not asked about again.
func TestDomainArgSettlesProfile(t *testing.T) {
	zones := func() {
		clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z1", Name: "only-a.org"}, {ID: "z3", Name: "both.org"}}
		clientFor("b", platform.NameCom).zones = []platform.Zone{{ID: "z4", Name: "both.org"}}
	}
	h := newHarness(t, app.Flags{NonInteractive: true}, nil)
	zones()
	if args, err := h.rt.DomainArg(ctx, []string{"only-a.org"}, platform.NameCom, platform.ResZone, nil); err != nil || args[0] != "only-a.org" {
		t.Fatalf("DomainArg = %v, %v", args, err)
	}
	if got, err := h.rt.ProfileFor(platform.NameCom); err != nil || got != "a" {
		t.Errorf("ProfileFor after a domain of a = %q, %v", got, err)
	}

	h = newHarness(t, app.Flags{}, nil)
	zones()
	p := prompttest.New(t, "both.org\x00namecom/b")
	h.rt.Picker = p
	if args, err := h.rt.DomainArg(ctx, nil, platform.NameCom, platform.ResZone, nil); err != nil || len(args) != 1 || args[0] != "both.org" {
		t.Fatalf("DomainArg picked = %v, %v", args, err)
	}
	if got, err := h.rt.ProfileFor(platform.NameCom); err != nil || got != "b" {
		t.Errorf("ProfileFor after the row of b = %q, %v", got, err)
	}
	if len(p.Asked) != 1 {
		t.Errorf("asked %d questions, want the pick only: %+v", len(p.Asked), p.Asked)
	}
}

// A list that names one account covers the profiles that know it, or every
// profile when none does.
func TestEachProfileListNamedAccount(t *testing.T) {
	for _, tc := range []struct {
		knower string
		want   []string
	}{{"b", []string{"b"}}, {"", []string{"a", "b"}}} {
		h := newHarness(t, app.Flags{Output: "table", Account: "acc"}, nil)
		h.rt.SetPinKnower(platform.NameCom, func(_ context.Context, p string) bool { return p == tc.knower })
		var ran []string
		err := h.rt.EachProfileList(platform.NameCom, func() error {
			p, err := h.rt.ProfileFor(platform.NameCom)
			ran = append(ran, p)
			return err
		})
		if err != nil || !slices.Equal(ran, tc.want) {
			t.Errorf("known to %q: ran %v, %v; want %v", tc.knower, ran, err, tc.want)
		}
	}
}

// A list whose filter names one resource runs once: the resource finds its
// profile; without the filter it covers every profile.
func TestListRunEUnless(t *testing.T) {
	for _, routed := range []bool{true, false} {
		h := newHarness(t, app.Flags{Output: "table"}, nil)
		runs := 0
		run := app.ListRunEUnless(h.rt, platform.NameCom, func() bool { return routed }, func(*cobra.Command, []string) error {
			runs++
			return nil
		})
		if err := run(&cobra.Command{}, nil); err != nil || (routed && runs != 1) || (!routed && runs != 2) {
			t.Errorf("routed %v: %d runs, %v", routed, runs, err)
		}
	}
}
