package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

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

// Each resource of a run is looked up on its own: a second one held by
// another profile is not sent to the profile the first one settled.
func TestProfileHoldingOfTwoResources(t *testing.T) {
	h := newHarness(t, app.Flags{}, nil)
	clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z1", Name: "a.example"}}
	clientFor("b", platform.NameCom).zones = []platform.Zone{{ID: "z2", Name: "b.example"}}
	if got, err := h.rt.ProfileHolding(ctx, platform.NameCom, "a.example", platform.ResZone); err != nil || got != "a" {
		t.Fatalf("a.example = %q, %v", got, err)
	}
	if got, err := h.rt.ProfileHolding(ctx, platform.NameCom, "b.example", platform.ResZone); err != nil || got != "b" {
		t.Errorf("b.example after a.example = %q, %v", got, err)
	}
	if got, err := h.rt.ProfileHolding(ctx, platform.NameCom, "a.example", platform.ResZone); err != nil || got != "a" {
		t.Errorf("a.example again = %q, %v", got, err)
	}
}

// A lookup of something the inventory may not keep asks every profile
// live when no inventory holds it.
func TestProfileFinding(t *testing.T) {
	h := newHarness(t, app.Flags{}, nil)
	clientFor("a", platform.NameCom).zones = []platform.Zone{{ID: "z1", Name: "a.example"}}
	held := map[string]map[string]bool{"a": {"fw-a": true, "fw-both": true}, "b": {"fw-b": true, "fw-both": true}}
	broken := ""
	var asked []string
	find := func(ref string) func(context.Context) (bool, error) {
		return func(context.Context) (bool, error) {
			p, err := h.rt.ProfileFor(platform.NameCom)
			if err != nil {
				return false, err
			}
			asked = append(asked, p)
			if p == broken {
				return false, errors.New("credentials expired")
			}
			return held[p][ref], nil
		}
	}
	if got, err := h.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "fw-b", find("fw-b")); err != nil || got != "b" || !slices.Equal(asked, []string{"a", "b"}) {
		t.Errorf("fw-b = %q, %v, asked %v", got, err, asked)
	}
	// Settled for the run: not asked again.
	asked = nil
	if got, err := h.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "fw-b", find("fw-b")); err != nil || got != "b" || asked != nil {
		t.Errorf("fw-b again = %q, %v, asked %v", got, err, asked)
	}
	// The inventory answers first.
	if got, err := h.rt.ProfileFinding(ctx, platform.NameCom, "zone", "a.example", find("a.example"), platform.ResZone); err != nil || got != "a" || asked != nil {
		t.Errorf("a.example = %q, %v, asked %v", got, err, asked)
	}
	var amb *app.AmbiguousError
	if _, err := h.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "fw-both", find("fw-both")); !errors.As(err, &amb) || !slices.Equal(amb.Candidates, []string{"a", "b"}) {
		t.Errorf("two holders = %v", err)
	}
	// Nowhere is not found, not a question of profile.
	if _, err := h.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "nope", find("nope")); !errors.Is(err, platform.ErrNotFound) || errors.As(err, &amb) {
		t.Errorf("nowhere = %v, want not found", err)
	}
	// An ensure of something that exists nowhere is ProfileFor's choice.
	h = newHarness(t, app.Flags{}, nil)
	if _, err := h.rt.ProfileEnsuring(ctx, platform.NameCom, "firewall rule", "nope", find("nope")); !errors.As(err, &amb) || !strings.Contains(err.Error(), "profile for namecom") {
		t.Errorf("ensure of something new = %v, want the choice of a profile", err)
	}
	// A profile that cannot be asked: found elsewhere is found, nowhere is
	// that profile's error.
	broken = "b"
	if got, err := h.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "fw-a", find("fw-a")); err != nil || got != "a" {
		t.Errorf("fw-a with b failing = %q, %v", got, err)
	}
	if _, err := h.rt.ProfileEnsuring(ctx, platform.NameCom, "firewall rule", "other", find("other")); err == nil || !strings.Contains(err.Error(), "credentials expired") || errors.As(err, &amb) {
		t.Errorf("ensure with b failing = %v, want b's error", err)
	}
	// One profile, or --profile, asks nothing.
	asked = nil
	h2 := newHarness(t, app.Flags{Profile: "a"}, nil)
	if got, err := h2.rt.ProfileFinding(ctx, platform.NameCom, "firewall rule", "fw-b", find("fw-b")); err != nil || got != "a" || asked != nil {
		t.Errorf("--profile = %q, %v, asked %v", got, err, asked)
	}
}

// A command whose answer belongs to no account runs with one profile, the
// first that is let in, and never asks which.
func TestAnyProfile(t *testing.T) {
	h := newHarness(t, app.Flags{}, nil)
	refused := map[string]bool{"a": true}
	var ran []string
	fn := func() error {
		p, err := h.rt.ProfileFor(platform.NameCom)
		if err != nil {
			return err
		}
		ran = append(ran, p)
		if refused[p] {
			return fmt.Errorf("%w: token revoked", platform.ErrUnauthorized)
		}
		return nil
	}
	if err := h.rt.AnyProfile(platform.NameCom, fn); err != nil || !slices.Equal(ran, []string{"a", "b"}) {
		t.Errorf("AnyProfile = %v, ran %v", err, ran)
	}
	if !strings.Contains(h.stderr.String(), "warning: namecom/a:") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	// Another error is the answer: no other profile is tried.
	ran = nil
	boom := errors.New("bad name")
	if err := h.rt.AnyProfile(platform.NameCom, func() error { ran = append(ran, "x"); return boom }); !errors.Is(err, boom) || len(ran) != 1 {
		t.Errorf("other error = %v, ran %v", err, ran)
	}
	// Every profile refused: the first refusal.
	refused["b"] = true
	ran = nil
	if err := h.rt.AnyProfile(platform.NameCom, fn); !errors.Is(err, platform.ErrUnauthorized) || len(ran) != 2 {
		t.Errorf("all refused = %v, ran %v", err, ran)
	}
}

// A list runs once per profile and prints one result of one shape: in
// json one array of rows, each with its profile, whatever the number of
// profiles; in a table one table, with a PROFILE column when the rows are
// of several. A profile that fails is a warning while another answers.
func TestEachProfileList(t *testing.T) {
	type row struct {
		Name string `json:"name" yaml:"name"`
	}
	list := func(h *harness, fail string) func() error {
		return func() error {
			p, err := h.rt.ProfileFor(platform.NameCom)
			if err != nil {
				return err
			}
			if p == fail {
				return errors.New("boom")
			}
			return h.rt.RenderTitled("1 thing via namecom/"+p, []row{{"x-" + p}}, func() output.Grid {
				return output.Grid{Headers: []string{"NAME"}, Rows: [][]string{{"x-" + p}}}
			})
		}
	}
	type got struct {
		Profile string `json:"profile"`
		Name    string `json:"name"`
	}
	decode := func(h *harness) []got {
		t.Helper()
		var rows []got
		if err := json.Unmarshal(h.stdout.Bytes(), &rows); err != nil {
			t.Fatalf("json = %s (%v)", h.stdout, err)
		}
		return rows
	}
	h := newHarness(t, app.Flags{Output: "json"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil {
		t.Fatal(err)
	}
	if rows := decode(h); !reflect.DeepEqual(rows, []got{{"a", "x-a"}, {"b", "x-b"}}) {
		t.Errorf("json rows = %+v", rows)
	}
	if errOut := h.stderr.String(); errOut != "1 thing via namecom/a; 1 thing via namecom/b\n" {
		t.Errorf("json heading = %q", errOut)
	}

	h = newHarness(t, app.Flags{Output: "yaml"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); out != "- profile: a\n  name: x-a\n- profile: b\n  name: x-b\n" {
		t.Errorf("yaml = %q", out)
	}

	h = newHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); out != "PROFILE  NAME\na        x-a\nb        x-b\n" {
		t.Errorf("table = %q", out)
	}

	h = newHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "a")); err != nil {
		t.Fatal(err)
	}
	if out, errOut := h.stdout.String(), h.stderr.String(); out != "NAME\nx-b\n" ||
		!strings.Contains(errOut, "warning: namecom/a: boom") || !strings.Contains(errOut, "1 thing via namecom/b") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, errOut)
	}
	h = newHarness(t, app.Flags{Output: "table"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, func() error { return errors.New("down") }); err == nil {
		t.Error("no profile answered, want the error")
	}
	// Leaving a question or cancelling ends the list after an answer too,
	// and prints nothing.
	for _, stop := range []error{prompt.ErrAborted, context.Canceled, context.DeadlineExceeded} {
		h = newHarness(t, app.Flags{Output: "table"}, nil)
		rounds := 0
		err := h.rt.EachProfileList(platform.NameCom, func() error {
			if rounds++; rounds == 1 {
				return list(h, "")()
			}
			return fmt.Errorf("round %d: %w", rounds, stop)
		})
		if !errors.Is(err, stop) || rounds != 2 || strings.Contains(h.stderr.String(), "warning") || h.stdout.Len() != 0 {
			t.Errorf("%v: err %v after %d rounds; stdout %q; stderr:\n%s", stop, err, rounds, h.stdout, h.stderr)
		}
	}
	// One profile: the same shape.
	h = newHarness(t, app.Flags{Output: "json", Profile: "b"}, nil)
	if err := h.rt.EachProfileList(platform.NameCom, list(h, "")); err != nil {
		t.Fatal(err)
	}
	if rows := decode(h); !reflect.DeepEqual(rows, []got{{"b", "x-b"}}) {
		t.Errorf("--profile b: %+v", rows)
	}
}

// A result that is an object around its rows (output.Listed) prints its
// rows, each with the profile and the scalar fields of the object.
type listedResult struct {
	Profile string   `json:"profile" yaml:"profile"`
	Cached  bool     `json:"cached" yaml:"cached"`
	Names   []string `json:"names" yaml:"names"`
}

func (r listedResult) ListRows() any {
	rows := make([]map[string]string, 0, len(r.Names))
	for _, n := range r.Names {
		rows = append(rows, map[string]string{"name": n})
	}
	return rows
}

func TestEachProfileListObjectResult(t *testing.T) {
	for _, format := range []string{"json", "yaml"} {
		h := newHarness(t, app.Flags{Output: format}, nil)
		err := h.rt.EachProfileList(platform.NameCom, func() error {
			p, _ := h.rt.ProfileFor(platform.NameCom)
			return h.rt.Render(listedResult{Profile: p, Cached: p == "b", Names: []string{p + "1", p + "2"}}, nil)
		})
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		if format == "json" {
			err = json.Unmarshal(h.stdout.Bytes(), &rows)
		} else {
			err = yaml.Unmarshal(h.stdout.Bytes(), &rows)
		}
		want := []map[string]any{
			{"profile": "a", "cached": false, "name": "a1"}, {"profile": "a", "cached": false, "name": "a2"},
			{"profile": "b", "cached": true, "name": "b1"}, {"profile": "b", "cached": true, "name": "b2"},
		}
		if err != nil || !reflect.DeepEqual(rows, want) {
			t.Errorf("%s: %v\n%s", format, err, h.stdout)
		}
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
	// Routed, the one round prints what the list prints: rows with their
	// profile.
	h := newHarness(t, app.Flags{Output: "json", Profile: "b"}, nil)
	run := app.ListRunEUnless(h.rt, platform.NameCom, func() bool { return true }, func(*cobra.Command, []string) error {
		return h.rt.Render([]map[string]string{{"name": "x"}}, nil)
	})
	if err := run(&cobra.Command{}, nil); err != nil || strings.Join(strings.Fields(h.stdout.String()), "") != `[{"profile":"b","name":"x"}]` {
		t.Errorf("routed json: %v\n%s", err, h.stdout)
	}
	// Without --profile, the profile the resource settles is the rows'
	// profile, not a question or an ambiguity.
	h = newHarness(t, app.Flags{Output: "json"}, nil)
	run = app.ListRunEUnless(h.rt, platform.NameCom, func() bool { return true }, func(*cobra.Command, []string) error {
		h.rt.SettleProfile(platform.NameCom, "b")
		return h.rt.Render([]map[string]string{{"name": "x"}}, nil)
	})
	if err := run(&cobra.Command{}, nil); err != nil || strings.Join(strings.Fields(h.stdout.String()), "") != `[{"profile":"b","name":"x"}]` {
		t.Errorf("routed json without --profile: %v\n%s", err, h.stdout)
	}
}
