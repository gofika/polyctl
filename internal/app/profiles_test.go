package app_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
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
