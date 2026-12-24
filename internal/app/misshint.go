package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// MissHint is what the local index and the configuration know about a
// domain that a lookup of kinds (none: zones and registered domains) did not
// find, as the end of its message ("; ..."): that it is there, in an account
// --profile / --platform left out or as the other kind; else the domain that
// may have been meant; and the accounts nobody looks into because they are
// disabled. "" when there is nothing to say. Nothing is requested.
func (rt *Runtime) MissHint(ctx context.Context, domain string, kinds ...platform.ResourceType) string {
	db, err := rt.DB()
	if err != nil {
		return ""
	}
	entries, err := db.IndexEntries(ctx)
	if err == nil {
		entries, err = rt.ConfiguredEntries(entries)
	}
	if err != nil {
		return ""
	}
	cands := platform.Candidates(domain)
	var held []inventory.IndexEntry
	for _, e := range entries {
		if slices.Contains(cands, e.Domain) {
			held = append(held, e)
		}
	}
	wanted := func(e inventory.IndexEntry) bool { return len(kinds) == 0 || slices.Contains(kinds, e.Type) }
	if i := slices.IndexFunc(held, wanted); i >= 0 {
		return fmt.Sprintf("; it is a %s of %s, which --profile / --platform leave out", held[i].Type, rt.LocateEntry(ctx, held[i]))
	}
	var b strings.Builder
	switch {
	case len(held) > 0 && held[0].Type == platform.ResDomain:
		fmt.Fprintf(&b, "; %s is registered at %s, and its DNS zone is in none of these accounts (`polyctl domain ns get %s` shows who serves it)",
			held[0].Domain, rt.LocateEntry(ctx, held[0]), held[0].Domain)
	case len(held) > 0:
		fmt.Fprintf(&b, "; %s is a DNS zone of %s, and registered in none of these accounts", held[0].Domain, rt.LocateEntry(ctx, held[0]))
	default:
		if near := nearestDomain(domain, entries); near != "" {
			fmt.Fprintf(&b, "; did you mean %s?", near)
		}
	}
	if off := rt.disabledNote(); off != "" {
		b.WriteString("; not looked into: " + off)
	}
	return b.String()
}

// IndexedZone is the DNS zone of the selected accounts that name is in, as
// the local index knows it; "" for none.
func (rt *Runtime) IndexedZone(ctx context.Context, name string) string {
	db, err := rt.DB()
	if err != nil {
		return ""
	}
	cands := platform.Candidates(name)
	if len(cands) == 0 {
		return ""
	}
	entries, err := db.LookupDomain(ctx, cands, platform.ResZone)
	if err == nil {
		entries, err = rt.ConfiguredEntries(entries)
	}
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if rt.Flags.Profile == "" || e.Profile == rt.Flags.Profile {
			return e.Domain
		}
	}
	return ""
}

// disabledNote names the accounts and projects of the selected logins that
// are disabled, "" for none.
func (rt *Runtime) disabledNote() string {
	refs, err := rt.DomainAccounts()
	if err != nil {
		return ""
	}
	cfg, err := rt.Config()
	if err != nil {
		return ""
	}
	var off []string
	for _, ref := range refs {
		a, err := cfg.Account(ref.Profile, ref.Platform)
		if err != nil {
			continue
		}
		for _, k := range []struct{ key, what string }{{MetaDisabledAccounts, "account"}, {metaDisabledProjects, "project"}} {
			if ids := platform.SplitIDs(a.Metadata[k.key]); len(ids) > 0 {
				off = append(off, fmt.Sprintf("the disabled %s %s of %s", k.what, strings.Join(ids, ", "), ref.Label()))
			}
		}
	}
	return strings.Join(off, "; ")
}

// metaDisabledProjects is the metadata key of the disabled projects of a
// Google Cloud login.
const metaDisabledProjects = "disabled_projects"

// nearestDomain is the domain of entries that differs from domain, or from
// one of its parents, by one letter in every five at most and by no more
// than two: what a slip of the fingers makes of it. "" for none; the first
// one in order when several are as near.
func nearestDomain(domain string, entries []inventory.IndexEntry) string {
	best, near := 3, ""
	for _, e := range entries {
		for _, c := range platform.Candidates(domain) {
			if d := editDistance(c, e.Domain); d < best && d*5 <= len(e.Domain) {
				best, near = d, e.Domain
			}
		}
	}
	return near
}

// editDistance counts the letters to insert, delete, replace or swap with
// their neighbour that turn a into b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	rows := make([][]int, len(ra)+1)
	for i := range rows {
		rows[i] = make([]int, len(rb)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			v := min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				v = min(v, rows[i-2][j-2]+1)
			}
			rows[i][j] = v
		}
	}
	return rows[len(ra)][len(rb)]
}
