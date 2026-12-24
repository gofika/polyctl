package app

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// DomainGrid is the list of registered domains, the same at every registrar.
// What a registrar does not say leaves the table; the expiry is a date.
func DomainGrid(domains []platform.Domain) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "STATUS", "EXPIRES", "AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}, Empty: "no domains",
		Optional: []string{"STATUS", "EXPIRES", "AUTORENEW", "LOCKED", "PRIVACY", "NAMESERVERS"}}
	for _, d := range domains {
		g.Rows = append(g.Rows, []string{d.Name, d.Status, dateOf(d.ExpiresAt), output.Str(d.AutoRenew), output.Str(d.Locked), output.Str(d.Privacy), strings.Join(d.Nameservers, ",")})
	}
	return g
}

// DomainKV shows one registered domain, the same at every registrar: what
// all of them say, then what is particular to this one (Extra), by name.
func DomainKV(d *platform.Domain) output.Grid {
	pairs := []string{
		"DOMAIN", d.Name,
		"STATUS", d.Status,
		"EXPIRES", d.ExpiresAt,
		"AUTORENEW", output.Str(d.AutoRenew),
		"LOCKED", output.Str(d.Locked),
		"PRIVACY", output.Str(d.Privacy),
		"NAMESERVERS", strings.Join(d.Nameservers, ", "),
	}
	for _, k := range slices.Sorted(maps.Keys(d.Extra)) {
		if v := output.Str(d.Extra[k]); v != "" {
			pairs = append(pairs, extraLabel(k), v)
		}
	}
	return output.KV(pairs...)
}

// extraLabel is a key of Extra as the label of a line: "CREATED AT" of
// created_at, "RENEWAL PRICE" of renewalPrice.
func extraLabel(key string) string {
	var b strings.Builder
	for i, r := range key {
		switch {
		case r == '_':
			r = ' '
		case i > 0 && unicode.IsUpper(r):
			b.WriteByte(' ')
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

// dateOf is the date of a time written as a registrar writes one, "" for
// none.
func dateOf(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// AutoRenewNote says that the automatic renewal of d is now on or off, and
// what that means for the day it expires.
func AutoRenewNote(d *platform.Domain, on bool, at platform.Target) string {
	day := dateOf(d.ExpiresAt)
	switch {
	case on && day != "":
		return fmt.Sprintf("automatic renewal of %s is on %s: it is renewed before it expires on %s, and the account is charged", d.Name, at.Via(), day)
	case on:
		return fmt.Sprintf("automatic renewal of %s is on %s", d.Name, at.Via())
	case day != "":
		return fmt.Sprintf("automatic renewal of %s is off %s: it expires on %s unless you renew it", d.Name, at.Via(), day)
	}
	return fmt.Sprintf("automatic renewal of %s is off %s: it expires unless you renew it", d.Name, at.Via())
}
