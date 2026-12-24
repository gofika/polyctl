package app

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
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
		g.Rows = append(g.Rows, []string{d.Name, d.Status, DateOf(d.ExpiresAt), output.Str(d.AutoRenew), output.Str(d.Locked), output.Str(d.Privacy), strings.Join(d.Nameservers, ",")})
	}
	return g
}

// DomainKV shows one registered domain, the same at every registrar: what
// all of them say, then what is particular to this one (Extra), by name.
func DomainKV(d *platform.Domain) output.Grid {
	pairs := []string{
		"DOMAIN", d.Name,
		"STATUS", d.Status,
		"EXPIRES", Expiry(d.ExpiresAt),
		"AUTORENEW", output.Str(d.AutoRenew),
		"LOCKED", output.Str(d.Locked),
		"PRIVACY", output.Str(d.Privacy),
		"NAMESERVERS", strings.Join(d.Nameservers, ", "),
	}
	for _, k := range slices.Sorted(maps.Keys(d.Extra)) {
		if v := output.Str(d.Extra[k]); v != "" {
			pairs = append(pairs, extraLabel(k), readableTime(v))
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

// readableTime is a time written as a registrar writes one
// (2030-01-02T03:04:05Z) as a person reads it, "2030-01-02 03:04 UTC". Any
// other text stays as it is.
func readableTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

// Expiry is readableTime of the day a domain expires, with the days left:
// "2030-01-02 03:04 UTC (in 15 days)". Alibaba Cloud writes the time
// without its zone (2030-01-02 03:04:05): it is counted as UTC and shown as
// it is.
func Expiry(s string) string { return expiry(s, time.Now()) }

func expiry(s string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		if t, err = time.Parse(time.DateTime, s); err != nil {
			return s
		}
	}
	const day = 24 * time.Hour
	left := ""
	switch d := t.Sub(now); {
	case d < 0:
		left = "expired"
	case d < day:
		left = "in less than a day"
	default:
		left = "in " + output.Count(int(d/day), "day", "days")
	}
	return readableTime(s) + " (" + left + ")"
}

// DateOf is the date of a time written as a registrar writes one, "" for
// none.
func DateOf(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// AutoRenewNote says that the automatic renewal of d is now on or off, and
// what that means for the day it expires.
func AutoRenewNote(d *platform.Domain, on bool, at platform.Target) string {
	day := DateOf(d.ExpiresAt)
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
