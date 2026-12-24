package platform

import (
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// DomainArg reads the domain a command was given from the forms people have
// at hand: an address copied from the browser (https://www.example.com:8443/a?b),
// a name written with full-width letters or an ideographic full stop, and an
// internationalized name, which becomes punycode. What is none of them, a zone
// id for example, comes back as it was given: the lookup says what is wrong
// with it.
func DomainArg(s string) string {
	d := strings.TrimSpace(s)
	if _, rest, ok := strings.Cut(d, "://"); ok {
		d = rest
		if i := strings.IndexAny(d, "/?#"); i >= 0 {
			d = d[:i]
		}
		d = d[strings.LastIndexByte(d, '@')+1:]
	} else if i := strings.IndexAny(d, "/?#"); i > 0 && strings.Contains(d[:i], ".") {
		d = d[:i]
	}
	if host, port, ok := strings.Cut(d, ":"); ok && strings.Trim(port, "0123456789") == "" {
		d = host
	}
	for i := 0; i < len(d); i++ {
		if d[i] < 0x80 {
			continue
		}
		a, err := hostIDNA.ToASCII(d)
		if err != nil {
			return s
		}
		return a
	}
	if d == strings.TrimSpace(s) || d == "" {
		return s
	}
	return d
}

// CheckDomain refuses what cannot be a domain of an account: a name without
// a dot, an address, and characters no domain has.
func CheckDomain(s string) error {
	d := NormalizeDomain(s)
	if a, err := netip.ParseAddr(strings.Trim(d, "[]")); err == nil {
		return &domainError{s, "it is an IP address; `polyctl find " + a.String() + "` shows what holds it"}
	}
	if !strings.Contains(d, ".") {
		return &domainError{s, "give the whole name, such as example.com"}
	}
	if err := checkHostName(domainASCII(d), true); err != nil {
		return &domainError{s, err.Error()}
	}
	return nil
}

type domainError struct{ in, why string }

func (e *domainError) Error() string {
	return "invalid domain \"" + e.in + "\": " + e.why
}

// CanonicalDomain is the one form a name is compared in: lower case, without
// a trailing dot, an internationalized name in punycode. The platforms, and
// so the domain index, use both forms (domainForms).
func CanonicalDomain(d string) string { return domainASCII(NormalizeDomain(d)) }

// domainASCII is an internationalized name in punycode, any other name as it
// is.
func domainASCII(d string) string {
	if a, err := idna.ToASCII(d); err == nil {
		return strings.ToLower(a)
	}
	return d
}

// domainForms are the two ways an internationalized name is written, the
// one given first: some platforms name a zone in punycode, some in its own
// letters.
func domainForms(d string) []string {
	a := domainASCII(d)
	if a != d {
		return []string{d, a}
	}
	if strings.Contains(d, "xn--") {
		if u, err := idna.ToUnicode(d); err == nil && u != d {
			return []string{d, u}
		}
	}
	return []string{d}
}
