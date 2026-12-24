package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// NormalizeDomain lowercases and strips a trailing dot.
func NormalizeDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// FQDN turns a relative record name ("www", "@", "") into a FQDN under zone.
// Names that already end with the zone are returned normalized unchanged.
func FQDN(name, zone string) string {
	zone = NormalizeDomain(zone)
	name = NormalizeDomain(name)
	if name == "" || name == "@" || name == zone {
		return zone
	}
	if strings.HasSuffix(name, "."+zone) {
		return name
	}
	return name + "." + zone
}

// RelativeName turns a FQDN into the name relative to zone ("@" for apex).
func RelativeName(fqdn, zone string) string {
	fqdn = NormalizeDomain(fqdn)
	zone = NormalizeDomain(zone)
	if fqdn == zone || fqdn == "" {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

// Candidates returns the domain and each of its parents, longest first,
// excluding the bare TLD: www.a.example.com -> [www.a.example.com a.example.com example.com].
// An internationalized name comes in both its forms (domainForms).
func Candidates(domain string) []string {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ".")
	var out []string
	for i := 0; i < len(parts)-1; i++ {
		out = append(out, domainForms(strings.Join(parts[i:], "."))...)
	}
	return out
}

// TTLLabel renders a record's TTL for human-readable output. Values that a
// platform uses as a marker rather than a number of seconds are shown by
// name, so they cannot be mistaken for a real duration:
//
//   - Cloudflare: 1 means "automatic" and is shown as "auto".
//   - Route 53: alias records carry no TTL of their own (the target's
//     applies) and are shown as "alias".
//   - GoDaddy: 0 is never a real TTL (the minimum is 600). It only appears
//     on a record that polyctl just wrote without --ttl, where GoDaddy
//     applied its own default, and is shown as "default".
//
// Every other value is a TTL in seconds on all supported platforms and is
// shown as the number. Machine-readable output keeps the raw value.
func TTLLabel(p ID, r Record) string {
	switch p {
	case Cloudflare:
		if r.TTL == 1 {
			return "auto"
		}
	case AWS:
		if r.TTL == 0 && extraFlag(r.Extra, "alias") {
			return "alias"
		}
	case GoDaddy:
		if r.TTL == 0 {
			return "default"
		}
	}
	return strconv.Itoa(r.TTL)
}

// extraFlag reads a boolean from Extra, tolerating the string form.
func extraFlag(extra map[string]any, key string) bool {
	switch v := extra[key].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// Nameservers turns the positional <nameserver>... arguments of an
// `ns set` command into a list of normalized host names. Each argument may
// itself be a comma-separated list, so a pasted "ns1.example.com,ns2.example.com"
// works as well as two arguments. An empty entry is an error, and so is an
// empty list.
func Nameservers(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		for _, n := range strings.Split(a, ",") {
			n = NormalizeDomain(n)
			if n == "" {
				return nil, fmt.Errorf("empty nameserver in %q", a)
			}
			if err := checkNameserver(n); err != nil {
				return nil, err
			}
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one nameserver is required")
	}
	return out, nil
}

// checkNameserver refuses what no nameserver is called: an address, a name
// without a dot, characters no host name has.
func checkNameserver(n string) error {
	switch _, err := netip.ParseAddr(n); {
	case err == nil:
		return fmt.Errorf("nameserver %q is an IP address: give its host name, such as ns1.example.net", n)
	case !strings.Contains(n, "."):
		return fmt.Errorf("nameserver %q is not a whole host name, such as ns1.example.net", n)
	}
	if err := checkHostName(domainASCII(n), false); err != nil {
		return fmt.Errorf("nameserver %q is not a host name: %v", n, err)
	}
	return nil
}

// nameserverRange is how many nameservers platform p takes for a domain
// registered there; hi is 0 where polyctl knows no upper limit, both are
// where the platform is left to decide.
func nameserverRange(p ID) (lo, hi int) {
	switch p {
	case GoDaddy:
		return 2, 0
	case Spaceship:
		return 2, 12
	}
	return 0, 0
}

// CheckNameservers refuses (exit code 2) a list of nameservers platform p
// does not take for a domain registered there, before any request. A
// nameserver given twice counts once.
func CheckNameservers(p ID, ns []string) error {
	lo, hi := nameserverRange(p)
	n := len(NormalizeNS(ns))
	if n >= lo && (hi == 0 || n <= hi) {
		return nil
	}
	takes := fmt.Sprintf("at least %d", lo)
	if hi > 0 {
		takes = fmt.Sprintf("%d to %d", lo, hi)
	}
	return invalid("%s takes %s nameservers for a domain, not %d", platformName(p), takes, n)
}
