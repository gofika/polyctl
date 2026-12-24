package platform_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"":                    "",
		"example.com":         "example.com",
		"Example.COM.":        "example.com",
		"  WWW.Example.com. ": "www.example.com",
		".":                   "",
	}
	for in, want := range cases {
		if got := platform.NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFQDN(t *testing.T) {
	cases := []struct{ name, zone, want string }{
		{"www", "example.com", "www.example.com"},
		{"@", "example.com", "example.com"},
		{"", "example.com", "example.com"},
		{"example.com", "example.com", "example.com"},
		{"www.example.com", "example.com", "www.example.com"},
		{"WWW", "Example.COM.", "www.example.com"},
		{"a.b", "example.com", "a.b.example.com"},
		{"www.example.com.", "example.com.", "www.example.com"},
		// A name that merely ends with the zone text but is not under it is
		// treated as relative.
		{"notexample.com", "example.com", "notexample.com.example.com"},
	}
	for _, c := range cases {
		if got := platform.FQDN(c.name, c.zone); got != c.want {
			t.Errorf("FQDN(%q, %q) = %q, want %q", c.name, c.zone, got, c.want)
		}
	}
}

func TestRelativeName(t *testing.T) {
	cases := []struct{ fqdn, zone, want string }{
		{"www.example.com", "example.com", "www"},
		{"example.com", "example.com", "@"},
		{"", "example.com", "@"},
		{"Example.COM.", "example.com", "@"},
		{"a.b.example.com", "example.com", "a.b"},
		{"other.org", "example.com", "other.org"},
		{"WWW.Example.com.", "EXAMPLE.com", "www"},
	}
	for _, c := range cases {
		if got := platform.RelativeName(c.fqdn, c.zone); got != c.want {
			t.Errorf("RelativeName(%q, %q) = %q, want %q", c.fqdn, c.zone, got, c.want)
		}
	}
}

func TestCandidates(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"www.a.example.com", []string{"www.a.example.com", "a.example.com", "example.com"}},
		{"example.com", []string{"example.com"}},
		{"Example.COM.", []string{"example.com"}},
		{"com", nil},
		{"", nil},
		{"  ", nil},
	}
	for _, c := range cases {
		got := platform.Candidates(c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Candidates(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	ok := map[string]platform.ID{
		"aws": platform.AWS, "amazon": platform.AWS,
		"gcp": platform.GCP, "google": platform.GCP, "gcloud": platform.GCP,
		"aliyun": platform.Aliyun, "alibaba": platform.Aliyun, "alicloud": platform.Aliyun,
		"cloudflare": platform.Cloudflare, "cf": platform.Cloudflare,
		"namecom": platform.NameCom, "name.com": platform.NameCom, "name": platform.NameCom,
		"godaddy": platform.GoDaddy, "gd": platform.GoDaddy,
		"spaceship": platform.Spaceship, "spaceship.com": platform.Spaceship,
	}
	for in, want := range ok {
		got, err := platform.Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "AWS", "azure", "name com"} {
		if got, err := platform.Parse(in); err == nil {
			t.Errorf("Parse(%q) = %q, want error", in, got)
		}
	}
}

func TestParseResourceType(t *testing.T) {
	for _, rt := range []platform.ResourceType{platform.ResDomain, platform.ResZone, platform.ResDNSRecord, platform.ResInstance} {
		got, err := platform.ParseResourceType(string(rt))
		if err != nil || got != rt {
			t.Errorf("ParseResourceType(%q) = %q, %v", rt, got, err)
		}
	}
	for _, in := range []string{"", "Zone", "record", "dns-record", "instances"} {
		if got, err := platform.ParseResourceType(in); err == nil {
			t.Errorf("ParseResourceType(%q) = %q, want error", in, got)
		}
	}
}

func TestAllHaveDisplayOrder(t *testing.T) {
	seen := map[platform.ID]bool{}
	for _, id := range platform.All {
		if seen[id] {
			t.Errorf("platform %q listed twice in All", id)
		}
		seen[id] = true
		if got, err := platform.Parse(string(id)); err != nil || got != id {
			t.Errorf("Parse(%q) = %q, %v for an ID in All", id, got, err)
		}
	}
	// A name that is none of them is answered with every one of them.
	_, err := platform.Parse("azure")
	if want := "(expected one of: " + strings.Join(platform.IDNames(), ", ") + ")"; err == nil || !strings.HasSuffix(err.Error(), want) || len(platform.IDNames()) != len(platform.All) {
		t.Errorf("Parse(azure) = %v, want it to end with %q", err, want)
	}
}

func TestTTLLabel(t *testing.T) {
	alias := map[string]any{"alias": true}
	cases := []struct {
		p    platform.ID
		r    platform.Record
		want string
	}{
		{platform.Cloudflare, platform.Record{TTL: 1}, "auto"},
		{platform.Cloudflare, platform.Record{TTL: 60}, "60"},
		{platform.Cloudflare, platform.Record{TTL: 3600}, "3600"},
		// 1 is only special on Cloudflare.
		{platform.GCP, platform.Record{TTL: 1}, "1"},
		{platform.AWS, platform.Record{TTL: 1}, "1"},
		{platform.AWS, platform.Record{TTL: 0, Extra: alias}, "alias"},
		{platform.AWS, platform.Record{TTL: 0, Extra: map[string]any{"alias": "true"}}, "alias"},
		{platform.AWS, platform.Record{TTL: 300}, "300"},
		{platform.AWS, platform.Record{TTL: 0}, "0"},
		// The alias marker is only meaningful on Route 53.
		{platform.Cloudflare, platform.Record{TTL: 0, Extra: alias}, "0"},
		{platform.Aliyun, platform.Record{TTL: 600}, "600"},
		{platform.NameCom, platform.Record{TTL: 300}, "300"},
		{platform.GoDaddy, platform.Record{TTL: 600}, "600"},
		// GoDaddy never serves 0; it marks "platform default" after a write.
		{platform.GoDaddy, platform.Record{TTL: 0}, "default"},
		{platform.NameCom, platform.Record{TTL: 0}, "0"},
	}
	for _, c := range cases {
		if got := platform.TTLLabel(c.p, c.r); got != c.want {
			t.Errorf("TTLLabel(%s, ttl=%d, extra=%v) = %q, want %q", c.p, c.r.TTL, c.r.Extra, got, c.want)
		}
	}
}

// How many nameservers a domain takes is a rule of its registrar, checked
// before any request; a nameserver given twice counts once.
func TestCheckNameservers(t *testing.T) {
	hosts := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("ns%d.example.net", i+1)
		}
		return out
	}
	for _, c := range []struct {
		p    platform.ID
		ns   []string
		want string
	}{
		{platform.GoDaddy, hosts(1), "GoDaddy takes at least 2 nameservers for a domain, not 1"},
		{platform.GoDaddy, []string{"ns1.example.net", "NS1.Example.net."}, "GoDaddy takes at least 2 nameservers for a domain, not 1"},
		{platform.GoDaddy, hosts(2), ""},
		{platform.GoDaddy, hosts(13), ""},
		{platform.Spaceship, hosts(1), "Spaceship takes 2 to 12 nameservers for a domain, not 1"},
		{platform.Spaceship, hosts(2), ""},
		{platform.Spaceship, hosts(12), ""},
		{platform.Spaceship, hosts(13), "Spaceship takes 2 to 12 nameservers for a domain, not 13"},
		// Elsewhere the platform decides.
		{platform.NameCom, hosts(1), ""},
		{platform.AWS, hosts(13), ""},
		{platform.Aliyun, hosts(1), ""},
	} {
		err := platform.CheckNameservers(c.p, c.ns)
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, platform.ErrInvalidInput) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("CheckNameservers(%s, %v) = %v, want %q", c.p, c.ns, err, c.want)
		}
	}
}

func TestDomainArg(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                           "example.com",
		" Example.com. ":                        " Example.com. ", // for NormalizeDomain
		"https://www.example.com":               "www.example.com",
		"https://www.example.com:8443/a?b=c#d":  "www.example.com",
		"http://alice:pw@example.com/":          "example.com",
		"https://example.com?next=/a":           "example.com",
		"example.com/path":                      "example.com",
		"example.com:443":                       "example.com",
		"ｅｘａｍｐｌｅ．ｃｏｍ":                           "example.com",
		"example。com":                           "example.com",
		"bücher.example":                        "xn--bcher-kva.example",
		"_acme-challenge.bücher.example":        "_acme-challenge.xn--bcher-kva.example",
		"*.example.com":                         "*.example.com",
		"0123456789abcdef0123456789abcdef":      "0123456789abcdef0123456789abcdef",
		"2001:db8::1":                           "2001:db8::1",
		"projects/acme-prod/managedZones/a.com": "projects/acme-prod/managedZones/a.com",
		"":                                      "",
	} {
		if got := platform.DomainArg(in); got != want {
			t.Errorf("DomainArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckDomain(t *testing.T) {
	for _, ok := range []string{"example.com", "Example.COM.", "_dmarc.example.com", "*.example.com", "bücher.example"} {
		if err := platform.CheckDomain(ok); err != nil {
			t.Errorf("CheckDomain(%q) = %v", ok, err)
		}
	}
	for in, want := range map[string]string{
		"":             "give the whole name",
		"example":      "give the whole name",
		"203.0.113.10": "polyctl find 203.0.113.10",
		"2001:db8::1":  "polyctl find 2001:db8::1",
		"a b.com":      "invalid domain",
		"a..com":       "empty label",
	} {
		if err := platform.CheckDomain(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckDomain(%q) = %v, want %q", in, err, want)
		}
	}
}

func TestCandidatesOfAnInternationalizedName(t *testing.T) {
	want := []string{"www.xn--bcher-kva.example", "www.bücher.example", "xn--bcher-kva.example", "bücher.example"}
	if got := platform.Candidates("www.xn--bcher-kva.example"); !reflect.DeepEqual(got, want) {
		t.Errorf("Candidates = %q, want %q", got, want)
	}
}
