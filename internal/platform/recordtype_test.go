package platform

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Every known type: valid values and their normal form, and invalid values
// with what the error says.
func TestCheckRecordValues(t *testing.T) {
	hex64 := strings.Repeat("ab", 32)
	valid := []struct{ typ, in, want string }{
		{"A", "203.0.113.10", "203.0.113.10"},
		{"AAAA", "2001:DB8:0:0::10", "2001:db8::10"},
		{"AAAA", "::ffff:192.0.2.1", "::ffff:192.0.2.1"},
		{"AAAA", "::ffff:c000:201", "::ffff:192.0.2.1"},
		{"CNAME", "Target.Example.NET.", "target.example.net"},
		{"CNAME", "_dkim.example.net", "_dkim.example.net"},
		{"CNAME", "bücher.example", "xn--bcher-kva.example"},
		{"CNAME", "_x.bücher.example", "_x.xn--bcher-kva.example"},
		{"CNAME", "s1._domainkey.Bücher.example.", "s1._domainkey.xn--bcher-kva.example"},
		{"ALIAS", "lb.example.net.", "lb.example.net"},
		{"ANAME", "lb.example.net", "lb.example.net"},
		{"NS", "ns1.example.net", "ns1.example.net"},
		{"PTR", "host.example.com.", "host.example.com"},
		{"MX", "mail.example.com", "mail.example.com"},
		{"MX", "10 Mail.Example.com.", "mail.example.com"},
		{"MX", "0 .", "."},
		{"TXT", "v=spf1 include:_spf.example.net ~all", "v=spf1 include:_spf.example.net ~all"},
		{"TXT", `say "hi"`, `say "hi"`},
		{"TXT", `"a b" "c"`, `"a b" "c"`},
		{"TXT", strings.Repeat("x", 600), strings.Repeat("x", 600)},
		{"SPF", `"v=spf1 -all"`, `"v=spf1 -all"`},
		{"SRV", "10 5 5060 SIP.example.com.", "10 5 5060 sip.example.com"},
		{"SRV", "0 0 0 .", "0 0 0 ."},
		{"CAA", "0 issue letsencrypt.org", `0 issue "letsencrypt.org"`},
		{"CAA", `128 ISSUEWILD "ca.example.net; account=1"`, `128 issuewild "ca.example.net; account=1"`},
		{"CAA", "0 issue letsencrypt.org; validationmethods=dns-01", `0 issue "letsencrypt.org; validationmethods=dns-01"`},
		{"CAA", `0 issue ";"`, `0 issue ";"`},
		{"NAPTR", `100 10 "S" "SIP+D2U" "" _sip._udp.example.com.`, `100 10 "S" "SIP+D2U" "" _sip._udp.example.com`},
		{"NAPTR", `100 50 u E2U+sip "!^(\\+44)$!sip:\\1@example.com!" .`, `100 50 "u" "E2U+sip" "!^(\\+44)$!sip:\\1@example.com!" .`},
		{"HTTPS", `1 . alpn="h3,h2"`, `1 . alpn=h3,h2`},
		{"HTTPS", "0 cdn.example.net.", "0 cdn.example.net"},
		{"SVCB", "16 svc.example.net port=8443 ipv4hint=192.0.2.1,192.0.2.2 no-default-alpn alpn=h2 mandatory=alpn,port", "16 svc.example.net port=8443 ipv4hint=192.0.2.1,192.0.2.2 no-default-alpn alpn=h2 mandatory=alpn,port"},
		{"SVCB", "1 . key65000=x", "1 . key65000=x"},
		{"TLSA", "3 1 1 " + strings.ToUpper(hex64), "3 1 1 " + hex64},
		{"TLSA", "3 1 0 ab cd", "3 1 0 abcd"},
		{"SMIMEA", "3 1 1 " + hex64, "3 1 1 " + hex64},
		{"SSHFP", "4 2 " + hex64, "4 2 " + hex64},
		{"SSHFP", "1 1 09F6A01D2175742B257C6B98B7C72C44C4040683", "1 1 09f6a01d2175742b257c6b98b7c72c44c4040683"},
		{"DS", "12345 13 2 " + hex64, "12345 13 2 " + hex64},
		{"DNSKEY", "257 3 13 AbCd EfGh", "257 3 13 AbCdEfGh"},
		{"CERT", "PKIX 0 0 AbCd", "1 0 0 AbCd"},
		{"URI", "10 1 https://www.example.com/", `10 1 "https://www.example.com/"`},
		{"LOC", "52 22 23.000 N 4 53 32.000 E -2.00m", "52 22 23.000 N 4 53 32.000 E -2.00m 1m 10000m 10m"},
		{"LOC", "42 S 71 W 10 2m 1000 5", "42 0 0.000 S 71 0 0.000 W 10.00m 2m 1000m 5m"},
		{"LOC", "90 0 0 S 180 W 0", "90 0 0.000 S 180 0 0.000 W 0.00m 1m 10000m 10m"},
		{"OPENPGPKEY", "mQIN BFit", "mQINBFit"},
		{"IPSECKEY", "10 1 2 192.0.2.38 AQNR", "10 1 2 192.0.2.38 AQNR"},
		{"IPSECKEY", "10 3 2 GW.example.com. AQNR", "10 3 2 gw.example.com AQNR"},
		{"IPSECKEY", "10 0 0 .", "10 0 0 ."},
	}
	for _, c := range valid {
		v, err := CheckRecord(RecordCheck{Type: c.typ, Value: c.in})
		if err != nil || v.Value != c.want {
			t.Errorf("%s %q = %q, %v; want %q", c.typ, c.in, v.Value, err, c.want)
		}
	}
	invalidValues := []struct{ typ, in, want string }{
		{"A", "2001:db8::1", "not an IPv4 address"},
		{"A", "example.com", "not an IPv4 address"},
		{"AAAA", "192.0.2.1", "not an IPv6 address"},
		{"CNAME", "a..example.net", "empty label"},
		{"CNAME", ".", "root"},
		{"CNAME", "a b", "one host name"},
		{"NS", "ns1:example", "not a host name"},
		{"CNAME", "bü!cher.example", "not a host name"},
		{"MX", "70000 mail.example.com", "over 65535"},
		{"MX", "x mail.example.com", "not a number"},
		{"MX", "10 20 mail.example.com", "<priority> <host>"},
		{"TXT", `"unterminated`, "quote is not closed"},
		{"TXT", `"a" b`, "not a list of quoted strings"},
		{"TXT", `"` + strings.Repeat("x", 256) + `"`, "256 bytes long"},
		{"SRV", "5 5060 sip.example.com", "3 fields, not 4"},
		{"SRV", "10 5 70000 sip.example.com", "port 70000 is over 65535"},
		{"SRV", "10 5 5060 sip..example.com", "target"},
		{"CAA", "0 issue", "2 fields"},
		{"CAA", "256 issue x", "over 255"},
		{"CAA", "0 is-sue x", "tag"},
		{"CAA", `0 issue "a" "b"`, "more than one quoted string"},
		{"NAPTR", `100 10 "S" "SIP+D2U" ""`, "5 fields, not 6"},
		{"NAPTR", `100 10 "S" "SIP" "!x!y!" host.example.com`, "exclude each other"},
		{"NAPTR", `100 10 "S+" "SIP" "" host.example.com`, "flags"},
		{"HTTPS", "1", "no target"},
		{"HTTPS", "0 . alpn=h2", "alias mode"},
		{"HTTPS", "1 . alpn", "needs a value"},
		{"HTTPS", "1 . port=x", "not a number"},
		{"HTTPS", "1 . alpn=h2 alpn=h3", "given twice"},
		{"HTTPS", "1 . colour=red", "not a parameter key"},
		{"HTTPS", "1 . no-default-alpn=1", "takes no value"},
		{"HTTPS", "1 . ipv4hint=2001:db8::1", "not an IPv4"},
		{"HTTPS", "1 . mandatory=mandatory", "mandatory"},
		{"HTTPS", "1 . ech=!!", "base64"},
		{"TLSA", "3 1 1 abcd", "4 hex digits, not 64"},
		{"TLSA", "3 1 1 " + strings.Repeat("zz", 32), "not hex"},
		{"TLSA", "256 1 1 " + hex64, "over 255"},
		{"TLSA", "3 1 1", "3 fields, not 4"},
		{"SSHFP", "4 2 abc", "odd number"},
		{"SSHFP", "4 1 " + hex64, "64 hex digits, not 40"},
		{"DS", "70000 13 2 " + hex64, "over 65535"},
		{"DS", "12345 13 2 abcd", "not 64"},
		{"DNSKEY", "257 4 13 AbCd", "always 3"},
		{"DNSKEY", "257 3 13 !!!!", "not base64"},
		{"CERT", "FOO 0 0 AbCd", "not a number"},
		{"URI", "10 1", "2 fields"},
		{"URI", `10 1 "not a uri"`, "not a URI"},
		{"LOC", "91 N 4 E 0", "between 0 and 90"},
		{"LOC", "90 30 0 N 0 E 0m", "the latitude is over 90 degrees"},
		{"LOC", "45 0 0 N 180 30 0 E 0m", "the longitude is over 180 degrees"},
		{"LOC", "45 0 0 N 180 0 0.5 E 0m", "the longitude is over 180 degrees"},
		{"LOC", "52 22 23 X 4 53 32 E 0", "does not end in N or S"},
		{"LOC", "52 N 4 E", "altitude is missing"},
		{"LOC", "52.5 N 4 E 0", "whole number"},
		{"OPENPGPKEY", "!!", "not base64"},
		{"IPSECKEY", "10 1 2 example.com AQNR", "not an IPv4"},
		{"IPSECKEY", "10 4 2 . AQNR", "over 3"},
		{"IPSECKEY", "10 1 2 192.0.2.38", "key is missing"},
	}
	for _, c := range invalidValues {
		_, err := CheckRecord(RecordCheck{Type: c.typ, Value: c.in})
		if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %q = %v, want a usage error with %q", c.typ, c.in, err, c.want)
			continue
		}
		// The error shows a valid value of the type.
		info, _ := RecordType(c.typ)
		if !strings.Contains(err.Error(), "e.g. "+info.Example) {
			t.Errorf("%s %q: %v does not show the example %q", c.typ, c.in, err, info.Example)
		}
		// The example itself is valid.
		if _, err := CheckRecord(RecordCheck{Type: c.typ, Value: info.Example}); err != nil {
			t.Errorf("the example of %s is invalid: %v", c.typ, err)
		}
	}
}

// The types, the platform's list and the priority are checked before the
// value, each with its own exit code.
func TestCheckRecordTypesAndPriority(t *testing.T) {
	ten := 10
	for _, c := range []struct {
		check RecordCheck
		is    error
		want  string
	}{
		{RecordCheck{Type: "XYZ", Value: "x"}, ErrInvalidInput, "unknown record type \"XYZ\" (known types: A AAAA"},
		{RecordCheck{Type: "", Value: "x"}, ErrInvalidInput, "type is empty"},
		{RecordCheck{Type: "SOA", Value: "x"}, ErrInvalidInput, "managed by the platform"},
		{RecordCheck{Type: "FORWARD_URL", Value: "https://example.net"}, ErrInvalidInput, "not a DNS record type"},
		{RecordCheck{Type: "URL", Value: "https://example.net"}, ErrInvalidInput, "redirect rule set"},
		{RecordCheck{Platform: Cloudflare, Types: []string{"A", "TXT"}, Type: "SPF", Value: "x"}, ErrNotSupported, "cf cannot write SPF records (it writes A TXT); write the SPF policy as a TXT record"},
		{RecordCheck{Platform: NameCom, Types: []string{"ANAME"}, Type: "ALIAS", Value: "x.example"}, ErrNotSupported, "name.com calls this type ANAME"},
		{RecordCheck{Platform: GCP, Types: []string{"ALIAS"}, Type: "ANAME", Value: "x.example"}, ErrNotSupported, "gcp calls this type ALIAS"},
		{RecordCheck{Platform: Spaceship, Types: []string{"ALIAS"}, Type: "ANAME", Value: "x.example"}, ErrNotSupported, "spaceship calls this type ALIAS"},
		{RecordCheck{Platform: Cloudflare, Types: []string{"CNAME"}, Type: "ALIAS", Value: "x.example"}, ErrNotSupported, "write a CNAME"},
		{RecordCheck{Platform: AWS, Types: []string{"A"}, Type: "ALIAS", Value: "x.example"}, ErrNotSupported, "alias target"},
		// An unwritable type is reported before its value is looked at.
		{RecordCheck{Platform: GoDaddy, Types: []string{"A"}, Type: "TLSA", Value: "nonsense"}, ErrNotSupported, "godaddy cannot write TLSA"},
		{RecordCheck{Type: "SRV", Value: "5 5060 sip.example.com", Priority: &ten}, ErrInvalidInput, "the priority is the first field of the value, <priority> <weight> <port> <target> (e.g. 10 5 5060 sip.example.com)"},
		{RecordCheck{Type: "HTTPS", Value: "1 .", Priority: &ten}, ErrInvalidInput, "the priority is the first field of the value (0 is alias mode)"},
		{RecordCheck{Type: "URI", Value: `1 "https://x.example/"`, Priority: &ten}, ErrInvalidInput, "first field of the value"},
		{RecordCheck{Type: "NAPTR", Value: `100 10 "S" "SIP" "" x.example`, Priority: &ten}, ErrInvalidInput, "order and preference"},
		{RecordCheck{Type: "TXT", Value: "x", Priority: &ten}, ErrInvalidInput, "applies to MX records only, not to TXT"},
		{RecordCheck{Type: "MX", Value: "20 mail.example.com", Priority: &ten}, ErrInvalidInput, "given twice"},
		{RecordCheck{Type: "MX", Value: "mail.example.com", New: true}, ErrInvalidInput, "needs a priority"},
	} {
		_, err := CheckRecord(c.check)
		if !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v = %v, want %v with %q", c.check, err, c.is, c.want)
		}
	}
	// The MX priority, in the value or apart.
	for _, c := range []RecordCheck{{Type: "mx", Value: "10 mail.example.com", New: true}, {Type: "MX", Value: "mail.example.com", Priority: &ten, New: true}, {Type: "MX", Value: "10 mail.example.com", Priority: &ten}} {
		v, err := CheckRecord(c)
		if err != nil || v.Type != "MX" || v.Value != "mail.example.com" || v.Priority == nil || *v.Priority != 10 || v.ZoneValue() != "10 mail.example.com" {
			t.Errorf("%+v = %+v, %v", c, v, err)
		}
	}
	// An MX without a priority is fine for a record that is not new (an
	// update keeps the priority it has).
	if v, err := CheckRecord(RecordCheck{Type: "MX", Value: "mail.example.com"}); err != nil || v.Priority != nil {
		t.Errorf("MX update = %+v, %v", v, err)
	}
}

// Every known type has a form and an example, and the example passes.
func TestKnownRecordTypes(t *testing.T) {
	for _, typ := range KnownRecordTypes {
		info, ok := RecordType(strings.ToLower(typ))
		if !ok || info.Form == "" || info.Example == "" {
			t.Errorf("%s: %+v", typ, info)
			continue
		}
		if _, err := CheckRecord(RecordCheck{Type: typ, Value: info.Example}); err != nil {
			t.Errorf("example of %s: %v", typ, err)
		}
	}
	if slices.Contains(KnownRecordTypes, "SOA") {
		t.Error("SOA is a known type")
	}
}

func TestRecordFields(t *testing.T) {
	for _, c := range []struct {
		typ, in string
		want    []string
	}{
		{"SRV", "10 5 5060 sip.example.com.", []string{"10", "5", "5060", "sip.example.com"}},
		{"MX", "10 mail.example.com", []string{"10", "mail.example.com"}},
		{"CAA", "0 issue letsencrypt.org", []string{"0", "issue", "letsencrypt.org"}},
		{"NAPTR", `100 10 "S" "SIP+D2U" "" _sip._udp.example.com`, []string{"100", "10", "S", "SIP+D2U", "", "_sip._udp.example.com"}},
		{"URI", `10 1 "https://x.example/"`, []string{"10", "1", "https://x.example/"}},
		{"TXT", `"a" "b"`, []string{"ab"}},
	} {
		got, err := RecordFields(c.typ, c.in)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("RecordFields(%s, %q) = %q, %v", c.typ, c.in, got, err)
		}
	}
	if _, err := RecordFields("SRV", "nope"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("invalid SRV = %v", err)
	}
}

func TestRecordTypesConflict(t *testing.T) {
	for _, c := range []struct {
		p        ID
		a, b     string
		conflict bool
	}{
		{Cloudflare, "CNAME", "A", true},
		{Cloudflare, "CNAME", "TXT", false},
		{Cloudflare, "NS", "TXT", true},
		{Cloudflare, "NS", "DS", false},
		{AWS, "CNAME", "TXT", true},
		{AWS, "TXT", "CNAME", true},
		{AWS, "NS", "TXT", false},
		{Aliyun, "NS", "MX", true},
		{GCP, "ALIAS", "A", true},
		{GCP, "ALIAS", "TXT", false},
		{AWS, "CNAME", "CNAME", false},
		{AWS, "A", "TXT", false},
		{Spaceship, "CNAME", "TXT", true},
		{Spaceship, "NS", "CNAME", true},
		{Spaceship, "NS", "TXT", false},
	} {
		if got := RecordTypesConflict(c.p, false, c.a, c.b); got != c.conflict {
			t.Errorf("%s %s/%s = %v", c.p, c.a, c.b, got)
		}
	}
	// The NS records of the apex are the zone's own: other records sit
	// beside them, but a CNAME does not.
	if RecordTypesConflict(Aliyun, true, "NS", "TXT") || !RecordTypesConflict(Aliyun, true, "NS", "CNAME") || RecordTypesConflict(Cloudflare, true, "TXT", "NS") {
		t.Error("apex NS conflicts")
	}
	// Spaceship takes a CNAME there too, beside the NS records alone.
	for _, pair := range [][2]string{{"CNAME", "NS"}, {"NS", "CNAME"}} {
		if RecordTypesConflict(Spaceship, true, pair[0], pair[1]) {
			t.Errorf("%s beside %s at the apex of a Spaceship zone is a conflict", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{{"CNAME", "TXT"}, {"MX", "CNAME"}} {
		if !RecordTypesConflict(Spaceship, true, pair[0], pair[1]) {
			t.Errorf("%s beside %s at the apex of a Spaceship zone is no conflict", pair[0], pair[1])
		}
	}
	// dns ensure refuses records of its input that cannot share a name.
	if _, err := NormalizeRecordSpecs("example.com", AWS, []RecordSpec{{Name: "www", Type: "CNAME", Value: "a.example.net"}, {Name: "www", Type: "TXT", Value: "x"}}, nil, nil); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "cannot coexist with any other record") {
		t.Errorf("CNAME and TXT on aws = %v", err)
	}
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "www", Type: "CNAME", Value: "a.example.net"}, {Name: "www", Type: "TXT", Value: "x"}}, nil, nil); err != nil {
		t.Errorf("CNAME and TXT on cf = %v", err)
	}
}

// "@" for the zone apex as the target of a record is GoDaddy's form (its
// default `www CNAME @`): GoDaddy, and a check that does not know the
// platform yet, take it; the other platforms are told to write the zone's
// name.
func TestCheckRecordApexTarget(t *testing.T) {
	for _, c := range []struct{ typ, value, want string }{
		{"CNAME", "@", "@"},
		{"NS", "@", "@"},
		{"MX", "10 @", "@"},
		{"SRV", "10 5 5060 @", "10 5 5060 @"},
	} {
		for _, p := range []ID{GoDaddy, ""} {
			v, err := CheckRecord(RecordCheck{Platform: p, Types: KnownRecordTypes, Type: c.typ, Value: c.value})
			if err != nil || v.Value != c.want {
				t.Errorf("%q: %s %q = %q, %v", p, c.typ, c.value, v.Value, err)
			}
		}
		_, err := CheckRecord(RecordCheck{Platform: AWS, Types: KnownRecordTypes, Type: c.typ, Value: c.value})
		if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "write the zone's name") {
			t.Errorf("aws: %s %q = %v", c.typ, c.value, err)
		}
	}
	// "@" is no host in a value of another kind, nor inside a name.
	for _, c := range []struct{ typ, value string }{{"HTTPS", "1 @"}, {"CNAME", "@.example.com"}} {
		if _, err := CheckRecord(RecordCheck{Platform: GoDaddy, Types: KnownRecordTypes, Type: c.typ, Value: c.value}); err == nil {
			t.Errorf("%s %q accepted", c.typ, c.value)
		}
	}
	// dns ensure on GoDaddy takes it too, without the single-label warning.
	var warned []string
	warn := func(f string, a ...any) { warned = append(warned, f) }
	d, err := NormalizeRecordSpecs("example.com", GoDaddy, []RecordSpec{{Name: "www", Type: "CNAME", Value: "@"}}, nil, warn)
	if err != nil || d[0].Value != "@" || len(warned) != 0 {
		t.Errorf("ensure on GoDaddy = %+v, %v, warned %v", d, err, warned)
	}
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "www", Type: "CNAME", Value: "@"}}, nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("ensure on Cloudflare = %v", err)
	}
}

// What Spaceship's API refuses although the value is valid for its type is
// refused before any request, with the rule, and the values beside it pass.
func TestCheckRecordSpaceshipValues(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("a", n) }
	for _, c := range []struct{ typ, value, want string }{
		{"AAAA", "::ffff:192.0.2.1", "no IPv4-mapped address"},
		{"AAAA", "2001:db8::10", ""},
		{"MX", "0 .", "no MX record without a mail host"},
		{"MX", "0 mail.example.com", ""},
		{"SRV", "0 0 443 .", "no SRV record without a target"},
		{"SRV", "0 0 0 sip.example.com", "Spaceship takes an SRV port from 1 to 65535, not 0"},
		{"SRV", "0 0 443 sip.example.com", ""},
		{"CAA", `1 issue "letsencrypt.org"`, "the flags 0 and 128 only"},
		{"CAA", `128 issue "letsencrypt.org"`, ""},
		{"CAA", `0 issuemail "letsencrypt.org"`, "the tags issue, issuewild and iodef only"},
		{"CAA", `0 issuewild ";"`, ""},
		{"CAA", `0 issue ""`, "1 to 256 printable ASCII characters"},
		{"CAA", `0 iodef "mailto:` + hex(249) + `"`, ""},
		{"CAA", `0 iodef "mailto:` + hex(250) + `"`, "1 to 256 printable ASCII characters"},
		{"TLSA", "3 1 0 " + hex(62), "at least 64 hex digits"},
		{"TLSA", "3 1 0 " + hex(64), ""},
		{"TLSA", "3 1 1 " + hex(64), ""},
		{"TXT", `" "`, "no TXT record without text"},
		{"TXT", `" a"`, ""},
	} {
		_, err := CheckRecord(RecordCheck{Platform: Spaceship, Types: KnownRecordTypes, Type: c.typ, Value: c.value})
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s %q on spaceship = %v, want %q", c.typ, c.value, err, c.want)
		}
		// The rules are Spaceship's own.
		if _, err := CheckRecord(RecordCheck{Platform: Cloudflare, Types: KnownRecordTypes, Type: c.typ, Value: c.value}); err != nil {
			t.Errorf("%s %q on cf = %v", c.typ, c.value, err)
		}
	}
}

// Spaceship keeps the first two labels of an SRV and a TLSA record in fields
// of their own, and has its own rules at the zone apex.
func TestCheckRecordNameSpaceship(t *testing.T) {
	for _, c := range []struct{ name, typ, want string }{
		{"_sip._tcp.example.com", "SRV", ""},
		{"_sip._tcp.voice.example.com", "SRV", ""},
		{"sip.example.com", "SRV", "an SRV record on Spaceship needs a name of the form _service._proto[.owner]"},
		{"_sip.example.com", "SRV", "needs a name of the form _service._proto[.owner]"},
		{"_443._tcp.www.example.com", "TLSA", ""},
		{"*._tcp.example.com", "TLSA", ""},
		{"_https._tcp.example.com", "TLSA", "a TLSA record on Spaceship needs a name of the form _port._proto[.owner]"},
		{"_443.example.com", "TLSA", "needs a name of the form _port._proto[.owner]"},
		{"example.com", "CNAME", ""},
		{"example.com", "ALIAS", "write a CNAME"},
		{"www.example.com", "ALIAS", ""},
		{"example.com", "NS", "`polyctl domain ns set`"},
		{"sub.example.com", "NS", ""},
		{"example.com", "TXT", ""},
	} {
		err := CheckRecordName(Spaceship, "example.com", c.name, c.typ)
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s %s on spaceship = %v, want %q", c.name, c.typ, err, c.want)
		}
	}
	// GoDaddy does so for SRV records alone.
	if err := CheckRecordName(GoDaddy, "example.com", "sip.example.com", "SRV"); err == nil || !strings.Contains(err.Error(), "an SRV record on GoDaddy needs a name of the form") {
		t.Errorf("SRV on godaddy = %v", err)
	}
	if err := CheckRecordName(GoDaddy, "example.com", "www.example.com", "TLSA"); err != nil {
		t.Errorf("TLSA on godaddy = %v", err)
	}
}

func TestIsPortLabel(t *testing.T) {
	for s, want := range map[string]bool{
		"*": true, "_1": true, "_443": true, "_65535": true,
		"": false, "_": false, "443": false, "_0": false, "_0443": false, "_65536": false, "_https": false, "_-1": false, "_+1": false, "**": false,
	} {
		if got := IsPortLabel(s); got != want {
			t.Errorf("IsPortLabel(%q) = %v", s, got)
		}
	}
}

// A TTL outside the range of the platform is refused; 0 is its default, and
// a platform without a range known here decides itself.
func TestCheckTTL(t *testing.T) {
	for _, c := range []struct {
		p   ID
		ttl int
		ok  bool
	}{
		{Spaceship, 0, true}, {Spaceship, 59, false}, {Spaceship, 60, true}, {Spaceship, 3600, true}, {Spaceship, 3601, false}, {Spaceship, -1, false},
		{GoDaddy, 599, false}, {GoDaddy, 600, true}, {GoDaddy, 604800, true}, {GoDaddy, 0, true},
		{NameCom, 299, false}, {NameCom, 300, true}, {NameCom, 86400, true},
		{Cloudflare, 1, true}, {Cloudflare, 2, false}, {Cloudflare, 30, true}, {Cloudflare, 86400, true}, {Cloudflare, 86401, false},
		{Aliyun, 1, true}, {Aliyun, 600, true}, {Aliyun, 86401, false}, {Aliyun, -1, false},
		{AWS, 86400, true}, {GCP, 5, true}, {"", 86400, true},
	} {
		err := CheckTTL(c.p, c.ttl)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("CheckTTL(%q, %d) = %v", c.p, c.ttl, err)
		}
	}
	for p, want := range map[ID]string{
		Spaceship:  "ttl 7 cannot be set on spaceship, which takes 60 to 3600 seconds",
		GoDaddy:    "ttl 7 cannot be set on godaddy, which takes 600 seconds or more",
		Cloudflare: "ttl 7 cannot be set on cf, which takes 30 to 86400 seconds, or 1 for the automatic TTL",
	} {
		if err := CheckTTL(p, 7); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("CheckTTL(%s, 7) = %v", p, err)
		}
	}
}

func TestTypeArticle(t *testing.T) {
	for typ, want := range map[string]string{
		"A": "an", "AAAA": "an", "ALIAS": "an", "MX": "an", "NS": "an", "SRV": "an", "HTTPS": "an", "IPSECKEY": "an", "OPENPGPKEY": "an",
		"CNAME": "a", "TXT": "a", "CAA": "a", "DS": "a", "PTR": "a", "TLSA": "a", "URI": "a", "LOC": "a", "NAPTR": "a", "": "a",
	} {
		if got := TypeArticle(typ); got != want {
			t.Errorf("TypeArticle(%q) = %q", typ, got)
		}
	}
}
