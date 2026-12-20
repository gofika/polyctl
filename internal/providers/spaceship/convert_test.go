package spaceship

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

func decode[T any](t *testing.T, s string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return v
}

func TestDomainFromAPI(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name string
		json string
		want platform.Domain
	}{
		{"as the API document has it", `{
			"name": "xn--spceship-9ya.com", "unicodeName": "späceship.com", "isPremium": true, "autoRenew": true,
			"registrationDate": "2024-01-01T00:00:00.000Z", "expirationDate": "2027-01-01T00:00:00.000Z",
			"lifecycleStatus": "registered", "verificationStatus": "success",
			"eppStatuses": ["clientHold", "clientTransferProhibited"], "suspensions": [{"reasonCode": "raaVerification"}, {"reasonCode": "abuse"}],
			"privacyProtection": {"contactForm": true, "level": "high"},
			"nameservers": {"provider": "custom", "hosts": ["NS2.example.net", "ns1.example.net."]},
			"contacts": {"registrant": "1ZdMXpapqp9sle5dl8BlppTJXAzf5"}}`,
			platform.Domain{Name: "xn--spceship-9ya.com", Status: "registered", ExpiresAt: "2027-01-01T00:00:00.000Z", AutoRenew: &yes, Locked: &yes, Privacy: &yes,
				Nameservers: []string{"ns2.example.net", "ns1.example.net"},
				Extra: map[string]any{extraNSProvider: "custom", extraStatuses: []string{"clientHold", "clientTransferProhibited"}, "created_at": "2024-01-01T00:00:00.000Z",
					"verification": "success", "premium": true, "unicode_name": "späceship.com", "suspensions": []string{"raaVerification", "abuse"}}}},
		{"Spaceship's nameservers, without their names", `{
			"name": "example.com", "unicodeName": "example.com", "isPremium": false, "autoRenew": false, "lifecycleStatus": "grace1", "eppStatuses": [], "suspensions": [],
			"privacyProtection": {"contactForm": false, "level": "public"}, "nameservers": {"provider": "basic"}}`,
			platform.Domain{Name: "example.com", Status: "grace1", AutoRenew: &no, Locked: &no, Privacy: &no, Nameservers: basicHosts, Extra: map[string]any{extraNSProvider: "basic"}}},
		// What an answer leaves out is not known, and not false.
		{"a name alone", `{"name": "example.com"}`, platform.Domain{Name: "example.com"}},
	} {
		if got := domainFromAPI(decode[apiDomain](t, tc.json)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

func TestNameserversToAPI(t *testing.T) {
	for _, tc := range []struct {
		ns   []string
		want apiNameservers
	}{
		// Spaceship's own are set by name, in whatever order and case.
		{[]string{"launch2.spaceship.net", "LAUNCH1.spaceship.net."}, apiNameservers{Provider: "basic"}},
		// The order of the others is kept, and a repeated one sent once.
		{[]string{"ns2.example.net.", "NS1.example.net", "ns2.example.net"}, apiNameservers{Provider: "custom", Hosts: []string{"ns2.example.net", "ns1.example.net"}}},
		{[]string{"launch1.spaceship.net", "ns1.example.net"}, apiNameservers{Provider: "custom", Hosts: []string{"launch1.spaceship.net", "ns1.example.net"}}},
	} {
		if got, err := nameserversToAPI(tc.ns); err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: %+v, %v; want %+v", tc.ns, got, err, tc.want)
		}
	}
	for _, ns := range [][]string{nil, {"ns1.example.net"}, {"ns1.example.net", "NS1.example.net."}} {
		if _, err := nameserversToAPI(ns); !errors.Is(err, platform.ErrInvalidInput) {
			t.Errorf("%v: %v", ns, err)
		}
	}
	if b, _ := json.Marshal(apiNameservers{Provider: nsBasic}); string(b) != `{"provider":"basic"}` {
		t.Errorf("Spaceship's nameservers are sent without hosts: %s", b)
	}
}

func TestAsciiName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":   "example.com",
		"bücher.example": "xn--bcher-kva.example",
		"no such name":   "no such name",
	} {
		if got := asciiName(in); got != want {
			t.Errorf("asciiName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPriceFromAPI(t *testing.T) {
	price := func(period, final, regular string) string {
		if period != "" {
			period = `"period":` + period + `,`
		}
		return `{` + period + `"priceInDefaultCurrency":{"finalPrice":{"amount":"` + final + `","currency":"USD"},"regularPrice":{"amount":"` + regular + `","currency":"USD"}}}`
	}
	for _, tc := range []struct {
		json string
		want string
	}{
		{`[` + price(`{"value":1,"unit":"y"}`, "5.98", "10.98") + `]`, "5.98 USD for 1 year (regular 10.98)"},
		{`[` + price(`{"value":1,"unit":"y"}`, "10.98", "10.98") + `]`, "10.98 USD for 1 year"},
		// The shortest period in years, wherever it stands.
		{`[` + price(`{"value":6,"unit":"m"}`, "3.00", "3.00") + `,` + price(`{"value":2,"unit":"y"}`, "20.00", "20.00") + `,` + price(`{"value":1,"unit":"y"}`, "10.00", "10.00") + `]`, "10.00 USD for 1 year"},
		{`[` + price(`{"value":2,"unit":"y"}`, "140.00", "140.00") + `]`, "140.00 USD for 2 years"},
		{`[` + price(`{"value":1,"unit":"m"}`, "3.00", "3.00") + `]`, "3.00 USD for 1 month"},
		{`[` + price("", "80.00", "80.00") + `]`, "80.00 USD"},
		{`[]`, ""},
		{`null`, ""},
	} {
		if got := priceFromAPI(decode[[]apiPeriodPrice](t, tc.json)).String(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.json, got, tc.want)
		}
	}
}

// A domain is a zone while Spaceship serves its DNS.
func TestZoneFromDomain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain platform.Domain
		want   string
	}{
		{"Spaceship's nameservers", platform.Domain{Status: "registered", Nameservers: basicHosts}, registrar.ZoneActive},
		{"its provider alone", platform.Domain{Status: "registered", Extra: map[string]any{extraNSProvider: nsBasic}}, registrar.ZoneActive},
		{"one of them beside another", platform.Domain{Status: "registered", Nameservers: []string{"ns1.example.net", "launch1.spaceship.net"}}, registrar.ZoneActive},
		{"just expired", platform.Domain{Status: "grace1", Nameservers: basicHosts}, registrar.ZoneActive},
		{"other nameservers", platform.Domain{Status: "registered", Nameservers: []string{"ns1.example.net", "ns2.example.net"}}, registrar.ZoneInactive},
		{"nameservers not known", platform.Domain{Status: "registered"}, registrar.ZoneInactive},
		{"not registered yet", platform.Domain{Status: "creating", Nameservers: basicHosts}, registrar.ZoneInactive},
		{"parked", platform.Domain{Status: "grace2", Nameservers: basicHosts}, registrar.ZoneInactive},
		{"to be deleted", platform.Domain{Status: "redemption", Nameservers: basicHosts}, registrar.ZoneInactive},
	} {
		tc.domain.Name = "example.com"
		z := zoneFromDomain(tc.domain)
		if z.Status != tc.want || z.ID != "example.com" || z.Name != "example.com" || !slices.Equal(z.Nameservers, tc.domain.Nameservers) {
			t.Errorf("%s: %+v, want it %s", tc.name, z, tc.want)
		}
	}
}

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// wireForms are records as polyctl has them and the fields Spaceship keeps
// of them, one of every type at least.
var wireForms = []struct {
	name, typ, value string
	priority         int
	item             string
}{
	{"www", "A", "203.0.113.10", -1, `"address":"203.0.113.10","name":"www"`},
	{"@", "AAAA", "2001:db8::10", -1, `"address":"2001:db8::10","name":"@"`},
	{"@", "CNAME", "target.example.net", -1, `"cname":"target.example.net","name":"@"`},
	{"*.dev", "CNAME", "target.example.net", -1, `"cname":"target.example.net","name":"*.dev"`},
	{"shop", "ALIAS", "shops.example.net", -1, `"aliasName":"shops.example.net","name":"shop"`},
	{"@", "MX", "mail.example.com", 10, `"exchange":"mail.example.com","name":"@","preference":10`},
	{"dev", "NS", "ns1.example.net", -1, `"name":"dev","nameserver":"ns1.example.net"`},
	{"@", "TXT", "v=spf1 -all", -1, `"name":"@","value":"v=spf1 -all"`},
	{"quoted", "TXT", `"\"quoted\" text"`, -1, `"name":"quoted","value":"\"quoted\" text"`},
	{"@", "CAA", `0 issue "letsencrypt.org"`, -1, `"flag":0,"name":"@","tag":"issue","value":"letsencrypt.org"`},
	{"_sip._tcp", "SRV", "10 5 5060 sip.example.com", -1, `"name":"@","port":5060,"priority":10,"protocol":"_tcp","service":"_sip","target":"sip.example.com","weight":5`},
	{"_sip._tcp.a.b", "SRV", "10 5 5060 sip.example.com", -1, `"name":"a.b","port":5060,"priority":10,"protocol":"_tcp","service":"_sip","target":"sip.example.com","weight":5`},
	{"4", "PTR", "host.example.com", -1, `"name":"4","pointer":"host.example.com"`},
	{"_443._tcp.www", "TLSA", "3 1 1 " + digest, -1, `"associationData":"` + digest + `","matching":1,"name":"www","port":"_443","protocol":"_tcp","selector":1,"usage":3`},
	{"*._tcp", "TLSA", "3 1 1 " + digest, -1, `"associationData":"` + digest + `","matching":1,"name":"@","port":"*","protocol":"_tcp","selector":1,"usage":3`},
	{"@", "HTTPS", "1 .", -1, `"name":"@","svcParams":"","svcPriority":1,"targetName":"."`},
	{"www", "HTTPS", "1 . alpn=h2,h3 port=8443", -1, `"name":"www","svcParams":"alpn=h2,h3 port=8443","svcPriority":1,"targetName":"."`},
	{"_8443._https.www", "HTTPS", "1 web.example.net alpn=h2", -1, `"name":"www","port":"_8443","scheme":"_https","svcParams":"alpn=h2","svcPriority":1,"targetName":"web.example.net"`},
	// A name whose first labels are no port and scheme is one name.
	{"_8443._tcp.www", "HTTPS", "1 .", -1, `"name":"_8443._tcp.www","svcParams":"","svcPriority":1,"targetName":"."`},
	{"_web._https.www", "HTTPS", "1 .", -1, `"name":"_web._https.www","svcParams":"","svcPriority":1,"targetName":"."`},
	{"_dns.resolver", "SVCB", "1 dns.example.net alpn=dot", -1, `"name":"_dns.resolver","svcParams":"alpn=dot","svcPriority":1,"targetName":"dns.example.net"`},
	{"_853._dns.resolver", "SVCB", "1 dns.example.net alpn=dot", -1, `"name":"resolver","port":"_853","scheme":"_dns","svcParams":"alpn=dot","svcPriority":1,"targetName":"dns.example.net"`},
}

// A record of every type goes to Spaceship in the fields of its API, and
// comes back from them as it was.
func TestRecordsAreConvertedBothWays(t *testing.T) {
	covered := map[string]bool{}
	for _, tc := range wireForms {
		covered[tc.typ] = true
		rec := platform.Record{Name: tc.name, Type: tc.typ, Value: tc.value, TTL: 600}
		if tc.priority >= 0 {
			rec.Priority = &tc.priority
		}
		ar, err := recordToAPI("example.com", rec)
		if err != nil {
			t.Errorf("%s %s: %v", tc.name, tc.typ, err)
			continue
		}
		b, err := json.Marshal(ar)
		want := `{` + tc.item + `,"ttl":600,"type":"` + tc.typ + `"}`
		if err != nil || !equalJSON(t, string(b), want) {
			t.Errorf("%s %s is sent as %s (%v), want %s", tc.name, tc.typ, b, err, want)
		}
		ar.TTL = 0
		if b, _ := json.Marshal(ar); strings.Contains(string(b), "ttl") {
			t.Errorf("a record without a TTL is sent with one: %s", b)
		}

		back := recordFromAPI("example.com", decode[apiRecord](t, `{`+tc.item+`,"ttl":600,"type":"`+tc.typ+`","group":{"type":"custom"}}`))
		if back.Name != platform.FQDN(tc.name, "example.com") || back.Type != tc.typ || back.Value != tc.value || back.TTL != 600 || back.ZoneID != "example.com" || back.Meta != nil {
			t.Errorf("%s %s %s comes back as %+v", tc.name, tc.typ, tc.value, back)
		}
		if (back.Priority != nil) != (tc.priority >= 0) || back.Priority != nil && *back.Priority != tc.priority {
			t.Errorf("%s %s: priority %v, want %d", tc.name, tc.typ, back.Priority, tc.priority)
		}
	}
	for _, typ := range (&provider{}).RecordTypes() {
		if !covered[typ] {
			t.Errorf("no test of type %s", typ)
		}
		if len(typeFields[typ]) == 0 || len(itemFields[typ]) != len(typeFields[typ]) {
			t.Errorf("%s: polyctl knows the fields %v, the API has %v", typ, typeFields[typ], itemFields[typ])
		}
	}
}

func equalJSON(t *testing.T, a, b string) bool {
	t.Helper()
	return reflect.DeepEqual(decode[map[string]any](t, a), decode[map[string]any](t, b))
}

// The API gives some fields in more than one form, and records of types and
// groups polyctl does not write.
func TestRecordFromAPIVariants(t *testing.T) {
	for _, tc := range []struct {
		json, name, value, id string
		group                 any
	}{
		// A port is a number or text, with or without its underscore.
		{`{"type":"TLSA","name":"www","port":443,"protocol":"_tcp","usage":3,"selector":1,"matching":1,"associationData":"` + digest + `","ttl":600}`,
			"_443._tcp.www.example.com", "3 1 1 " + digest, "example.com|TLSA|www|3|1|1|" + digest + "|_443|_tcp", nil},
		{`{"type":"HTTPS","name":"@","port":"8443","scheme":"_https","svcPriority":1,"targetName":".","svcParams":""}`,
			"_8443._https.example.com", "1 .", "example.com|HTTPS|@|1|.||_8443|_https", nil},
		{`{"type":"SRV","name":"@","service":"_sip","protocol":"_tcp","priority":10,"weight":5,"port":"5060","target":"sip.example.com."}`,
			"_sip._tcp.example.com", "10 5 5060 sip.example.com", "example.com|SRV|@|10|5|5060|sip.example.com.|_sip|_tcp", nil},
		{`{"type":"HTTPS","name":"www","port":null,"scheme":null,"svcPriority":1,"targetName":".","svcParams":"alpn=h2"}`,
			"www.example.com", "1 . alpn=h2", "example.com|HTTPS|www|1|.|alpn=h2", nil},
		// The apex is "@", or no name.
		{`{"type":"A","address":"203.0.113.1"}`, "example.com", "203.0.113.1", "example.com|A|@|203.0.113.1", nil},
		// A type polyctl does not write is shown as it is.
		{`{"type":"SSHFP","name":"@","fingerprint":"abc"}`, "example.com", "abc", "example.com|SSHFP|@|fingerprint=abc", nil},
		{`{"type":"NAPTR","name":"@","order":10,"flags":"S"}`, "example.com", "flags=S order=10", "example.com|NAPTR|@|flags=S|order=10", nil},
		// A record of another group than the custom records says so.
		{`{"type":"A","name":"@","address":"203.0.113.1","group":{"type":"product"}}`, "example.com", "203.0.113.1", "example.com|A|@|203.0.113.1|group=product", "product"},
	} {
		got := recordFromAPI("example.com", decode[apiRecord](t, tc.json))
		if got.Name != tc.name || got.Value != tc.value || got.ID != tc.id || got.Meta[metaGroup] != tc.group {
			t.Errorf("%s: %+v, want %s %s, id %s, group %v", tc.json, got, tc.name, tc.value, tc.id, tc.group)
		}
	}
}

// What Spaceship does not take is refused before it is sent.
func TestRecordToAPIRefuses(t *testing.T) {
	for _, rec := range []platform.Record{
		{Name: "www", Type: "A", Value: "nope"},
		{Name: "www", Type: "URI", Value: `10 1 "https://example.com/"`},
		{Name: "www", Type: "A", Value: "203.0.113.1", TTL: 30},
		{Name: "www", Type: "A", Value: "203.0.113.1", TTL: 7200},
		{Name: "@", Type: "NS", Value: "ns1.example.net"},
		{Name: "www", Type: "SRV", Value: "10 5 5060 sip.example.com"},
		{Name: "_x._tcp", Type: "TLSA", Value: "3 1 1 " + digest},
	} {
		if got, err := recordToAPI("example.com", rec); !errors.Is(err, platform.ErrInvalidInput) && !errors.Is(err, platform.ErrNotSupported) {
			t.Errorf("%+v is sent as %+v, %v", rec, got, err)
		}
	}
}

// A record whose number is none, as from an id made by hand, is not sent.
func TestRecordWithABadNumberIsNotSent(t *testing.T) {
	if b, err := json.Marshal(apiRecord{Type: "MX", Name: "@", Fields: map[string]string{"exchange": "mail.example.com", "preference": "ten"}}); err == nil {
		t.Errorf("sent as %s", b)
	}
}
