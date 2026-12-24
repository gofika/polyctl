package platform

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// memDNS is an in-memory DNSService recording its writes.
type memDNS struct {
	recs   []Record
	calls  []string
	nextID int
	// patch makes it a RecordPatcher.
	patches []RecordPatch
}

func (m *memDNS) ListZones(ctx context.Context) ([]Zone, error) { return nil, nil }
func (m *memDNS) ListRecords(ctx context.Context, zoneID string) ([]Record, error) {
	return append([]Record(nil), m.recs...), nil
}
func (m *memDNS) CreateRecord(ctx context.Context, zoneID string, r Record) (*Record, error) {
	m.nextID++
	r.ID = fmt.Sprintf("new%d", m.nextID)
	m.calls = append(m.calls, "create:"+r.Name+":"+r.Type+":"+r.Value)
	m.recs = append(m.recs, r)
	return &r, nil
}
func (m *memDNS) UpdateRecord(ctx context.Context, zoneID string, r Record) (*Record, error) {
	m.calls = append(m.calls, "update:"+r.ID+":"+r.Value)
	for i := range m.recs {
		if m.recs[i].ID == r.ID {
			m.recs[i] = r
			return &r, nil
		}
	}
	return nil, ErrNotFound
}
func (m *memDNS) DeleteRecord(ctx context.Context, zoneID, id string) error {
	m.calls = append(m.calls, "delete:"+id)
	for i := range m.recs {
		if m.recs[i].ID == id {
			m.recs = append(m.recs[:i], m.recs[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *memDNS) writes() int { return len(m.calls) }

// patchDNS is memDNS with PATCH semantics.
type patchDNS struct{ memDNS }

func (m *patchDNS) PatchRecord(ctx context.Context, zoneID string, cur Record, p RecordPatch) (*Record, error) {
	m.calls = append(m.calls, "patch:"+cur.ID)
	m.patches = append(m.patches, p)
	for i := range m.recs {
		if m.recs[i].ID == cur.ID {
			if p.Value != nil {
				m.recs[i].Value = *p.Value
			}
			if p.TTL != nil {
				m.recs[i].TTL = *p.TTL
			}
			if p.Proxied != nil {
				m.recs[i].Proxied = p.Proxied
			}
			out := m.recs[i]
			return &out, nil
		}
	}
	return nil, ErrNotFound
}

func specs(t *testing.T, in ...string) []RecordSpec {
	t.Helper()
	var out []RecordSpec
	for _, s := range in {
		r, err := ParseRecordSpec(s)
		if err != nil {
			t.Fatalf("ParseRecordSpec(%q): %v", s, err)
		}
		out = append(out, r)
	}
	return out
}

func bp(b bool) *bool { return &b }
func ip(n int) *int   { return &n }

type ensureRun struct {
	changes []Change
	err     error
}

func ensure(t *testing.T, dns DNSService, p ID, prune, dryRun bool, records ...string) ensureRun {
	t.Helper()
	desired, err := NormalizeRecordSpecs("example.com", p, specs(t, records...), nil, nil)
	if err != nil {
		return ensureRun{err: err}
	}
	existing, _ := dns.ListRecords(context.Background(), "z1")
	plan, err := PlanDNSEnsure(DNSEnsure{Platform: p, ZoneID: "z1", Existing: existing, Desired: desired, PruneDuplicates: prune, DNS: dns})
	if err != nil {
		return ensureRun{err: err}
	}
	ch, err := plan.Run(context.Background(), dryRun)
	return ensureRun{ch, err}
}

func dnsActions(ch []Change) string {
	var s []string
	for _, c := range ch {
		s = append(s, c.Resource+"="+string(c.Action))
	}
	return strings.Join(s, " ")
}

func TestDNSEnsureFourCases(t *testing.T) {
	m := &memDNS{}
	// Fresh: two creates.
	r := ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10", "_dmarc:TXT:v=DMARC1; p=none")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=created dns-record/_dmarc/TXT=created" || m.writes() != 2 {
		t.Fatalf("fresh = %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}
	if r.changes[1].Detail != `"v=DMARC1; p=none" ttl=auto proxied=false` || r.changes[0].ID != "new1" {
		t.Errorf("created change = %+v", r.changes)
	}
	// Satisfied: nothing written (idempotent second run).
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10", "_dmarc:TXT:v=DMARC1; p=none")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=unchanged dns-record/_dmarc/TXT=unchanged" || m.writes() != 2 {
		t.Fatalf("second run = %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}
	// Partly missing.
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10", "api:A:203.0.113.11")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=unchanged dns-record/api/A=created" || m.writes() != 3 {
		t.Fatalf("partial = %s, %v", dnsActions(r.changes), r.err)
	}
	// Dry run: nothing written, would_*, pending id.
	r = ensure(t, m, Cloudflare, false, true, "www:A:203.0.113.99", "new:A:203.0.113.12")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=would_update dns-record/new/A=would_create" || m.writes() != 3 {
		t.Fatalf("dry run = %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}
	if r.changes[1].ID != Pending || r.changes[0].Attrs["changed"] != "value" {
		t.Errorf("dry run changes = %+v", r.changes)
	}
}

func TestDNSEnsureUpdateKeepsID(t *testing.T) {
	m := &memDNS{recs: []Record{{ID: "rec-2", Name: "www.example.com", Type: "CNAME", Value: "example.org", TTL: 300}}}
	r := ensure(t, m, AWS, false, false, "www:CNAME:example.net.")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/CNAME=updated" || m.calls[0] != "update:rec-2:example.net" {
		t.Fatalf("update = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	c := r.changes[0]
	if c.Attrs["changed"] != "value" || c.Attrs["old_value"] != "example.org" || c.Attrs["new_value"] != "example.net" || c.Detail != "value example.org -> example.net" {
		t.Errorf("change = %+v", c)
	}
	if m.recs[0].TTL != 300 {
		t.Errorf("TTL not kept: %+v", m.recs[0])
	}
}

func TestDNSEnsureNormalizedCompare(t *testing.T) {
	m := &memDNS{recs: []Record{
		{ID: "a", Name: "www.example.com", Type: "CNAME", Value: "example.com"},
		{ID: "b", Name: "v6.example.com", Type: "AAAA", Value: "2001:0db8:0000:0000:0000:0000:0000:0001"},
		{ID: "c", Name: "example.com", Type: "TXT", Value: `"v=spf1 " "-all"`},
		{ID: "d", Name: "example.com", Type: "MX", Value: "mail.example.com.", Priority: ip(10)},
		{ID: "e", Name: "_sip._tcp.example.com", Type: "SRV", Value: "5 5060 sip.example.com.", Priority: ip(10)},
	}}
	r := ensure(t, m, AWS, false, false,
		"www:CNAME:example.com.", "v6:AAAA:2001:db8::1", "@:TXT:v=spf1 -all", "@:MX:10 MAIL.example.com", "_sip._tcp:SRV:10 5 5060 sip.example.com")
	if r.err != nil || m.writes() != 0 {
		t.Fatalf("normalized = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	r = ensure(t, m, AWS, false, false, "www:CNAME:Example.COM")
	if r.err != nil || m.writes() != 0 {
		t.Fatalf("case = %s, %v", dnsActions(r.changes), r.err)
	}
}

func TestDNSEnsureTriStateProxiedAndTTL(t *testing.T) {
	m := &patchDNS{memDNS{recs: []Record{
		{ID: "a", Name: "www.example.com", Type: "A", Value: "203.0.113.10", TTL: 1, Proxied: bp(true), Extra: map[string]any{"comment": "keep"}},
		{ID: "b", Name: "api.example.com", Type: "A", Value: "203.0.113.11", TTL: 300, Proxied: bp(false)},
	}}}
	// Unspecified proxied and TTL: kept.
	r := ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10", "api:A:203.0.113.11")
	if r.err != nil || m.writes() != 0 {
		t.Fatalf("unspecified = %s, %v", dnsActions(r.changes), r.err)
	}
	// A TTL on a proxied record is not compared.
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10:300")
	if r.err != nil || m.writes() != 0 {
		t.Fatalf("proxied ttl = %s, %v", dnsActions(r.changes), r.err)
	}
	// proxied=false on a proxied record: one PATCH with only that field.
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10::false", "api:A:203.0.113.11:600")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=updated dns-record/api/A=updated" || len(m.patches) != 2 {
		t.Fatalf("updates = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	p := m.patches[0]
	if p.Proxied == nil || *p.Proxied || p.Value != nil || p.TTL != nil {
		t.Errorf("patch = %+v", p)
	}
	if p := m.patches[1]; p.TTL == nil || *p.TTL != 600 || p.Value != nil || p.Proxied != nil {
		t.Errorf("patch = %+v", p)
	}
	if r.changes[0].Attrs["changed"] != "proxied" || r.changes[0].Detail != "proxied true -> false" || r.changes[1].Detail != "ttl 300 -> 600" {
		t.Errorf("changes = %+v", r.changes)
	}
	if m.recs[0].Extra["comment"] != "keep" {
		t.Error("comment lost")
	}
}

// ttl=auto is Cloudflare's automatic TTL (1) there and "not given"
// elsewhere; ttl=0 outside Cloudflare would never be found as desired.
func TestDNSEnsureAutoAndZeroTTL(t *testing.T) {
	m := &patchDNS{memDNS{recs: []Record{{ID: "a", Name: "www.example.com", Type: "A", Value: "203.0.113.10", TTL: 300, Proxied: bp(false)}}}}
	r := ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10:auto")
	if r.err != nil || len(m.patches) != 1 || m.patches[0].TTL == nil || *m.patches[0].TTL != 1 || r.changes[0].Detail != "ttl 300 -> auto" {
		t.Fatalf("cf auto = %+v, %v, %v", r.changes, r.err, m.calls)
	}
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10:auto")
	if r.err != nil || len(m.patches) != 1 {
		t.Fatalf("cf auto again = %+v, %v", r.changes, r.err)
	}
	fileSpecs, err := ParseRecordFile(strings.NewReader("records:\n  - {name: www, type: A, value: 203.0.113.10, ttl: auto}\n"))
	if err != nil || !fileSpecs[0].TTLAuto || fileSpecs[0].TTL != nil {
		t.Fatalf("file auto = %+v, %v", fileSpecs, err)
	}
	a := &memDNS{recs: []Record{{ID: "a", Name: "www.example.com", Type: "A", Value: "203.0.113.10", TTL: 300}}}
	if r := ensure(t, a, AWS, false, false, "www:A:203.0.113.10:auto"); r.err != nil || a.writes() != 0 {
		t.Fatalf("aws auto = %+v, %v", r.changes, r.err)
	}
	if r := ensure(t, a, AWS, false, false, "www:A:203.0.113.10:0"); !errors.Is(r.err, ErrInvalidInput) || a.writes() != 0 {
		t.Fatalf("aws ttl 0 = %v", r.err)
	}
	if r := ensure(t, &memDNS{}, Cloudflare, false, false, "www:A:203.0.113.10:0"); r.err != nil {
		t.Fatalf("cf ttl 0 = %v", r.err)
	}
}

func TestDNSEnsureURIAndZonedAddress(t *testing.T) {
	m := &memDNS{recs: []Record{{ID: "u", Name: "_http._tcp.example.com", Type: "URI", Value: `1 "https://Example.com/Path"`, Priority: ip(10)}}}
	if r := ensure(t, m, Cloudflare, false, false, "_http._tcp:URI:10 1 https://Example.com/Path"); r.err != nil || m.writes() != 0 {
		t.Fatalf("URI = %+v, %v, %v", r.changes, r.err, m.calls)
	}
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "v6", Type: "AAAA", Value: "fe80::1%eth0"}}, nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("zoned address = %v", err)
	}
}

func TestDNSEnsureProxiedOnOtherPlatforms(t *testing.T) {
	m := &memDNS{}
	r := ensure(t, m, AWS, false, false, "www:A:203.0.113.10:300:true", "api:A:203.0.113.11::false")
	if r.err != nil || dnsActions(r.changes) != "dns-record/www/A=skipped dns-record/api/A=created" || m.writes() != 1 {
		t.Fatalf("aws proxied = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	if !strings.Contains(r.changes[0].Detail, "Cloudflare only") || m.recs[0].Proxied != nil {
		t.Errorf("changes = %+v, recs %+v", r.changes, m.recs)
	}
	// proxied on a type that cannot be proxied is a usage error.
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "@", Type: "TXT", Value: "x", Proxied: bp(true)}}, nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("TXT proxied = %v", err)
	}
}

func TestDNSEnsureDuplicates(t *testing.T) {
	dup := func() *memDNS {
		return &memDNS{recs: []Record{
			{ID: "r2", Name: "www.example.com", Type: "A", Value: "203.0.113.2", Extra: map[string]any{"created_on": "2024-02-01T00:00:00Z"}},
			{ID: "r9", Name: "www.example.com", Type: "A", Value: "203.0.113.9", Extra: map[string]any{"created_on": "2024-01-01T00:00:00Z"}},
		}}
	}
	// None as desired: ambiguous, nothing written.
	m := dup()
	r := ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.10", "api:A:203.0.113.11")
	if !errors.Is(r.err, ErrAmbiguous) || m.writes() != 0 || !strings.Contains(r.err.Error(), "--prune-duplicates") {
		t.Fatalf("ambiguous = %v, %v", r.err, m.calls)
	}
	// --prune-duplicates: the oldest (r9 by created_on) updated first, then the other deleted.
	m = dup()
	r = ensure(t, m, Cloudflare, true, false, "www:A:203.0.113.10")
	if r.err != nil || strings.Join(m.calls, ",") != "update:r9:203.0.113.10,delete:r2" || dnsActions(r.changes) != "dns-record/www/A=updated dns-record/www/A=deleted" {
		t.Fatalf("prune = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	// One of them as desired: unchanged, the other left alone.
	m = dup()
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.2")
	if r.err != nil || m.writes() != 0 || r.changes[0].Action != Unchanged || !strings.Contains(r.changes[0].Detail, "1 other record(s)") || r.changes[0].ID != "r2" {
		t.Fatalf("one satisfied = %+v, %v", r.changes, r.err)
	}
	// ... deleted with --prune-duplicates; in a dry run only reported.
	r = ensure(t, m, Cloudflare, true, true, "www:A:203.0.113.2")
	if r.err != nil || m.writes() != 0 || dnsActions(r.changes) != "dns-record/www/A=unchanged dns-record/www/A=would_delete" || r.changes[1].ID != "r9" {
		t.Fatalf("prune dry run = %+v, %v", r.changes, r.err)
	}

	// One has the desired value but another TTL: that one is updated, not
	// reported as ambiguous, and --prune-duplicates deletes the other.
	ttl := func() *memDNS {
		m := dup()
		for i := range m.recs {
			m.recs[i].TTL = 3600
		}
		return m
	}
	m = ttl()
	r = ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.2:300")
	if r.err != nil || strings.Join(m.calls, ",") != "update:r2:203.0.113.2" || dnsActions(r.changes) != "dns-record/www/A=updated" || !strings.Contains(r.changes[0].Detail, "1 other record(s)") {
		t.Fatalf("value match, other ttl = %+v, %v, %v", r.changes, r.err, m.calls)
	}
	m = ttl()
	r = ensure(t, m, Cloudflare, true, false, "www:A:203.0.113.2:300")
	if r.err != nil || strings.Join(m.calls, ",") != "update:r2:203.0.113.2,delete:r9" {
		t.Fatalf("value match, other ttl, prune = %+v, %v, %v", r.changes, r.err, m.calls)
	}
}

func TestDNSEnsureSetSemantics(t *testing.T) {
	m := &memDNS{recs: []Record{{ID: "mx1", Name: "example.com", Type: "MX", Value: "mx1.example.com", Priority: ip(10)}}}
	r := ensure(t, m, Cloudflare, false, false, "@:MX:10 mx1.example.com", "@:MX:20 mx2.example.com")
	if r.err != nil || dnsActions(r.changes) != "dns-record/@/MX=unchanged dns-record/@/MX=created" || len(m.calls) != 1 || m.calls[0] != "create:example.com:MX:mx2.example.com" {
		t.Fatalf("set = %s, %v, %v", dnsActions(r.changes), r.err, m.calls)
	}
	if p := m.recs[1].Priority; p == nil || *p != 20 {
		t.Errorf("priority = %v", p)
	}
}

func TestDNSEnsureUsageErrors(t *testing.T) {
	for name, in := range map[string][]RecordSpec{
		"two CNAMEs":        {{Name: "www", Type: "CNAME", Value: "a.example.net"}, {Name: "www", Type: "CNAME", Value: "b.example.net"}},
		"CNAME and A":       {{Name: "www", Type: "CNAME", Value: "a.example.net"}, {Name: "www", Type: "A", Value: "203.0.113.1"}},
		"repeated":          {{Name: "www", Type: "A", Value: "203.0.113.1"}, {Name: "www.example.com", Type: "A", Value: "203.0.113.1"}},
		"outside zone":      {{Name: "foo.other-zone.com", Type: "A", Value: "203.0.113.1"}},
		"outside zone dot":  {{Name: "foo.other-zone.com.", Type: "A", Value: "203.0.113.1"}},
		"empty label":       {{Name: "a..b", Type: "A", Value: "203.0.113.1"}},
		"bad host":          {{Name: "www", Type: "CNAME", Value: "a..example.net"}},
		"MX twice priority": {{Name: "@", Type: "MX", Value: "10 mail.example.com", Priority: ip(20)}},
		"SRV short":         {{Name: "_sip._tcp", Type: "SRV", Value: "5 5060 sip.example.com"}},
		"SOA":               {{Name: "@", Type: "SOA", Value: "x"}},
	} {
		if _, err := NormalizeRecordSpecs("example.com", Cloudflare, in, nil, nil); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v, want a usage error", name, err)
		}
	}
	// Relative names with dots stay relative; an unknown last label is not a TLD.
	d, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "a.b", Type: "A", Value: "203.0.113.1"}, {Name: "*.dev.internal", Type: "A", Value: "203.0.113.2"}, {Name: "WWW.Example.com.", Type: "A", Value: "203.0.113.3"}}, nil, nil)
	if err != nil || d[0].FQDN != "a.b.example.com" || d[0].Name != "a.b" || d[1].Name != "*.dev.internal" || d[2].Name != "www" {
		t.Errorf("names = %+v, %v", d, err)
	}
	// A type the platform cannot write: not supported, checked before any read.
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, []RecordSpec{{Name: "@", Type: "SPF", Value: "v=spf1 -all"}}, []string{"A", "TXT"}, nil); !errors.Is(err, ErrNotSupported) {
		t.Errorf("SPF = %v", err)
	}
	// An MX record created without a priority is a usage error before any write.
	m := &memDNS{}
	r := ensure(t, m, Cloudflare, false, false, "www:A:203.0.113.1", "@:MX:mail.example.com")
	if !errors.Is(r.err, ErrInvalidInput) || m.writes() != 0 {
		t.Errorf("MX without priority = %v, %v", r.err, m.calls)
	}
	// An existing MX keeps its priority when none is given.
	m = &memDNS{recs: []Record{{ID: "mx", Name: "example.com", Type: "MX", Value: "old.example.com", Priority: ip(5)}}}
	r = ensure(t, m, AWS, false, false, "@:MX:mail.example.com")
	if r.err != nil || m.recs[0].Priority == nil || *m.recs[0].Priority != 5 || m.recs[0].Value != "mail.example.com" {
		t.Errorf("MX update = %v, %+v", r.err, m.recs)
	}
}

func TestDNSEnsureWarnings(t *testing.T) {
	var notes []string
	warn := func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }
	_, err := NormalizeRecordSpecs("example.com", Cloudflare, specs(t, "www:CNAME:lb", "api:A:203.0.113.1:300:true"), nil, warn)
	if err != nil || len(notes) != 2 || !strings.Contains(notes[0], "single label") || !strings.Contains(notes[1], "always auto") {
		t.Errorf("notes = %q, %v", notes, err)
	}
}

// ensureDecided is ensure with a Decide that records the names it is asked
// about and answers replace (or err), and a Restore that names the record.
func ensureDecided(t *testing.T, dns DNSService, p ID, dryRun, replace bool, err error, records ...string) (ensureRun, []OccupiedName) {
	t.Helper()
	desired, nerr := NormalizeRecordSpecs("example.com", p, specs(t, records...), nil, nil)
	if nerr != nil {
		t.Fatalf("normalize: %v", nerr)
	}
	existing, _ := dns.ListRecords(context.Background(), "z1")
	var asked []OccupiedName
	plan, perr := PlanDNSEnsure(DNSEnsure{Platform: p, ZoneID: "z1", Existing: existing, Desired: desired, DNS: dns,
		Decide: func(o OccupiedName) (bool, error) {
			asked = append(asked, o)
			return replace, err
		},
		Restore: func(r Record) string { return "restore " + r.Type + " " + RecordAddValue(r) },
	})
	if perr != nil {
		return ensureRun{err: perr}, asked
	}
	ch, rerr := plan.Run(context.Background(), dryRun)
	return ensureRun{ch, rerr}, asked
}

// A record that takes the place of a proxied one stays proxied, as an update
// in place does, unless the run says otherwise: the address behind the proxy
// is not published by a change of type.
func TestDNSEnsureReplaceKeepsTheProxy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		p       ID
		old     Record
		desired string
		want    string
	}{
		{"proxied", Cloudflare, Record{Type: "A", Value: "203.0.113.1", Proxied: bp(true)}, "www:CNAME:target.example.net", "true"},
		{"DNS only", Cloudflare, Record{Type: "A", Value: "203.0.113.1", Proxied: bp(false)}, "www:CNAME:target.example.net", "nil"},
		{"said", Cloudflare, Record{Type: "A", Value: "203.0.113.1", Proxied: bp(true)}, "www:CNAME:target.example.net::false", "false"},
		{"type without a proxy", Cloudflare, Record{Type: "A", Value: "203.0.113.1", Proxied: bp(true)}, "www:TXT:hello", "nil"},
		{"elsewhere", AWS, Record{Type: "A", Value: "203.0.113.1"}, "www:CNAME:target.example.net", "nil"},
	} {
		tc.old.ID, tc.old.Name = "a1", "www.example.com"
		m := &memDNS{recs: []Record{tc.old}}
		r, _ := ensureDecided(t, m, tc.p, false, true, nil, tc.desired)
		if r.err != nil || len(m.recs) != 1 {
			t.Errorf("%s: %v, %v", tc.name, r.err, m.calls)
			continue
		}
		got := "nil"
		if p := m.recs[0].Proxied; p != nil {
			got = strconv.FormatBool(*p)
		}
		if got != tc.want {
			t.Errorf("%s: proxied %s, want %s", tc.name, got, tc.want)
		}
		if tc.want == "true" && !strings.Contains(r.changes[1].Detail, "proxied=true") {
			t.Errorf("%s: the report does not say it: %+v", tc.name, r.changes[1])
		}
	}
}

// The records of other types on a name: the rules of what ensure changes.
func TestDNSEnsureOccupiedNames(t *testing.T) {
	apex := []Record{
		{ID: "soa", Name: "example.com", Type: "SOA", Value: "ns1.example.net. admin.example.com. 1 7200 3600 86400 300"},
		{ID: "ns1", Name: "example.com", Type: "NS", Value: "ns1.example.net"},
	}
	txt := Record{ID: "t1", Name: "www.example.com", Type: "TXT", Value: "hello", TTL: 300}
	a := Record{ID: "a1", Name: "www.example.com", Type: "A", Value: "203.0.113.1", TTL: 300}
	mx := Record{ID: "m1", Name: "www.example.com", Type: "MX", Value: "mail.example.com", Priority: ip(10), TTL: 300}

	// a. Only the zone's own records at the apex: created, nothing asked.
	m := &memDNS{recs: append([]Record(nil), apex...)}
	r, asked := ensureDecided(t, m, AWS, false, true, nil, "@:A:203.0.113.9")
	if r.err != nil || len(asked) != 0 || strings.Join(m.calls, ",") != "create:example.com:A:203.0.113.9" {
		t.Errorf("apex beside SOA and NS = %v, asked %d, calls %v", r.err, len(asked), m.calls)
	}

	// c. One record of another type: replaced, the delete before the create.
	m = &memDNS{recs: []Record{a}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:CNAME:target.example.net")
	if r.err != nil || len(asked) != 1 || !asked[0].Single() || asked[0].CanKeep() || asked[0].What() != "the CNAME record" {
		t.Fatalf("replace = %v, asked %+v", r.err, asked)
	}
	if strings.Join(m.calls, ",") != "delete:a1,create:www.example.com:CNAME:target.example.net" || dnsActions(r.changes) != "dns-record/www/A=deleted dns-record/www/CNAME=created" {
		t.Errorf("replace = %s, calls %v", dnsActions(r.changes), m.calls)
	}
	if c := r.changes[0]; c.ID != "a1" || c.Attrs["value"] != "203.0.113.1" || c.Attrs["ttl"] != "300" || c.Attrs["replaced_by"] != "CNAME" || !strings.Contains(c.Detail, "replaced by the CNAME record") {
		t.Errorf("deleted change = %+v", c)
	}
	// ... a dry run reports both steps and writes nothing.
	m = &memDNS{recs: []Record{txt}}
	r, _ = ensureDecided(t, m, AWS, true, true, nil, "www:A:203.0.113.5")
	if r.err != nil || m.writes() != 0 || dnsActions(r.changes) != "dns-record/www/TXT=would_delete dns-record/www/A=would_create" {
		t.Errorf("replace dry run = %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}
	// ... a refused decision stops the plan before anything is written.
	stop := errors.New("declined")
	r, _ = ensureDecided(t, m, AWS, false, true, stop, "www:A:203.0.113.5")
	if !errors.Is(r.err, stop) || m.writes() != 0 {
		t.Errorf("declined = %v, calls %v", r.err, m.calls)
	}
	// ... and nobody to decide is a refusal.
	if r := ensure(t, m, AWS, false, false, "www:A:203.0.113.5"); r.err == nil || !strings.Contains(r.err.Error(), "needs a confirmation") || m.writes() != 0 {
		t.Errorf("undecided = %v, calls %v", r.err, m.calls)
	}

	// d. One record of the type among others: that one is updated, the
	// others left alone, nothing asked.
	m = &memDNS{recs: []Record{txt, a}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.7")
	if r.err != nil || len(asked) != 0 || strings.Join(m.calls, ",") != "update:a1:203.0.113.7" {
		t.Errorf("target among others = %v, asked %d, calls %v", r.err, len(asked), m.calls)
	}
	// ... unless the type cannot share the name with them: a choice.
	m = &memDNS{recs: []Record{{ID: "c1", Name: "www.example.com", Type: "CNAME", Value: "old.example.net"}, txt}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:CNAME:new.example.net")
	if r.err != nil || len(asked) != 1 || asked[0].Single() || asked[0].CanKeep() || strings.Join(m.calls, ",") != "delete:t1,update:c1:new.example.net" {
		t.Errorf("conflicting others = %v, asked %+v, calls %v", r.err, asked, m.calls)
	}

	// e. Several records of other types: a choice. Keeping them writes the
	// desired record beside them.
	m = &memDNS{recs: []Record{txt, mx}}
	r, asked = ensureDecided(t, m, AWS, false, false, nil, "www:A:203.0.113.8")
	if r.err != nil || len(asked) != 1 || asked[0].Single() || !asked[0].CanKeep() || len(asked[0].Others) != 2 || strings.Join(m.calls, ",") != "create:www.example.com:A:203.0.113.8" {
		t.Errorf("keep = %v, asked %+v, calls %v", r.err, asked, m.calls)
	}
	err := asked[0].Ambiguous()
	for _, want := range []string{"www.example.com holds 2 records of other types", `TXT "hello" ttl=300`, "MX 10 mail.example.com ttl=300", "`polyctl dns add`", "`polyctl dns delete`", "nothing was written"} {
		if !errors.Is(err, ErrAmbiguous) || !strings.Contains(err.Error(), want) {
			t.Errorf("ambiguous error %q lacks %q", err, want)
		}
	}
	if r := ensure(t, &memDNS{recs: []Record{txt, mx}}, AWS, false, false, "www:A:203.0.113.8"); !errors.Is(r.err, ErrAmbiguous) {
		t.Errorf("undecided choice = %v", r.err)
	}
	// ... replacing deletes them all first.
	m = &memDNS{recs: []Record{txt, mx}}
	r, _ = ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.8")
	if r.err != nil || strings.Join(m.calls, ",") != "delete:t1,delete:m1,create:www.example.com:A:203.0.113.8" {
		t.Errorf("replace several = %v, calls %v", r.err, m.calls)
	}

	// g. A set of one name and type replaces the record of another type.
	m = &memDNS{recs: []Record{txt}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:MX:10 mx1.example.com", "www:MX:20 mx2.example.com")
	if r.err != nil || len(asked) != 1 || asked[0].What() != "the MX records" ||
		strings.Join(m.calls, ",") != "delete:t1,create:www.example.com:MX:mx1.example.com,create:www.example.com:MX:mx2.example.com" {
		t.Errorf("set = %v, asked %+v, calls %v", r.err, asked, m.calls)
	}

	// h. Every name is decided before the first write; a duplicates error
	// comes before any question.
	m = &memDNS{recs: []Record{txt, {ID: "o1", Name: "other.example.com", Type: "TXT", Value: "x"}}}
	r, asked = ensureDecided(t, m, AWS, false, true, stop, "api:A:203.0.113.1", "www:A:203.0.113.2", "other:A:203.0.113.3")
	if !errors.Is(r.err, stop) || len(asked) != 1 || m.writes() != 0 {
		t.Errorf("stopped run = %v, asked %d, calls %v", r.err, len(asked), m.calls)
	}
	m = &memDNS{recs: []Record{txt, {ID: "d1", Name: "dup.example.com", Type: "A", Value: "203.0.113.1"}, {ID: "d2", Name: "dup.example.com", Type: "A", Value: "203.0.113.2"}}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.2", "dup:A:203.0.113.3")
	if !errors.Is(r.err, ErrAmbiguous) || len(asked) != 0 || m.writes() != 0 {
		t.Errorf("duplicates first = %v, asked %d", r.err, len(asked))
	}
}

// A desired record that is not written (proxied=true off Cloudflare) still
// names its type: the record of that type is no record of another type and
// is never replaced, whatever else the run writes for the name.
func TestDNSEnsureSkippedRecordKeepsItsType(t *testing.T) {
	a := Record{ID: "a1", Name: "www.example.com", Type: "A", Value: "203.0.113.1", TTL: 300}
	m := &memDNS{recs: []Record{a}}
	r, asked := ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.1:300:true", "www:TXT:hello")
	if r.err != nil || len(asked) != 0 || strings.Join(m.calls, ",") != "create:www.example.com:TXT:hello" ||
		dnsActions(r.changes) != "dns-record/www/A=skipped dns-record/www/TXT=created" {
		t.Errorf("skipped A beside TXT = %s, %v, asked %+v, calls %v", dnsActions(r.changes), r.err, asked, m.calls)
	}
	// A name whose only desired record is skipped writes nothing there, so
	// the records of other types it holds need no decision.
	m = &memDNS{recs: []Record{{ID: "t1", Name: "www.example.com", Type: "TXT", Value: "x"}}}
	r, asked = ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.1:300:true")
	if r.err != nil || len(asked) != 0 || m.writes() != 0 {
		t.Errorf("only a skipped record = %v, asked %+v, calls %v", r.err, asked, m.calls)
	}
}

// A write that fails after the records it replaces were deleted says so,
// names them and the command that restores them, and is a general error.
func TestDNSEnsureFailedCreateAfterReplace(t *testing.T) {
	m := &failDNS{memDNS{recs: []Record{{ID: "t1", Name: "b.example.com", Type: "TXT", Value: "hello world", TTL: 300}}}}
	r, _ := ensureDecided(t, m, AWS, false, true, nil, "b:A:203.0.113.2")
	if r.err == nil || dnsActions(r.changes) != "dns-record/b/TXT=deleted dns-record/b/A=failed" {
		t.Fatalf("failure = %s, %v", dnsActions(r.changes), r.err)
	}
	for _, want := range []string{"boom", "the record it replaces was deleted before and is gone", `b.example.com TXT "hello world" ttl=300`, "restore it with: restore TXT hello world"} {
		if !strings.Contains(r.err.Error(), want) {
			t.Errorf("error %q lacks %q", r.err, want)
		}
	}
	if errors.Is(r.err, ErrInvalidInput) || errors.Is(r.err, ErrAmbiguous) {
		t.Errorf("error %v wraps a sentinel", r.err)
	}
}

// A record of another type that belongs to another service of the platform
// (the CNAME of an R2 custom domain) is never replaced: the run is refused
// before any write, and Decide is not asked.
func TestDNSEnsureRefusesBoundRecord(t *testing.T) {
	m := &unbindDNS{handled: true, memDNS: memDNS{recs: []Record{
		{ID: "c1", Name: "cdn.example.com", Type: "CNAME", Value: "public.r2.dev", Proxied: bp(true), Meta: map[string]any{"r2_bucket": "assets"}},
	}}}
	r, asked := ensureDecided(t, m, Cloudflare, false, true, nil, "www:A:203.0.113.5", "cdn:A:203.0.113.6")
	if r.err == nil || len(asked) != 0 || m.writes() != 0 || len(m.unbinds) != 0 {
		t.Fatalf("bound record = %v, asked %d, calls %v, unbinds %v", r.err, len(asked), m.calls, m.unbinds)
	}
	for _, want := range []string{"cdn.example.com holds CNAME public.r2.dev", "belongs to r2 bucket assets", "`polyctl dns delete`", "nothing was written"} {
		if !strings.Contains(r.err.Error(), want) {
			t.Errorf("error %q lacks %q", r.err, want)
		}
	}
	// A type that can share the name with it is pointed at dns add.
	r, _ = ensureDecided(t, m, Cloudflare, false, true, nil, "cdn:TXT:hello")
	if r.err == nil || !strings.Contains(r.err.Error(), "`polyctl dns add`") || m.writes() != 0 {
		t.Errorf("bound record beside TXT = %v, calls %v", r.err, m.calls)
	}
}

// A record the platform manages itself (a record of a URL redirect) is not
// changed through the DNS API: a run that would update, replace or prune it
// is refused before any write, and one that finds it as wanted is not.
func TestDNSEnsureRefusesManagedRecord(t *testing.T) {
	locked := map[string]any{"locked": true}
	for _, c := range []struct {
		name    string
		recs    []Record
		prune   bool
		records []string
		want    []string
	}{
		{"update", []Record{{ID: "l", Name: "www.example.com", Type: "A", Value: "192.0.2.1", TTL: 300, Extra: locked}}, false,
			[]string{"new:A:203.0.113.5", "www:A:203.0.113.6"},
			[]string{"record 2 (www A)", "www.example.com holds A 192.0.2.1 ttl=300, a record locked by the platform", "cannot be changed", "`polyctl dns add`"}},
		{"prune", []Record{{ID: "a", Name: "www.example.com", Type: "A", Value: "203.0.113.6", TTL: 300}, {ID: "l", Name: "www.example.com", Type: "A", Value: "192.0.2.1", TTL: 300, Extra: locked}}, true,
			[]string{"new:A:203.0.113.5", "www:A:203.0.113.6"},
			[]string{"www.example.com holds A 192.0.2.1 ttl=300, a record locked by the platform", "cannot be changed"}},
	} {
		m := &sysDNS{memDNS{recs: c.recs}}
		r := ensure(t, m, NameCom, c.prune, false, c.records...)
		if r.err == nil || m.writes() != 0 {
			t.Errorf("%s: %v, calls %v", c.name, r.err, m.calls)
			continue
		}
		for _, want := range append(c.want, "nothing was written") {
			if !strings.Contains(r.err.Error(), want) {
				t.Errorf("%s: error %q lacks %q", c.name, r.err, want)
			}
		}
	}

	// As wanted it is left as it is.
	m := &sysDNS{memDNS{recs: []Record{{ID: "l", Name: "www.example.com", Type: "A", Value: "192.0.2.1", TTL: 300, Extra: locked}}}}
	if r := ensure(t, m, NameCom, false, false, "www:A:192.0.2.1"); r.err != nil || dnsActions(r.changes) != "dns-record/www/A=unchanged" || m.writes() != 0 {
		t.Errorf("as wanted: %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}

	// Of another type it is not replaced, and Decide is not asked. The
	// message names dns add when the types can share the name.
	for _, c := range []struct{ record, want, lacks string }{
		{"www:TXT:hello", "`polyctl dns add`", "run dns ensure again"},
		{"www:CNAME:target.example.net", "run dns ensure again", "`polyctl dns add`"},
	} {
		r, asked := ensureDecided(t, m, NameCom, false, true, nil, c.record)
		if r.err == nil || len(asked) != 0 || m.writes() != 0 {
			t.Errorf("%s: %v, asked %d, calls %v", c.record, r.err, len(asked), m.calls)
			continue
		}
		for _, want := range []string{"www.example.com holds A 192.0.2.1 ttl=300, a record locked by the platform", "cannot be deleted", c.want, "nothing was written"} {
			if !strings.Contains(r.err.Error(), want) {
				t.Errorf("%s: error %q lacks %q", c.record, r.err, want)
			}
		}
		if strings.Contains(r.err.Error(), c.lacks) {
			t.Errorf("%s: error %q says %q", c.record, r.err, c.lacks)
		}
	}
}

// A record of another type that dns add could not write again (a Route 53
// alias, a record of a routing policy) is never replaced, as the restore
// command for it would fail.
func TestDNSEnsureRefusesRecordDNSAddCannotRestore(t *testing.T) {
	for _, c := range []struct {
		name string
		p    ID
		r    Record
		why  string
	}{
		{"alias", AWS, Record{ID: "a1", Name: "www.example.com", Type: "A", Value: "dualstack.lb-1.us-east-1.elb.amazonaws.com",
			Extra: map[string]any{"alias": true, "alias_zone_id": "Z35SXDOTRQ7X7K"}}, "it is an alias record"},
		{"set identifier", AWS, Record{ID: "a2", Name: "www.example.com", Type: "A", Value: "203.0.113.1", TTL: 60,
			Extra: map[string]any{"set_identifier": "eu"}}, "set identifier eu"},
		{"routing policy", GCP, Record{ID: "a3", Name: "www.example.com", Type: "A", Value: "<routing policy>",
			Extra: map[string]any{"routing_policy": map[string]any{"geo": true}}}, "a record set with a routing policy"},
		{"value", AWS, Record{ID: "a4", Name: "www.example.com", Type: "A", Value: "not-an-address"}, "dns add refuses it"},
	} {
		if _, err := RestoreValue(c.p, c.r); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: RestoreValue = %v", c.name, err)
		}
		m := &memDNS{recs: []Record{c.r}}
		r, asked := ensureDecided(t, m, c.p, false, true, nil, "www:TXT:hello")
		if r.err == nil || len(asked) != 0 || m.writes() != 0 || errors.Is(r.err, ErrInvalidInput) {
			t.Errorf("%s: replace = %v, asked %d, calls %v", c.name, r.err, len(asked), m.calls)
			continue
		}
		for _, want := range []string{"could not write again", c.why, "`polyctl dns delete`", "nothing was written"} {
			if !strings.Contains(r.err.Error(), want) {
				t.Errorf("%s: error %q lacks %q", c.name, r.err, want)
			}
		}
	}
	// An ordinary record is written again by its restore command.
	if v, err := RestoreValue(AWS, Record{Type: "MX", Value: "mail.example.com", Priority: ip(10)}); err != nil || v != "10 mail.example.com" {
		t.Errorf("RestoreValue(MX) = %q, %v", v, err)
	}
}

// A delete of a replace that fails after other records of the name were
// deleted names those and the commands that restore them.
func TestDNSEnsureFailedDeleteAfterReplace(t *testing.T) {
	recs := func() []Record {
		return []Record{
			{ID: "t1", Name: "www.example.com", Type: "TXT", Value: "hello", TTL: 300},
			{ID: "m1", Name: "www.example.com", Type: "MX", Value: "mail.example.com", Priority: ip(10), TTL: 300},
		}
	}
	m := &refuseDNS{memDNS: memDNS{recs: recs()}, fail: "m1"}
	r, _ := ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.2")
	if r.err == nil || dnsActions(r.changes) != "dns-record/www/TXT=deleted dns-record/www/MX=failed" || strings.Join(m.calls, ",") != "delete:t1,delete:m1" {
		t.Fatalf("failure = %s, %v, calls %v", dnsActions(r.changes), r.err, m.calls)
	}
	for _, want := range []string{"refused", "the record of www.example.com deleted before it to make room for the A record is gone", `www.example.com TXT "hello" ttl=300`, "restore it with: restore TXT hello"} {
		if !strings.Contains(r.err.Error(), want) {
			t.Errorf("error %q lacks %q", r.err, want)
		}
	}
	if strings.Contains(r.err.Error(), "restore MX") {
		t.Errorf("error %q restores the record that was not deleted", r.err)
	}
	// The first delete failing has nothing gone to name.
	m = &refuseDNS{memDNS: memDNS{recs: recs()}, fail: "t1"}
	r, _ = ensureDecided(t, m, AWS, false, true, nil, "www:A:203.0.113.2")
	if r.err == nil || strings.Contains(r.err.Error(), "gone") || strings.Join(m.calls, ",") != "delete:t1" {
		t.Errorf("first delete failing = %v, calls %v", r.err, m.calls)
	}
}

func TestRecordAddValue(t *testing.T) {
	for _, c := range []struct {
		r    Record
		want string
	}{
		{Record{Type: "MX", Value: "mail.example.com", Priority: ip(10)}, "10 mail.example.com"},
		{Record{Type: "MX", Value: "10 mail.example.com"}, "10 mail.example.com"},
		{Record{Type: "SRV", Value: "5 5060 sip.example.com", Priority: ip(10)}, "10 5 5060 sip.example.com"},
		{Record{Type: "SRV", Value: "sip.example.com", Priority: ip(10), Extra: map[string]any{"weight": 5, "port": 5060}}, "10 5 5060 sip.example.com"},
		{Record{Type: "SRV", Value: "x", Extra: map[string]any{"data": map[string]any{"priority": 1, "weight": 2, "port": 3, "target": "t.example.com"}}}, "1 2 3 t.example.com"},
		{Record{Type: "URI", Value: `1 "https://example.com/"`, Priority: ip(10)}, `10 1 "https://example.com/"`},
		{Record{Type: "TXT", Value: "hello"}, "hello"},
	} {
		if got := RecordAddValue(c.r); got != c.want {
			t.Errorf("RecordAddValue(%+v) = %q, want %q", c.r, got, c.want)
		}
	}
}

func TestDNSEnsureStopsAtFirstFailure(t *testing.T) {
	m := &failDNS{}
	r := ensure(t, m, Cloudflare, false, false, "a:A:203.0.113.1", "b:A:203.0.113.2", "c:A:203.0.113.3")
	if r.err == nil || dnsActions(r.changes) != "dns-record/a/A=created dns-record/b/A=failed" {
		t.Errorf("failure = %s, %v", dnsActions(r.changes), r.err)
	}
}

type failDNS struct{ memDNS }

func (f *failDNS) CreateRecord(ctx context.Context, zoneID string, r Record) (*Record, error) {
	if strings.HasPrefix(r.Name, "b.") {
		return nil, errors.New("boom")
	}
	return f.memDNS.CreateRecord(ctx, zoneID, r)
}

func TestJoinTXT(t *testing.T) {
	for in, want := range map[string]string{
		`hello world`:          "hello world",
		`"hello world"`:        "hello world",
		`"a" "b"`:              "ab",
		`"say \"hi\""`:         `say "hi"`,
		`"\065"`:               "A",
		`"unterminated`:        `"unterminated`,
		`"a" junk`:             `"a" junk`,
		`v=DMARC1; p="reject"`: `v=DMARC1; p="reject"`,
	} {
		if got := JoinTXT(in); got != want {
			t.Errorf("JoinTXT(%q) = %q, want %q", in, got, want)
		}
	}
}

// The text of a TXT record survives the form the records of this package
// have it in, quotes at its start and strings over 255 characters included.
func TestTXTValue(t *testing.T) {
	long := strings.Repeat("k", 300)
	for text, want := range map[string]string{
		"v=spf1 -all":          "v=spf1 -all",
		`v=DMARC1; p="reject"`: `v=DMARC1; p="reject"`,
		`"quoted" text`:        `"\"quoted\" text"`,
		`"`:                    `"\""`,
		"":                     "",
		long:                   long,
		`"` + long:             `"\"` + long[:254] + `" "` + long[254:] + `"`,
	} {
		got := TXTValue(text)
		if got != want {
			t.Errorf("TXTValue(%q) = %q, want %q", text, got, want)
		}
		if back := JoinTXT(got); back != text {
			t.Errorf("JoinTXT(TXTValue(%q)) = %q", text, back)
		}
	}
}

// A CNAME at the zone apex is refused before anything is read or written on
// a platform that does not take one there; Cloudflare (flattening), Alibaba
// Cloud and Spaceship take it.
func TestDNSEnsureApexCNAME(t *testing.T) {
	zone := []Record{
		{ID: "soa", Name: "example.com", Type: "SOA", Value: "ns1.example.net. admin.example.com. 1 7200 3600 86400 300"},
		{ID: "ns1", Name: "example.com", Type: "NS", Value: "ns1.example.net"},
		{ID: "a1", Name: "example.com", Type: "A", Value: "192.0.2.1"},
	}
	for _, p := range []ID{AWS, GCP, GoDaddy, NameCom} {
		m := &memDNS{recs: append([]Record(nil), zone...)}
		r := ensure(t, m, p, false, false, "@:CNAME:target.example.net")
		if !errors.Is(r.err, ErrInvalidInput) || !strings.Contains(r.err.Error(), "does not take a CNAME at the zone apex") || m.writes() != 0 {
			t.Errorf("%s: %v, calls %v", p, r.err, m.calls)
		}
	}
	if _, err := NormalizeRecordSpecs("example.com", AWS, specs(t, "www:CNAME:target.example.net"), nil, nil); err != nil {
		t.Errorf("a CNAME below the apex: %v", err)
	}
	for _, p := range []ID{Cloudflare, Aliyun, Spaceship} {
		if _, err := NormalizeRecordSpecs("example.com", p, specs(t, "@:CNAME:target.example.net"), nil, nil); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// An apex CNAME asking for proxied=true off Cloudflare is only reported as
// skipped and never written, so the apex refusal does not apply to it: the
// other records of the input are written.
func TestDNSEnsureSkippedApexCNAMENotRefused(t *testing.T) {
	for _, p := range []ID{AWS, GCP, GoDaddy, NameCom} {
		m := &memDNS{}
		r := ensure(t, m, p, false, false, "@:CNAME:target.example.net:300:true", "www:A:192.0.2.9")
		if r.err != nil || dnsActions(r.changes) != "dns-record/@/CNAME=skipped dns-record/www/A=created" || m.writes() != 1 {
			t.Errorf("%s: %s, %v, calls %v", p, dnsActions(r.changes), r.err, m.calls)
		}
	}
	// proxied=false is no skip: the CNAME is refused.
	if r := ensure(t, &memDNS{}, AWS, false, false, "@:CNAME:target.example.net:300:false"); !errors.Is(r.err, ErrInvalidInput) {
		t.Errorf("proxied=false: %v", r.err)
	}
}

// The zone's own NS records at the apex are not dns ensure's: a desired @ NS
// is a usage error before anything is read, on every platform; NS below the
// apex (a delegation) is written.
func TestDNSEnsureApexNS(t *testing.T) {
	zone := []Record{
		{ID: "ns1", Name: "example.com", Type: "NS", Value: "ns1.example.net"},
		{ID: "ns2", Name: "example.com", Type: "NS", Value: "ns2.example.net"},
	}
	for _, p := range []ID{Cloudflare, AWS, GCP, GoDaddy, Spaceship, NameCom, Aliyun} {
		m := &memDNS{recs: append([]Record(nil), zone...)}
		r := ensure(t, m, p, true, false, "@:NS:ns9.other.net")
		if !errors.Is(r.err, ErrInvalidInput) || !strings.Contains(r.err.Error(), "zone's own nameservers") || m.writes() != 0 {
			t.Errorf("%s: %v, calls %v", p, r.err, m.calls)
		}
	}
	m := &memDNS{recs: append([]Record(nil), zone...)}
	if r := ensure(t, m, Cloudflare, false, false, "sub:NS:ns9.other.net"); r.err != nil || m.calls[0] != "create:sub.example.com:NS:ns9.other.net" {
		t.Errorf("delegation: %v, %v", r.err, m.calls)
	}
}

// GoDaddy's limits on SRV records (a port from 1, a name of the form
// _service._proto[.owner]) are checked before anything is read, so a dry
// run refuses them as the run would, and no earlier record is written.
func TestDNSEnsureGoDaddySRVLimits(t *testing.T) {
	for _, recs := range [][]string{
		{"new:A:203.0.113.10", "_sip._tcp:SRV:10 5 0 sip.example.com"},
		{"new:A:203.0.113.10", "sip:SRV:10 5 5060 sip.example.com"},
		{"_sip:SRV:10 5 5060 sip.example.com"},
	} {
		for _, dry := range []bool{true, false} {
			m := &memDNS{}
			r := ensure(t, m, GoDaddy, false, dry, recs...)
			if !errors.Is(r.err, ErrInvalidInput) || m.writes() != 0 || len(r.changes) != 0 {
				t.Errorf("%v dry=%v: %v, changes %v, calls %v", recs, dry, r.err, dnsActions(r.changes), m.calls)
			}
		}
	}
	// Elsewhere, and on GoDaddy with a port and a name it takes, they pass.
	if _, err := NormalizeRecordSpecs("example.com", Cloudflare, specs(t, "sip:SRV:10 5 0 sip.example.com"), nil, nil); err != nil {
		t.Errorf("Cloudflare: %v", err)
	}
	if _, err := NormalizeRecordSpecs("example.com", GoDaddy, specs(t, "_sip._tcp.voice:SRV:10 5 5060 sip.example.com"), nil, nil); err != nil {
		t.Errorf("GoDaddy: %v", err)
	}
	if _, err := CheckRecord(RecordCheck{Platform: GoDaddy, Types: []string{"SRV"}, Type: "SRV", Value: "10 5 0 sip.example.com", New: true}); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "not 0") {
		t.Errorf("CheckRecord port 0 = %v", err)
	}
}

// A TTL outside the range of the platform is refused before anything is
// read, so a dry run refuses it as the run would.
func TestDNSEnsureTTLRange(t *testing.T) {
	for _, dry := range []bool{true, false} {
		m := &memDNS{}
		r := ensure(t, m, Spaceship, false, dry, "new:A:203.0.113.10", "www:A:203.0.113.10:7200")
		if !errors.Is(r.err, ErrInvalidInput) || !strings.Contains(r.err.Error(), "ttl 7200 cannot be set on spaceship, which takes 60 to 3600 seconds") || m.writes() != 0 {
			t.Errorf("dry=%v: %v, calls %v", dry, r.err, m.calls)
		}
	}
	if r := ensure(t, &memDNS{}, Spaceship, false, false, "www:A:203.0.113.10:3600"); r.err != nil {
		t.Errorf("ttl 3600: %v", r.err)
	}
	if r := ensure(t, &memDNS{}, AWS, false, false, "www:A:203.0.113.10:7200"); r.err != nil {
		t.Errorf("ttl 7200 on aws: %v", r.err)
	}
}

// Values compare in their normal form without losing the case of what is
// case sensitive (base64 keys, ech, dohpath, a NAPTR regexp), while host
// names, hex, addresses, parameter keys and NAPTR flags and services
// compare without case.
func TestCompareValueKeepsCaseSensitiveFields(t *testing.T) {
	differ := [][3]string{
		{"IPSECKEY", "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==", "10 1 2 192.0.2.38 aqnru3mg7tvto2bkr47usntb102ufjtugbo6bsgvgqt4aq=="},
		{"DNSKEY", "257 3 13 AbCd", "257 3 13 aBcD"},
		{"CERT", "PKIX 0 0 MIIBszCC", "PKIX 0 0 miibszcc"},
		{"HTTPS", "1 . alpn=h2 ech=AEX+DQBB", "1 . alpn=h2 ech=aex+dqbb"},
		{"HTTPS", "1 . dohpath=/Query{?dns}", "1 . dohpath=/query{?dns}"},
		{"NAPTR", `100 10 "U" "E2U+sip" "!^.*$!sip:Alice@example.com!" .`, `100 10 "U" "E2U+sip" "!^.*$!sip:alice@example.com!" .`},
	}
	for _, c := range differ {
		if compareValue(c[0], c[1], nil) == compareValue(c[0], c[2], nil) {
			t.Errorf("%s %q and %q compare equal", c[0], c[1], c[2])
		}
	}
	same := [][3]string{
		{"HTTPS", "1 SVC.Example.NET. ALPN=h2 ipv6hint=2001:DB8::1", `1 svc.example.net alpn="h2" ipv6hint=2001:db8::1`},
		{"NAPTR", `100 10 "s" "sip+d2u" "" _SIP._udp.Example.com.`, `100 10 "S" "SIP+D2U" "" _sip._udp.example.com`},
		{"CERT", "PKIX 0 0 MIIBszCC", "1 0 0 MIIBszCC"},
		{"DS", "12345 13 2 " + strings.Repeat("AB", 32), "12345 13 2 " + strings.Repeat("ab", 32)},
		{"IPSECKEY", "10 3 2 GW.Example.com. AQNR", "10 3 2 gw.example.com AQNR"},
		{"SSHFP", "4 2 " + strings.Repeat("CD", 32), "4 2 " + strings.Repeat("cd", 32)},
	}
	for _, c := range same {
		if a, b := compareValue(c[0], c[1], nil), compareValue(c[0], c[2], nil); a != b {
			t.Errorf("%s: %q != %q", c[0], a, b)
		}
	}
}

// Records that cannot work are refused before the zone is read, and a name
// that may be outside the zone is asked for in full.
func TestDNSEnsureRefusesTargets(t *testing.T) {
	for in, want := range map[string]string{
		"www:CNAME:www.example.com":  "the CNAME record of www.example.com points to itself",
		"@:ALIAS:example.com":        "points to itself",
		"www:CNAME:203.0.113.10":     "an address goes into an A or AAAA record",
		"@:MX:10 203.0.113.10":       "an address goes into an A or AAAA record",
		"api.dev:A:203.0.113.10":     "write the whole name, api.dev.example.com",
		"_sip._tcp:SRV:1 1 5060 web": "",
	} {
		var notes []string
		warn := func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }
		s, err := ParseRecordSpec(in)
		if err == nil {
			_, err = NormalizeRecordSpecs("example.com", "", []RecordSpec{s}, nil, warn)
		}
		if want == "" {
			if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "if web.example.com is meant") {
				t.Errorf("%s: %v, notes %q", in, err, notes)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
}
