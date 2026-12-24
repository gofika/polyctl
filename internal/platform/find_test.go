package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseFindQuery(t *testing.T) {
	for _, tc := range []struct {
		in, kind, value string
		bad             bool
		name            string
	}{
		{in: "203.0.113.10", kind: "ip", value: "203.0.113.10"},
		{in: " 10.0.1.100 ", kind: "ip", value: "10.0.1.100"},
		{in: "2001:DB8:0:0:0:0:0:1", kind: "ip", value: "2001:db8::1"},
		{in: "::ffff:192.0.2.1", kind: "ip", value: "192.0.2.1"},
		{in: "fe80::1%eth0", kind: "ip", value: "fe80::1"},
		{in: "MyDB.abc123.ap-east-1.RDS.amazonaws.com.", kind: "dns", value: "mydb.abc123.ap-east-1.rds.amazonaws.com"},
		{in: "net-lb-1234.elb.us-east-1.amazonaws.com", kind: "dns", value: "net-lb-1234.elb.us-east-1.amazonaws.com"},
		{in: "Web-1", kind: "dns", value: "web-1", name: "Web-1"},
		{in: "i-0abc1234def567890", kind: "dns", value: "i-0abc1234def567890"},
		{in: "db_main", kind: "dns", value: "db_main"},
		// What cannot be a DNS name can still be a resource name.
		{in: " prod API ", kind: "name", value: "prod API", name: "prod API"},
		{in: "team:web/blue@eu", kind: "name", value: "team:web/blue@eu"},
		{in: "数据库-1", kind: "name", value: "数据库-1"},
		{in: "example..com", kind: "name", value: "example..com"},
		{in: "web/24", kind: "name", value: "web/24"},
		{in: "web:80", kind: "name", value: "web:80"},
		{in: "arn:aws:elasticloadbalancing:us-east-1:111:loadbalancer/app/web/0a1b", kind: "name", value: "arn:aws:elasticloadbalancing:us-east-1:111:loadbalancer/app/web/0a1b"},
		{in: ".", kind: "name", value: "."},
		{in: "", bad: true},
		{in: "  ", bad: true},
		{in: "a\tb", bad: true},
		{in: "web\x00", bad: true},
		{in: "\xff\xfe", bad: true},
		{in: strings.Repeat("a", 257), bad: true},
		// An address in a form find does not take is not a name.
		{in: "10.0.0.1/24", bad: true},
		{in: "10.0.0.0/8", bad: true},
		{in: "2001:db8::/32", bad: true},
		{in: "10.0.0.1:80", bad: true},
		{in: "[2001:db8::1]:443", bad: true},
		{in: "https://[2001:db8::1]:8443/", bad: true},
		// Of a URL it is the host.
		{in: "https://www.example.com:8443/x", kind: "dns", value: "www.example.com"},
		{in: "http://203.0.113.10/", kind: "ip", value: "203.0.113.10"},
	} {
		q, err := ParseFindQuery(tc.in)
		if tc.bad {
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%q: err = %v, want invalid input", tc.in, err)
			}
			continue
		}
		if err != nil || string(q.Kind) != tc.kind || q.Value != tc.value {
			t.Errorf("%q = %+v, %v", tc.in, q, err)
		}
		if tc.name != "" && q.Name != tc.name {
			t.Errorf("%q: name = %q, want %q", tc.in, q.Name, tc.name)
		}
		if (q.Kind == FindIP) != (q.Name == "") {
			t.Errorf("%q: kind %s with name %q", tc.in, q.Kind, q.Name)
		}
	}
	if q, err := ParseFindQuery(strings.Repeat("é", 256)); err != nil || q.Kind != FindName {
		t.Errorf("256 characters = %+v, %v", q.Kind, err)
	}
}

func TestMatchResourceName(t *testing.T) {
	for _, tc := range []struct {
		query, id, name string
		field, how      string
	}{
		{query: "web-1", id: "i-0abc", name: "web-1", field: MatchedName, how: MatchExact},
		{query: "WEB-1", id: "i-0abc", name: "Web-1", field: MatchedName, how: MatchExact},
		{query: "web", id: "i-0abc", name: "prod-Web-1", field: MatchedName, how: MatchPartial},
		{query: "prod api", id: "i-0abc", name: "Prod API (blue)", field: MatchedName, how: MatchPartial},
		{query: "I-0ABC", id: "i-0abc", name: "web-1", field: MatchedID, how: MatchExact},
		// The id wins over a name that equals it.
		{query: "i-0abc", id: "i-0abc", name: "i-0abc", field: MatchedID, how: MatchExact},
		// An id never matches in part, as the name of a resource without
		// one either: the id or an address standing in for it.
		{query: "i-0a", id: "i-0abc", name: "web-1"},
		{query: "i-0a", id: "i-0abc", name: "i-0abc"},
		{query: "203.0", id: "eipalloc-1", name: "203.0.113.10"},
		{query: "web", id: "i-0abc", name: ""},
		{query: "db", id: "i-0abc", name: "web-1"},
		{query: " ", id: "i-0abc", name: " "},
	} {
		field, how, ok := MatchResourceName(tc.query, tc.id, tc.name)
		if field != tc.field || how != tc.how || ok != (tc.field != "") {
			t.Errorf("%q on %q/%q = %q, %q, %v; want %q, %q", tc.query, tc.id, tc.name, field, how, ok, tc.field, tc.how)
		}
	}
}

func TestFindQueryMatchResource(t *testing.T) {
	for _, tc := range []struct {
		query, id, name string
		more            []string
		field, how      string
		matched         string
	}{
		{query: "web-1", id: "i-1", name: "Web-1", field: MatchedName, how: MatchExact},
		// The dot a DNS name may end with is not a part of a name.
		{query: "web-1.", id: "i-1", name: "web-1", field: MatchedName, how: MatchExact},
		{query: "web.", id: "i-1", name: "prod-web-1", field: MatchedName, how: MatchPartial},
		{query: "i-1.", id: "i-1", name: "web", field: MatchedID, how: MatchExact},
		// A name that ends with the dot matches as it is.
		{query: "web-1.", id: "i-1", name: "web-1.", field: MatchedName, how: MatchExact},
		// A query that cannot be a DNS name keeps its dot.
		{query: "prod api.", id: "i-1", name: "prod api"},
		// The other names a row is listed under.
		{query: "nat-egress", id: "eip-1", name: "47.1.2.3", more: []string{"NAT-egress"}, field: MatchedName, how: MatchExact, matched: "NAT-egress"},
		{query: "nat", id: "eip-1", name: "47.1.2.3", more: []string{"nat-egress"}, field: MatchedName, how: MatchPartial, matched: "nat-egress"},
		{query: "47.1", id: "eip-1", name: "47.1.2.3", more: []string{"nat-egress"}},
		{query: "eip-1", id: "eip-1", name: "47.1.2.3", more: []string{"nat-egress"}, field: MatchedID, how: MatchExact},
		// An exact match wins over a partial one, the name of the row over
		// the other names.
		{query: "shop", id: "1", name: "fr-shop-443", more: []string{"shop"}, field: MatchedName, how: MatchExact, matched: "shop"},
		{query: "shop", id: "1", name: "fr-shop-443", more: []string{"shop-frontend"}, field: MatchedName, how: MatchPartial},
		{query: "shop", id: "1", name: "shop", more: []string{"shop"}, field: MatchedName, how: MatchExact},
		{query: "shop", id: "1", name: "fr-1", more: []string{"", "other"}},
	} {
		q, err := ParseFindQuery(tc.query)
		if err != nil {
			t.Fatalf("%q: %v", tc.query, err)
		}
		field, how, matched, ok := q.MatchResource(tc.id, tc.name, tc.more...)
		if field != tc.field || how != tc.how || matched != tc.matched || ok != (tc.field != "") {
			t.Errorf("%q on %q/%q %v = %q, %q, %q, %v; want %q, %q, %q", tc.query, tc.id, tc.name, tc.more, field, how, matched, ok, tc.field, tc.how, tc.matched)
		}
	}
}

func TestIPAddrAndSet(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":            "10.0.0.1",
		"10.1.2.3/24":         "10.1.2.0/24",
		"10.2.3.4/32":         "10.2.3.4",
		"2600:1900:4000::/96": "2600:1900:4000::/96",
		"::ffff:10.0.0.0/104": "10.0.0.0/8",
	} {
		r, ok := IPAddr(IPInternal, in)
		if !ok || r.Value != want {
			t.Errorf("%q = %v, %v; want %q", in, r, ok, want)
		}
	}
	for _, in := range []string{"", "/24", "nope"} {
		if _, ok := IPAddr(IPInternal, in); ok {
			t.Errorf("%q accepted", in)
		}
	}
	var s IPSet
	s.Add(IPInternal, "10.0.0.1", "", "10.0.0.1", "10.0.0.2")
	s.Add(IPExternal, "203.0.113.1")
	s.AddDNS("A.example.com.", "")
	if got := s.Values(IPInternal); len(got) != 2 {
		t.Errorf("internal = %v", got)
	}
	if got := s.Refs(); len(got) != 4 || got[3].Value != "a.example.com" {
		t.Errorf("refs = %v", got)
	}
}

func TestMatchedField(t *testing.T) {
	if MatchedField(IPDNS, ResDBInstance) != MatchedEndpoint || MatchedField(IPDNS, ResLoadBalancer) != MatchedDNSName ||
		MatchedField(IPInternal, ResInstance) != MatchedInternalIP || MatchedField(IPExternal, ResEIP) != MatchedExternalIP {
		t.Error("matched field mapping")
	}
}

func TestSyncRegions(t *testing.T) {
	ctx := context.Background()
	fn := func(fail map[string]error) func(context.Context, string) ([]Resource, error) {
		return func(_ context.Context, r string) ([]Resource, error) {
			if err := fail[r]; err != nil {
				return nil, err
			}
			return []Resource{{Type: ResInstance, ID: r}}, nil
		}
	}
	res, err := SyncRegions(ctx, []string{"a", "b", "c"}, 2, fn(nil))
	if err != nil || len(res) != 3 {
		t.Fatalf("all ok = %v, %v", res, err)
	}
	res, err = SyncRegions(ctx, []string{"a", "b", "c"}, 2, fn(map[string]error{"b": errors.New("dns failure")}))
	rse := AsRegionSyncError(err)
	if len(res) != 2 || rse == nil || len(rse.Failures) != 1 || rse.Failures[0].Region != "b" {
		t.Fatalf("partial = %v, %v", res, err)
	}
	res, err = SyncRegions(ctx, []string{"a", "b"}, 2, fn(map[string]error{
		"a": fmt.Errorf("%w: denied", ErrUnauthorized), "b": fmt.Errorf("%w: denied", ErrUnauthorized)}))
	if res != nil || !errors.Is(err, ErrUnauthorized) || AsRegionSyncError(err) != nil {
		t.Fatalf("all failed = %v, %v", res, err)
	}
}

// A region fn read in part (resources with a RegionSyncError) counts as
// one that worked: its resources are returned and its failures reported.
// A failure that is not Partial is reported under the region fn ran for,
// so the stored rows of that region are kept.
func TestSyncRegionsPartialRegion(t *testing.T) {
	ctx := context.Background()
	partial := func(_ context.Context, r string) ([]Resource, error) {
		return []Resource{{Type: ResInstance, ID: "i-" + r, ParentID: r}},
			&RegionSyncError{Failures: []RegionError{{Region: r + " (network interfaces)", Err: errors.New("denied"), Partial: true}}}
	}
	res, err := SyncRegions(ctx, []string{"a", "b"}, 2, func(ctx context.Context, r string) ([]Resource, error) {
		if r == "a" {
			return partial(ctx, r)
		}
		return []Resource{{Type: ResInstance, ID: "i-b", ParentID: "b"}}, nil
	})
	rse := AsRegionSyncError(err)
	if len(res) != 2 || rse == nil || len(rse.Failures) != 1 || rse.Failures[0].Region != "a (network interfaces)" || !rse.Failures[0].Partial {
		t.Fatalf("one partial region = %v, %v", res, err)
	}

	// Every region read in part: not "every region failed".
	res, err = SyncRegions(ctx, []string{"a", "b"}, 2, partial)
	rse = AsRegionSyncError(err)
	if len(res) != 2 || rse == nil || len(rse.Failures) != 2 || strings.Contains(err.Error(), "every region failed") {
		t.Fatalf("every region partial = %v, %v", res, err)
	}

	// Some resources of a region could not be read: the region is the
	// failure (its rows are kept), under its own name.
	res, err = SyncRegions(ctx, []string{"a", "b"}, 2, func(_ context.Context, r string) ([]Resource, error) {
		return []Resource{{Type: ResLoadBalancer, ID: "lb-" + r, ParentID: r}},
			&RegionSyncError{Failures: []RegionError{{Region: "lb-x" + r, Err: errors.New("throttled")}}}
	})
	rse = AsRegionSyncError(err)
	if len(res) != 2 || rse == nil || len(rse.Failures) != 2 || rse.Failures[0].Region != "a" || rse.Failures[0].Partial ||
		!strings.Contains(rse.Failures[0].Err.Error(), "lb-xa: throttled") {
		t.Fatalf("partly read regions = %v, %v", res, err)
	}
}

func TestFindMatchHolds(t *testing.T) {
	m := &FindMatch{Matched: "10.1.2.7"}
	if !m.Holds("10.1.2.7") || !m.Holds("10.1.2.0/24") || m.Holds("10.1.3.0/24") || m.Holds("") {
		t.Error("holds by address")
	}
	m.Matched = "2600:1900:4000:1::/96"
	if !m.Holds("2600:1900:4000:1::/96") || m.Holds("10.0.0.1") {
		t.Error("holds by prefix")
	}
}
