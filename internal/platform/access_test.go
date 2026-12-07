package platform

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestBastionRoles(t *testing.T) {
	if r := BastionRoleFor(false); r.Name() != "polyctl-bastion-ssh" || r.Port != 22 {
		t.Errorf("linux = %+v %s", r, r.Name())
	}
	if r := BastionRoleFor(true); r.Name() != "polyctl-bastion-rdp" || r.Port != 3389 {
		t.Errorf("windows = %+v %s", r, r.Name())
	}
	rule, err := BastionSSH.Rule("203.0.113.7/32")
	if err != nil || rule.Protocol != "tcp" || rule.FromPort != 22 || rule.ToPort != 22 || rule.SourceKind != SourceIPv4 {
		t.Errorf("rule = %+v, %v", rule, err)
	}
}

func TestMakeIdentity(t *testing.T) {
	for _, c := range []struct{ user, host, want string }{
		{"akira", "mbp.local", "akira@mbp"},
		{`CORP\akira`, "PC-01", "akira@PC-01"},
		{"a b", "", "a-b@host"},
		{"", "h", "user@h"},
	} {
		if got := MakeIdentity(c.user, c.host); got != c.want {
			t.Errorf("MakeIdentity(%q, %q) = %q, want %q", c.user, c.host, got, c.want)
		}
	}
	if AccessOwner("akira@mbp") != "akira@mbp" || AccessOwner("web traffic") != "" || AccessOwner("a@b@c") != "" || AccessOwner("") != "" {
		t.Error("AccessOwner")
	}
}

func TestNewAccessSource(t *testing.T) {
	s := NewAccessSource("me@h", []netip.Addr{netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.7"), {}})
	if !reflect.DeepEqual(s.Sources, []string{"203.0.113.7/32", "2001:db8::5/128"}) {
		t.Errorf("sources = %v", s.Sources)
	}
}

func TestDiffAccess(t *testing.T) {
	me, bob := "me@h", "bob@pc"
	have := []AccessEntry{
		{Source: "198.51.100.1/32", Owner: me},  // my former IPv4: replaced
		{Source: "2001:db8::1/128", Owner: me},  // my IPv6, not detected now: kept
		{Source: "198.51.100.9/32", Owner: bob}, // another machine: kept
		{Source: "192.0.2.4/32", Owner: bob},    // shares my new address
		{Source: "10.0.0.0/8"},                  // added by hand: kept
	}
	d := DiffAccess(have, AccessSource{Owner: me, Sources: []string{"192.0.2.4/32"}})
	if len(d.Add) != 0 || len(d.Covered) != 1 || d.Covered[0].Owner != bob {
		t.Errorf("covered = %+v", d)
	}
	if len(d.Remove) != 1 || d.Remove[0].Source != "198.51.100.1/32" {
		t.Errorf("remove = %+v", d.Remove)
	}

	d = DiffAccess(have, AccessSource{Owner: me, Sources: []string{"203.0.113.7/32"}})
	if !reflect.DeepEqual(d.Add, []AccessEntry{{Source: "203.0.113.7/32", Owner: me}}) || len(d.Remove) != 1 || !d.Changes() {
		t.Errorf("replace = %+v", d)
	}
	got := d.Apply(have)
	want := []AccessEntry{have[1], have[2], have[3], have[4], {Source: "203.0.113.7/32", Owner: me}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("apply = %+v", got)
	}

	// Present already: nothing changes.
	d = DiffAccess(have, AccessSource{Owner: me, Sources: []string{"198.51.100.1/32", "2001:db8::1/128"}})
	if d.Changes() || len(d.Keep) != 2 {
		t.Errorf("unchanged = %+v", d)
	}
	// A new IPv6 address replaces the former one only.
	d = DiffAccess(have, AccessSource{Owner: me, Sources: []string{"198.51.100.1/32", "2001:db8::2/128"}})
	if len(d.Add) != 1 || len(d.Remove) != 1 || d.Remove[0].Source != "2001:db8::1/128" || len(d.Keep) != 1 {
		t.Errorf("ipv6 = %+v", d)
	}
}

func TestRuleAllows(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.7")
	for _, c := range []struct {
		r    SecurityGroupRule
		want bool
	}{
		{SecurityGroupRule{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "0.0.0.0/0"}, true},
		{SecurityGroupRule{Protocol: "tcp", FromPort: 1, ToPort: 1024, Source: "203.0.113.0/24"}, true},
		{SecurityGroupRule{Protocol: "all", FromPort: -1, ToPort: -1, Source: "203.0.113.7/32"}, true},
		{SecurityGroupRule{Protocol: "udp", FromPort: 22, ToPort: 22, Source: "0.0.0.0/0"}, false},
		{SecurityGroupRule{Protocol: "tcp", FromPort: 80, ToPort: 80, Source: "0.0.0.0/0"}, false},
		{SecurityGroupRule{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "198.51.100.0/24"}, false},
		{SecurityGroupRule{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "sg-0abc"}, false},
		{SecurityGroupRule{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "::/0"}, false},
	} {
		if got := RuleAllows(c.r, 22, a); got != c.want {
			t.Errorf("%+v = %v", c.r, got)
		}
	}
	groups := []SecurityGroup{{ID: "sg-1", Name: "web", Ingress: []SecurityGroupRule{{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "0.0.0.0/0"}}}}
	if AllowedBy(groups, 22, "203.0.113.7/32") != "web" || AllowedBy(groups, 3389, "203.0.113.7/32") != "" {
		t.Error("AllowedBy")
	}
}

func TestAccessMap(t *testing.T) {
	entries := []AccessEntry{{Source: "203.0.113.7/32", Owner: "me@h"}, {Source: "2001:db8::1/128", Owner: "bob@pc"}, {Source: "10.0.0.0/8"}}
	desc := FormatAccessMap(entries)
	if desc != "polyctl access: me@h=203.0.113.7/32 bob@pc=2001:db8::1/128" {
		t.Errorf("desc = %q", desc)
	}
	got := AccessEntriesOf([]string{"203.0.113.7/32", "2001:db8::1/128", "10.0.0.0/8"}, desc)
	if !reflect.DeepEqual(got, entries) {
		t.Errorf("entries = %+v", got)
	}
	if len(ParseAccessMap("allow ssh")) != 0 {
		t.Error("foreign description")
	}
	if !IsAccessMap(desc) || !IsAccessMap("polyctl access:") || IsAccessMap("allow ssh") {
		t.Error("IsAccessMap")
	}
	// Bounded: the earliest owners are left out until it fits.
	if got := FormatAccessMapWithin(entries, 100); got != desc {
		t.Errorf("within 100 = %q", got)
	}
	if got := FormatAccessMapWithin(entries, 40); got != "polyctl access: bob@pc=2001:db8::1/128" {
		t.Errorf("within 40 = %q", got)
	}
}
