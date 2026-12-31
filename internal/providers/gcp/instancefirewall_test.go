package gcp

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
)

const defaultNetworkURL = apiBase + "projects/proj/global/networks/default"

func tcpAllowed(ports ...string) []*compute.FirewallAllowed {
	return []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: ports}}
}

// addRules adds VPC firewall rules to the fake: ingress, priority 1000
// and network default unless they say otherwise.
func addRules(h *gcpHarness, rules ...*compute.Firewall) {
	for _, fw := range rules {
		if fw.Priority == 0 {
			fw.Priority = 1000
		}
		if fw.Direction == "" {
			fw.Direction = dirIngress
		}
		if fw.Network == "" {
			fw.Network = defaultNetworkURL
		}
		h.gce.firewalls["proj/"+fw.Name] = fw
	}
}

// appProd sets up the case of app-prod: three rules let tcp:10800 in, one
// for its network tag and two for every instance; a deny rule, a rule for
// another tag, a disabled rule and a rule of another network do not.
func appProd(h *gcpHarness) *compute.Instance {
	in := h.gce.addInstance("proj", "us-central1-a", "app-prod", "10.128.0.9", "34.1.2.3")
	in.Tags = &compute.Tags{Items: []string{"allow-user-socks", "http-server"}}
	in.ServiceAccounts = []*compute.ServiceAccount{{Email: "worker@proj.iam.gserviceaccount.com"}}
	addRules(h,
		&compute.Firewall{Name: "allow-user-socks", Allowed: tcpAllowed("10800"),
			SourceRanges: []string{"10.20.31.14", "10.20.31.44", "10.20.112.2"}, TargetTags: []string{"allow-user-socks"}},
		&compute.Firewall{Name: "lb-health-check", Allowed: tcpAllowed(),
			SourceRanges: []string{"35.191.0.0/16", "130.211.0.0/22", "10.22.31.0/24", "10.20.31.0/24"}},
		&compute.Firewall{Name: "allow-health-check", Allowed: tcpAllowed(),
			SourceRanges: []string{"130.211.0.0/22", "35.191.0.0/16", "34.96.0.0/20", "34.127.192.0/18"}},
		&compute.Firewall{Name: "deny-smb", Priority: 100, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"135-139", "445"}}},
			SourceRanges: []string{"0.0.0.0/0"}},
		&compute.Firewall{Name: "web-only", Allowed: tcpAllowed("10800"), SourceRanges: []string{"0.0.0.0/0"}, TargetTags: []string{"web"}},
		&compute.Firewall{Name: "worker-sa", Allowed: tcpAllowed("22"), SourceRanges: []string{"35.235.240.0/20"},
			TargetServiceAccounts: []string{"worker@proj.iam.gserviceaccount.com"}},
		&compute.Firewall{Name: "old-socks", Allowed: tcpAllowed("10800"), SourceRanges: []string{"0.0.0.0/0"}, Disabled: true,
			TargetTags: []string{"allow-user-socks"}},
		&compute.Firewall{Name: "other-net", Network: apiBase + "projects/proj/global/networks/other", Allowed: tcpAllowed("10800"),
			SourceRanges: []string{"0.0.0.0/0"}},
	)
	return in
}

func runFirewall(t *testing.T, h *gcpHarness, args ...string) instanceFirewalls {
	t.Helper()
	if err := h.run(append([]string{"compute", "instance", "firewall", "app-prod"}, args...)...); err != nil {
		t.Fatalf("instance firewall %v: %v\n%s", args, err, h.stderr.String())
	}
	var out instanceFirewalls
	h.jsonOut(&out)
	if len(out.Interfaces) == 0 {
		t.Fatalf("no interfaces:\n%s", h.stdout.String())
	}
	return out
}

// ruleList is "stage/name" of each rule.
func ruleList(rules []effectiveRule) []string {
	var out []string
	for _, r := range rules {
		out = append(out, r.Stage+"/"+r.Name)
	}
	return out
}

var appProdAllowed = []string{"10.20.31.0/24", "10.20.112.2/32", "10.22.31.0/24", "34.96.0.0/20", "34.127.192.0/18", "35.191.0.0/16", "130.211.0.0/22"}

func TestInstanceFirewallVerdict(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	out := runFirewall(t, h, "--port", "tcp:10800")
	if out.Instance != "app-prod" || out.Direction != "ingress" || out.Port != "tcp:10800" || out.Project != "proj" || out.Zone != "us-central1-a" || out.Profile != "lab" {
		t.Fatalf("header = %+v", out)
	}
	n := out.Interfaces[0]
	if n.Name != "nic0" || n.Network != "default" || n.InternalIP != "10.128.0.9" || n.ExternalIP != "34.1.2.3" || !n.PoliciesRead || n.EnforcementOrder != "" {
		t.Fatalf("interface = %+v", n)
	}
	// deny-smb denies other ports, web-only targets another tag,
	// worker-sa another port, other-net another network.
	want := []string{"vpc_firewall/allow-health-check", "vpc_firewall/allow-user-socks", "vpc_firewall/lb-health-check", "implied/implied-deny-ingress"}
	if got := ruleList(n.Rules); !slices.Equal(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	socks := n.Rules[1]
	if socks.Target != "tag allow-user-socks" || socks.Action != "allow" || socks.Priority != 1000 ||
		!slices.Equal(socks.Protocols, []string{"tcp:10800"}) || !slices.Equal(socks.Sources, []string{"10.20.31.14", "10.20.31.44", "10.20.112.2"}) {
		t.Fatalf("allow-user-socks = %+v", socks)
	}
	if n.Rules[0].Target != "all instances" || !slices.Equal(n.Rules[0].Protocols, []string{"tcp"}) {
		t.Fatalf("allow-health-check = %+v", n.Rules[0])
	}
	if implied := n.Rules[3]; implied.Action != "deny" || implied.Priority != 65535 || !slices.Equal(implied.Sources, []string{"0.0.0.0/0"}) {
		t.Fatalf("implied = %+v", implied)
	}
	if got := ruleList(n.Disabled); !slices.Equal(got, []string{"vpc_firewall/old-socks"}) {
		t.Fatalf("disabled = %v", got)
	}
	v := n.Verdict
	if v == nil || !slices.Equal(v.Allowed, appProdAllowed) || !slices.Equal(v.Denied, []string{"0.0.0.0/0"}) || len(v.Inspected) != 0 || v.Partial || len(v.Notes) != 0 {
		t.Fatalf("verdict = %+v", v)
	}
	// The aliases of ParsePortSpec work, a port alone is tcp.
	out = runFirewall(t, h, "--port", "ssh")
	if out.Port != "tcp:22" || !slices.Contains(ruleList(out.Interfaces[0].Rules), "vpc_firewall/worker-sa") ||
		out.Interfaces[0].Rules[slices.Index(ruleList(out.Interfaces[0].Rules), "vpc_firewall/worker-sa")].Target != "service account worker@proj.iam.gserviceaccount.com" {
		t.Fatalf("--port ssh = %+v", out)
	}
	// A deny rule of a lower priority number takes the addresses first.
	out = runFirewall(t, h, "--port", "445")
	if v := out.Interfaces[0].Verdict; !slices.Equal(v.Allowed, []string{}) || !slices.Equal(v.Denied, []string{"0.0.0.0/0"}) {
		t.Fatalf("tcp:445 verdict = %+v", v)
	}
	if got := ruleList(out.Interfaces[0].Rules); got[0] != "vpc_firewall/deny-smb" {
		t.Fatalf("tcp:445 rules = %v", got)
	}
}

func TestInstanceFirewallAllRules(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	addRules(h, &compute.Firewall{Name: "egress-smtp", Direction: dirEgress, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"25"}}},
		DestinationRanges: []string{"0.0.0.0/0"}})
	n := runFirewall(t, h).Interfaces[0]
	want := []string{"vpc_firewall/deny-smb", "vpc_firewall/allow-health-check", "vpc_firewall/allow-user-socks", "vpc_firewall/lb-health-check",
		"vpc_firewall/worker-sa", "implied/implied-deny-ingress"}
	if got := ruleList(n.Rules); !slices.Equal(got, want) || n.Verdict != nil {
		t.Fatalf("rules = %v (verdict %+v), want %v", got, n.Verdict, want)
	}
	n = runFirewall(t, h, "--direction", "egress").Interfaces[0]
	if got := ruleList(n.Rules); !slices.Equal(got, []string{"vpc_firewall/egress-smtp", "implied/implied-allow-egress"}) ||
		!slices.Equal(n.Rules[0].Destinations, []string{"0.0.0.0/0"}) || n.Rules[0].Sources != nil {
		t.Fatalf("egress rules = %+v", n.Rules)
	}
}

func TestInstanceFirewallEgress(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	addRules(h,
		&compute.Firewall{Name: "no-smtp", Direction: dirEgress, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"25"}}},
			DestinationRanges: []string{"0.0.0.0/0"}},
		&compute.Firewall{Name: "smtp-inside", Direction: dirEgress, Priority: 900, Allowed: tcpAllowed("25"), DestinationRanges: []string{"10.0.0.0/8"}})
	out := runFirewall(t, h, "--port", "tcp:25", "--direction", "egress")
	v := out.Interfaces[0].Verdict
	if out.Direction != "egress" || !slices.Equal(v.Allowed, []string{"10.0.0.0/8"}) || !slices.Equal(v.Denied, []string{"0.0.0.0/0"}) ||
		v.Partial || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], "TCP port 25") {
		t.Fatalf("egress tcp:25 = %+v", v)
	}
	// Nothing denies 443: the implied rule allows every address.
	v = runFirewall(t, h, "--port", "443", "--direction", "egress").Interfaces[0].Verdict
	if !slices.Equal(v.Allowed, []string{"0.0.0.0/0"}) || !slices.Equal(v.Denied, []string{}) || len(v.Notes) != 0 {
		t.Fatalf("egress tcp:443 = %+v", v)
	}
}

func TestInstanceFirewallPolicies(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	socks := []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "tcp", Ports: []string{"10800"}}}
	rule := func(prio int64, action string, src []string, l4 []*compute.FirewallPolicyRuleMatcherLayer4Config) *compute.FirewallPolicyRule {
		return &compute.FirewallPolicyRule{Priority: prio, Action: action, Direction: dirIngress,
			Match: &compute.FirewallPolicyRuleMatcher{SrcIpRanges: src, Layer4Configs: l4}}
	}
	all := []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}}
	org := &compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{Type: "HIERARCHY", Name: "1234", ShortName: "org-fw", Rules: []*compute.FirewallPolicyRule{
		rule(20, "deny", []string{"34.96.0.0/20"}, all),
		rule(10, "goto_next", []string{"10.20.31.0/24"}, socks),
		rule(2147483647, "goto_next", []string{"0.0.0.0/0"}, all),
	}}
	org.Rules[0].RuleName = "no-34-96"
	lbOnly := rule(30, "allow", []string{"0.0.0.0/0"}, socks)
	lbOnly.TargetType = "INTERNAL_MANAGED_LB"
	off := rule(40, "allow", []string{"198.51.100.0/24"}, socks)
	off.Disabled = true
	org.Rules = append(org.Rules, lbOnly, off)
	netPol := &compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{Type: "NETWORK", Name: "net-pol", Priority: 1000, Rules: []*compute.FirewallPolicyRule{
		rule(100, "allow", []string{"203.0.113.0/24"}, socks),
		rule(200, "deny", []string{"10.20.112.2/32"}, socks),
	}}
	h.gce.policies = map[string][]*compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{"proj/app-prod": {netPol, org}}

	n := runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
	want := []string{"hierarchical_policy/", "hierarchical_policy/no-34-96", "hierarchical_policy/", "vpc_firewall/allow-health-check",
		"vpc_firewall/allow-user-socks", "vpc_firewall/lb-health-check", "network_policy/", "network_policy/", "implied/implied-deny-ingress"}
	if got := ruleList(n.Rules); !slices.Equal(got, want) || n.EnforcementOrder != orderAfterClassic {
		t.Fatalf("rules = %v (order %q), want %v", got, n.EnforcementOrder, want)
	}
	if n.Rules[0].Policy != "org-fw" || n.Rules[0].Priority != 10 || n.Rules[6].Policy != "net-pol" {
		t.Fatalf("policies = %+v", n.Rules)
	}
	if got := ruleList(n.Disabled); !slices.Equal(got, []string{"hierarchical_policy/", "vpc_firewall/old-socks"}) || n.Disabled[0].Priority != 40 {
		t.Fatalf("disabled = %+v", n.Disabled)
	}
	// 34.96.0.0/20 is denied by the organization; 203.0.113.0/24 is
	// allowed by the network policy, after the VPC firewall rules, which
	// allow 10.20.112.2 before its deny.
	wantAllowed := []string{"10.20.31.0/24", "10.20.112.2/32", "10.22.31.0/24", "34.127.192.0/18", "35.191.0.0/16", "130.211.0.0/22", "203.0.113.0/24"}
	if v := n.Verdict; !slices.Equal(v.Allowed, wantAllowed) || !slices.Equal(v.Denied, []string{"0.0.0.0/0"}) || v.Partial {
		t.Fatalf("verdict = %+v", v)
	}

	// The network policies first: its deny takes 10.20.112.2.
	h.gce.networks["proj/default"].NetworkFirewallPolicyEnforcementOrder = orderBeforeClassic
	n = runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
	if got := ruleList(n.Rules); got[3] != "network_policy/" || got[5] != "vpc_firewall/allow-health-check" || n.EnforcementOrder != orderBeforeClassic {
		t.Fatalf("rules = %v (order %q)", got, n.EnforcementOrder)
	}
	if v := n.Verdict; slices.Contains(v.Allowed, "10.20.112.2/32") || !slices.Contains(v.Allowed, "203.0.113.0/24") {
		t.Fatalf("verdict before classic = %+v", v)
	}

	// A network that cannot be read keeps the default order, with a note.
	h.gce.fail["GET /projects/proj/global/networks/default"] = fakeErr{403, "forbidden", "Required 'compute.networks.get' permission"}
	n = runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
	if v := n.Verdict; n.EnforcementOrder != orderAfterClassic || !v.Partial || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], "cannot read network default") {
		t.Fatalf("unreadable network: order %q, verdict %+v", n.EnforcementOrder, v)
	}
}

func TestInstanceFirewallPartial(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	addRules(h,
		&compute.Firewall{Name: "from-clients", Priority: 900, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp"}}, SourceTags: []string{"socks-client"}},
		&compute.Firewall{Name: "to-internal", Priority: 950, Allowed: tcpAllowed("10800"), SourceRanges: []string{"192.0.2.0/24"}, DestinationRanges: []string{"10.0.0.128/25", "10.0.0.8/32"}})
	h.gce.instance("us-central1-a", "app-prod").NetworkInterfaces[0].AliasIpRanges = []*compute.AliasIpRange{{IpCidrRange: "10.0.0.144/28"}}
	geo := &compute.FirewallPolicyRule{Priority: 5, Action: "deny", Direction: dirIngress, RuleName: "no-geo",
		Match: &compute.FirewallPolicyRuleMatcher{SrcRegionCodes: []string{"KP"}, Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}}}}
	h.gce.policies = map[string][]*compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{"proj/app-prod": {
		{Type: "HIERARCHY", ShortName: "org-fw", Rules: []*compute.FirewallPolicyRule{geo}}}}
	n := runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
	v := n.Verdict
	if !v.Partial || len(v.Notes) != 3 || !slices.Equal(v.Allowed, appProdAllowed) {
		t.Fatalf("verdict = %+v", v)
	}
	for i, want := range []string{"rule no-geo of hierarchical policy org-fw (priority 5, deny) also matches region KP",
		"VPC firewall rule from-clients (priority 900, deny) also matches tag socks-client",
		"VPC firewall rule to-internal (priority 950, allow) matches only when destination 10.0.0.128/25 or 10.0.0.8/32"} {
		if !strings.HasPrefix(v.Notes[i], want) {
			t.Fatalf("note %d = %q, want %q...", i, v.Notes[i], want)
		}
	}
	if r := n.Rules[slices.Index(ruleList(n.Rules), "vpc_firewall/from-clients")]; !slices.Equal(r.Sources, []string{"tag socks-client"}) {
		t.Fatalf("from-clients = %+v", r)
	}
	if r := n.Rules[slices.Index(ruleList(n.Rules), "vpc_firewall/to-internal")]; !slices.Equal(r.Conditions, []string{"destination 10.0.0.128/25 or 10.0.0.8/32"}) {
		t.Fatalf("to-internal = %+v", r)
	}
}

// The ranges a rule names for the instance's own end are compared with its
// internal address: the source ranges of an egress rule, the destination
// ranges of an ingress rule.
func TestInstanceFirewallOwnEnd(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.gce.addInstance("proj", "us-central1-a", "app-1", "10.0.0.5", "")
	h.gce.addInstance("proj", "us-central1-a", "app-2", "10.0.0.6", "")
	db := []string{"10.0.0.9/32"}
	addRules(h,
		&compute.Firewall{Name: "app-to-db", Direction: dirEgress, Priority: 900, Allowed: tcpAllowed("5432"), SourceRanges: []string{"10.0.0.5/32", "10.0.0.7/32"}, DestinationRanges: db},
		&compute.Firewall{Name: "no-db", Direction: dirEgress, Priority: 1000, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5432"}}}, DestinationRanges: db})
	for _, tc := range []struct {
		name   string
		rules  []string
		denied []string
	}{
		{"app-1", []string{"vpc_firewall/app-to-db", "vpc_firewall/no-db", "implied/implied-allow-egress"}, []string{}},
		{"app-2", []string{"vpc_firewall/no-db", "implied/implied-allow-egress"}, db},
	} {
		if err := h.run("compute", "instance", "firewall", tc.name, "--port", "tcp:5432", "--direction", "egress"); err != nil {
			t.Fatal(err)
		}
		var out instanceFirewalls
		h.jsonOut(&out)
		n := out.Interfaces[0]
		if v := n.Verdict; !slices.Equal(ruleList(n.Rules), tc.rules) || !slices.Equal(v.Denied, tc.denied) || v.Partial || len(v.Notes) != 0 {
			t.Errorf("%s: rules %v, verdict %+v", tc.name, ruleList(n.Rules), v)
		}
	}
	// Without --port the rule of the other instance is listed, with its
	// condition.
	if err := h.run("compute", "instance", "firewall", "app-2", "--direction", "egress"); err != nil || !strings.Contains(h.stdout.String(), "source 10.0.0.5/32 or 10.0.0.7/32") {
		t.Errorf("every rule = %v\n%s", err, h.stdout.String())
	}
	// Traffic app-2 forwards may come from an address the rule names.
	h.gce.instance("us-central1-a", "app-2").CanIpForward = true
	if err := h.run("compute", "instance", "firewall", "app-2", "--port", "tcp:5432", "--direction", "egress"); err != nil ||
		!strings.Contains(h.stdout.String(), "matches only when source 10.0.0.5/32 or 10.0.0.7/32, which polyctl does not check") {
		t.Errorf("forwarding = %v\n%s", err, h.stdout.String())
	}
}

// A rule for the address of a passthrough load balancer matches the traffic
// of its backends, of which the instance may be one; one for the address of
// a proxy matches nothing.
func TestInstanceFirewallForwardingRules(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.gce.addInstance("proj", "us-central1-a", "app-prod", "10.0.0.5", "")
	addRules(h, &compute.Firewall{Name: "to-lb", Allowed: tcpAllowed("10800"), SourceRanges: []string{"192.0.2.0/24"}, DestinationRanges: []string{"10.0.0.20/32"}})
	verdict := func(fr *compute.ForwardingRule) (string, *firewallVerdict) {
		t.Helper()
		h.gce.forwardingRules = map[string][]*compute.ForwardingRule{}
		if fr != nil {
			fr.Name, fr.Region, fr.IPAddress = "fr-1", "us-central1", cmp.Or(fr.IPAddress, "10.0.0.20")
			h.gce.forwardingRules["proj"] = []*compute.ForwardingRule{fr}
		}
		n := runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
		return ruleList(n.Rules)[0], n.Verdict
	}
	other := apiBase + "projects/proj/global/networks/other"
	for _, fr := range []*compute.ForwardingRule{nil, {LoadBalancingScheme: "INTERNAL_MANAGED", Target: apiBase + "projects/proj/regions/us-central1/targetHttpProxies/p"},
		{LoadBalancingScheme: "INTERNAL", IPAddress: "10.0.0.21"}, {LoadBalancingScheme: "INTERNAL", Network: other}} {
		if first, v := verdict(fr); first != "implied/implied-deny-ingress" || v.Partial {
			t.Errorf("%+v: first rule %s, verdict %+v", fr, first, v)
		}
	}
	for _, fr := range []*compute.ForwardingRule{{LoadBalancingScheme: "INTERNAL", Network: defaultNetworkURL},
		{LoadBalancingScheme: "EXTERNAL", Target: apiBase + "projects/proj/zones/us-central1-a/targetInstances/t"}} {
		if first, v := verdict(fr); first != "vpc_firewall/to-lb" || !v.Partial || !strings.Contains(strings.Join(v.Notes, "\n"), "matches only when destination 10.0.0.20/32") {
			t.Errorf("%+v: first rule %s, verdict %+v", fr, first, v)
		}
	}
	h.gce.fail["GET /projects/proj/aggregated/forwardingRules"] = fakeErr{403, "forbidden", "Required 'compute.forwardingRules.list' permission"}
	if first, v := verdict(nil); first != "vpc_firewall/to-lb" || !v.Partial {
		t.Errorf("not read: first rule %s, verdict %+v", first, v)
	}
}

func TestInstanceFirewallWithoutPermission(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	const call = "GET /projects/proj/zones/us-central1-a/instances/app-prod/getEffectiveFirewalls"
	h.gce.fail[call] = fakeErr{403, "forbidden", "Required 'compute.instances.getEffectiveFirewalls' permission for 'projects/proj/zones/us-central1-a/instances/app-prod'"}
	n := runFirewall(t, h, "--port", "tcp:10800").Interfaces[0]
	if v := n.Verdict; n.PoliciesRead || !v.Partial || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], "were not read") || !slices.Equal(v.Allowed, appProdAllowed) {
		t.Fatalf("fallback: policies read %v, verdict %+v", n.PoliciesRead, v)
	}
	if got := ruleList(n.Rules); len(got) != 4 || got[1] != "vpc_firewall/allow-user-socks" {
		t.Fatalf("fallback rules = %v", got)
	}
	// Without a verdict the reading says so on stderr.
	runFirewall(t, h)
	if !strings.Contains(h.stderr.String(), "warning: the firewall policies of nic0 of instance app-prod were not read") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
	// A disabled API is not a missing permission: no fallback.
	h.gce.fail[call] = fakeErr{403, "accessNotConfigured", "Compute Engine API has not been used in project proj before or it is disabled."}
	if err := h.run("compute", "instance", "firewall", "app-prod"); exitClass(err) != "auth" {
		t.Fatalf("disabled API: %v", err)
	}
}

func TestInstanceFirewallTable(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	appProd(h)
	if err := h.run("compute", "instance", "firewall", "app-prod", "--port", "tcp:10800"); err != nil {
		t.Fatal(err)
	}
	if got := h.stderr.String(); !strings.HasSuffix(got, "\n4 firewall rules match ingress tcp:10800 to app-prod, nic nic0\n") {
		t.Fatalf("heading = %q", got)
	}
	out := h.stdout.String()
	for _, want := range []string{
		"STAGE         PRIORITY  RULE                  ACTION  PROTOCOLS  SOURCES",
		"vpc firewall  1000      allow-user-socks      allow   tcp:10800  10.20.31.14, 10.20.31.44, 10.20.112.2",
		"implied       65535     implied-deny-ingress  deny    all        0.0.0.0/0",
		"\n1 disabled rule (not evaluated):\n",
		"\nVerdict for ingress tcp:10800 to app-prod:\nallowed from  " + strings.Join(appProdAllowed, ", ") + "\ndenied from   every other IPv4 address\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout lacks %q:\n%s", want, out)
		}
	}
}

func TestInstanceFirewallIPv6(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	in := appProd(h)
	in.NetworkInterfaces[0].StackType = "IPV4_IPV6"
	addRules(h, &compute.Firewall{Name: "socks-v6", Allowed: tcpAllowed("10800"), SourceRanges: []string{"2001:db8::/32"}})
	v := runFirewall(t, h, "--port", "tcp:10800").Interfaces[0].Verdict
	if !slices.Equal(v.Denied, []string{"0.0.0.0/0", "::/0"}) || v.Allowed[len(v.Allowed)-1] != "2001:db8::/32" || len(v.Allowed) != len(appProdAllowed)+1 {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestInstanceFirewallUsage(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	appProd(h)
	for _, args := range [][]string{{"--port", "tcp:1-2"}, {"--port", "icmp:8"}, {"--port", "gre:1"}, {"--port", "tcp:10800,10801"}, {"--direction", "sideways"}} {
		if err := h.run(append([]string{"compute", "instance", "firewall", "app-prod"}, args...)...); exitClass(err) != "usage" {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if out := runFirewall(t, h, "--port", "icmp"); out.Port != "icmp" {
		t.Fatalf("icmp = %+v", out)
	}
	h.rt.Flags.Offline = true
	if err := h.run("compute", "instance", "firewall", "app-prod"); exitClass(err) != "offline" {
		t.Fatalf("offline: %v", err)
	}
}

func TestSpanPrefixes(t *testing.T) {
	a := netip.MustParseAddr
	for _, c := range []struct {
		lo, hi string
		want   []string
	}{
		{"10.0.0.1", "10.0.0.6", []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"}},
		{"0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"10.0.0.0", "10.0.255.255", []string{"10.0.0.0/16"}},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"::/0"}},
		{"2001:db8::", "2001:db8::1", []string{"2001:db8::/127"}},
	} {
		var got []string
		for _, p := range spanPrefixes(ipSpan{a(c.lo), a(c.hi)}) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s-%s = %v, want %v", c.lo, c.hi, got, c.want)
		}
	}
	var spans []string
	for _, s := range splitSpans(false, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("2001:db8::/32")}) {
		spans = append(spans, s.lo.String()+"-"+s.hi.String())
	}
	if want := []string{"0.0.0.0-9.255.255.255", "10.0.0.0-10.0.255.255", "10.1.0.0-10.1.255.255", "10.2.0.0-10.255.255.255", "11.0.0.0-255.255.255.255"}; !slices.Equal(spans, want) {
		t.Fatalf("spans = %v, want %v", spans, want)
	}
}

func TestL4Matches(t *testing.T) {
	q := portQuery{proto: "tcp", port: 10800}
	for _, c := range []struct {
		e    l4Entry
		want bool
	}{
		{l4Entry{"tcp", nil}, true},
		{l4Entry{"6", []string{"10000-11000"}}, true},
		{l4Entry{"all", nil}, true},
		{l4Entry{"tcp", []string{"80", "443"}}, false},
		{l4Entry{"udp", nil}, false},
		{l4Entry{"TCP", []string{"10800"}}, true},
	} {
		if got := c.e.matches(q); got != c.want {
			t.Errorf("%v matches tcp:10800 = %v", c.e, got)
		}
	}
	if !(l4Entry{"icmp", nil}).matches(portQuery{proto: "icmp"}) || (l4Entry{"tcp", nil}).matches(portQuery{proto: "icmp"}) {
		t.Error("icmp")
	}
}
