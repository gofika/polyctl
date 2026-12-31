package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"
	sqladmin "google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// checkCase is a database one server may reach: app-prod by an egress allow
// rule, every other instance refused by an egress deny rule. db-1 is a Cloud
// SQL instance, db-vm a database on an instance.
func checkCase(h *gcpHarness) {
	prod := h.gce.addInstance("proj", "us-central1-a", "app-prod", "10.0.0.5", "203.0.113.5")
	prod.Tags = &compute.Tags{Items: []string{"app"}}
	prod.ServiceAccounts = []*compute.ServiceAccount{{Email: "app@acme-prod.iam.gserviceaccount.com"}}
	h.gce.addInstance("proj", "us-central1-a", "app-dev", "10.0.0.6", "")
	h.gce.addInstance("proj", "us-central1-a", "db-vm", "10.0.0.20", "203.0.113.20")
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-1", IpAddresses: []*sqladmin.IpMapping{
		{Type: sqlPrimaryIP, IpAddress: "203.0.113.9"}, {Type: sqlPrivateIP, IpAddress: "10.0.0.9"}}})
	db := []string{"10.0.0.9/32", "10.0.0.20/32"}
	addRules(h,
		&compute.Firewall{Name: "app-to-db", Direction: dirEgress, Priority: 900, Allowed: tcpAllowed("5432"), SourceRanges: []string{"10.0.0.5/32"}, DestinationRanges: db},
		&compute.Firewall{Name: "no-db", Direction: dirEgress, Priority: 1000, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5432"}}}, DestinationRanges: db})
}

func runCheck(t *testing.T, h *gcpHarness, args ...string) firewallCheck {
	t.Helper()
	if err := h.run(append([]string{"compute", "firewall", "check"}, args...)...); err != nil {
		t.Fatalf("check %v: %v\n%s", args, err, h.stderr.String())
	}
	var out firewallCheck
	h.jsonOut(&out)
	return out
}

// outcome is a check in short: the verdict, then each step with the rule
// that decides.
func outcome(o firewallCheck) string {
	parts := []string{o.Verdict}
	for _, s := range o.Steps {
		by := "?"
		if s.DecidedBy != nil {
			by = s.DecidedBy.Name
		}
		parts = append(parts, s.Direction+" "+s.Instance+" "+s.Verdict+" "+by)
	}
	return strings.Join(parts, "; ")
}

func TestFirewallCheck(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	addRules(h,
		&compute.Firewall{Name: "db-from-app", Allowed: tcpAllowed("5432"), SourceTags: []string{"app"}},
		&compute.Firewall{Name: "db-from-sa", Priority: 1100, Allowed: tcpAllowed("5433"), SourceServiceAccounts: []string{"app@acme-prod.iam.gserviceaccount.com"}},
		&compute.Firewall{Name: "web", Allowed: tcpAllowed("443"), SourceRanges: []string{"198.51.100.0/24"}, DestinationRanges: []string{"10.0.0.5/32"}})
	h.gce.instance("us-central1-a", "db-vm").NetworkInterfaces[0].AliasIpRanges = []*compute.AliasIpRange{{IpCidrRange: "10.0.0.32/28"}}
	h.gce.instance("us-central1-a", "app-prod").NetworkInterfaces[0].AliasIpRanges = []*compute.AliasIpRange{{IpCidrRange: "10.0.0.50/32"}}
	other := apiBase + "projects/proj/global/networks/other"
	dev := h.gce.instance("us-central1-a", "app-dev")
	dev.NetworkInterfaces = append(dev.NetworkInterfaces, &compute.NetworkInterface{Name: "nic1", Network: other, NetworkIP: "10.0.0.100"})
	addRules(h,
		&compute.Firewall{Name: "no-alias", Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5434"}}}, SourceRanges: []string{"0.0.0.0/0"}, DestinationRanges: []string{"10.0.0.36/32"}},
		&compute.Firewall{Name: "db-5434", Allowed: tcpAllowed("5434"), SourceRanges: []string{"10.0.0.0/8"}},
		&compute.Firewall{Name: "other-web", Network: other, Allowed: tcpAllowed("80"), SourceRanges: []string{"0.0.0.0/0"}})
	const implied = "implied-deny-ingress"
	for _, tc := range []struct {
		src, dst, port, want string
	}{
		// Cloud SQL: the rules of the source alone, for its private address.
		{"app-prod", "db-1", "tcp:5432", "allowed; egress app-prod allowed app-to-db"},
		{"app-dev", "db-1", "tcp:5432", "denied; egress app-dev denied no-db"},
		{"app-dev", "10.0.0.9", "5432", "denied; egress app-dev denied no-db"},
		{"app-dev", "db-1", "tcp:3306", "allowed; egress app-dev allowed implied-allow-egress"},
		// Two instances: both ends, the source tag and account decided.
		{"app-prod", "db-vm", "tcp:5432", "allowed; egress app-prod allowed app-to-db; ingress db-vm allowed db-from-app"},
		{"app-dev", "db-vm", "tcp:5432", "denied; egress app-dev denied no-db; ingress db-vm denied " + implied},
		{"app-prod", "db-vm", "tcp:5433", "allowed; egress app-prod allowed implied-allow-egress; ingress db-vm allowed db-from-sa"},
		{"10.0.0.6", "10.0.0.20", "tcp:5433", "denied; egress app-dev allowed implied-allow-egress; ingress db-vm denied " + implied},
		// By their external addresses, tags do not count, nor do the ranges
		// of internal ones.
		{"app-prod", "203.0.113.20", "tcp:5432", "denied; egress app-prod allowed implied-allow-egress; ingress db-vm denied " + implied},
		{"203.0.113.5", "db-vm", "tcp:5432", "denied; egress app-prod allowed implied-allow-egress; ingress db-vm denied " + implied},
		{"203.0.113.5", "db-1", "tcp:5432", "allowed; egress app-prod allowed app-to-db"},
		// An internal destination is reached inside, whatever names the source.
		{"203.0.113.5", "10.0.0.20", "tcp:5432", "allowed; egress app-prod allowed app-to-db; ingress db-vm allowed db-from-app"},
		// An alias IP address and a second interface are the instance's too;
		// a source tag does not match an alias.
		{"app-dev", "10.0.0.36", "tcp:5434", "denied; egress app-dev allowed implied-allow-egress; ingress db-vm denied no-alias"},
		{"app-dev", "db-vm", "tcp:5434", "allowed; egress app-dev allowed implied-allow-egress; ingress db-vm allowed db-5434"},
		{"10.0.0.50", "db-vm", "tcp:5432", "denied; egress app-prod denied no-db; ingress db-vm denied " + implied},
		{"198.51.100.7", "10.0.0.100", "80", "allowed; ingress app-dev allowed other-web"},
		// From the internet: the destination range is the instance's
		// internal address.
		{"198.51.100.7", "app-prod", "443", "allowed; ingress app-prod allowed web"},
		{"198.51.100.7", "db-vm", "443", "denied; ingress db-vm denied " + implied},
		{"198.51.100.7", "db-vm", "tcp:5432", "denied; ingress db-vm denied " + implied},
		{"app-dev", "app-dev", "22", "allowed"},
		{"app-dev", "169.254.169.254", "80", "allowed"},
	} {
		o := runCheck(t, h, tc.src, tc.dst, "--port", tc.port)
		if got := outcome(o); got != tc.want {
			t.Errorf("%s -> %s %s: %s\nwant %s\nnotes %q", tc.src, tc.dst, tc.port, got, tc.want, o.Notes)
		}
	}
	if w := h.gce.firewallWrites(); len(w) != 0 {
		t.Errorf("check wrote %v", w)
	}

	o := runCheck(t, h, "app-prod", "db-1", "--port", "tcp:5432")
	if o.Port != "tcp:5432" || o.Source.Kind != "instance" || o.Source.Address != "10.0.0.5" || o.Source.Network != "default" ||
		o.Destination.Kind != "cloud_sql" || o.Destination.Name != "db-1" || o.Destination.Address != "10.0.0.9" || len(o.Notes) != 0 {
		t.Errorf("ends = %+v", o)
	}
	var results []string
	for _, r := range o.Steps[0].Rules {
		results = append(results, r.Name+" "+r.Result)
	}
	if !slices.Equal(results, []string{"app-to-db decides", "no-db not_reached", "implied-allow-egress not_reached"}) {
		t.Errorf("rules = %v", results)
	}
	if r := o.Steps[0].Rules[0]; !slices.Equal(r.Destinations, []string{"10.0.0.9/32", "10.0.0.20/32"}) || !slices.Equal(r.Conditions, []string{"source 10.0.0.5/32"}) {
		t.Errorf("rule = %+v", r)
	}
}

// What polyctl cannot tell makes the verdict unknown only where it matters.
func TestFirewallCheckUnknown(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	addRules(h, &compute.Firewall{Name: "from-app", Allowed: tcpAllowed("80"), SourceTags: []string{"app"}})
	expect := func(want, note string, args ...string) {
		t.Helper()
		o := runCheck(t, h, args...)
		if got := outcome(o); got != want || !strings.Contains(strings.Join(o.Notes, "\n"), note) {
			t.Errorf("%v: %s\nwant %s\nnotes %q", args, got, want, o.Notes)
		}
	}
	// An internal address that is no instance polyctl finds may have the tag;
	// an address of the internet does not.
	expect("unknown; ingress db-vm unknown ?", "also matches tag app", "10.0.0.77", "db-vm", "--port", "80")
	expect("denied; ingress db-vm denied implied-deny-ingress", "10.0.0.77 is not an instance polyctl finds", "10.0.0.77", "db-vm", "--port", "81")
	expect("denied; ingress db-vm denied implied-deny-ingress", "", "198.51.100.7", "db-vm", "--port", "80")
	expect("unknown; egress app-dev unknown ?", "TCP port 25", "app-dev", "198.51.100.7", "--port", "25")

	// app-dev has no external address: a rule for some addresses is unknown,
	// one for all of them is not.
	addRules(h, &compute.Firewall{Name: "some", Allowed: tcpAllowed("8080"), SourceRanges: []string{"198.51.100.0/24"}},
		&compute.Firewall{Name: "all", Allowed: tcpAllowed("8081"), SourceRanges: []string{"0.0.0.0/0"}})
	expect("unknown; egress app-dev allowed implied-allow-egress; ingress db-vm unknown ?", "app-dev has no external address", "app-dev", "203.0.113.20", "--port", "8080")
	expect("allowed; egress app-dev allowed implied-allow-egress; ingress db-vm allowed all", "", "app-dev", "203.0.113.20", "--port", "8081")

	// A policy before the VPC rules: a region never holds an internal
	// address, an FQDN may; goto_next goes on; inspection decides elsewhere.
	policy := func(rules ...*compute.FirewallPolicyRule) {
		for _, r := range rules {
			r.Direction = dirEgress
			r.Match.Layer4Configs = []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}}
		}
		h.gce.policies = map[string][]*compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy{"proj/app-prod": {
			{Type: "HIERARCHY", ShortName: "org-fw", Rules: rules}}}
	}
	prod := []string{"app-prod", "db-1", "--port", "tcp:5432"}
	policy(&compute.FirewallPolicyRule{Priority: 1, Action: "deny", RuleName: "geo", Match: &compute.FirewallPolicyRuleMatcher{DestRegionCodes: []string{"KP"}}},
		&compute.FirewallPolicyRule{Priority: 2, Action: "goto_next", RuleName: "next", Match: &compute.FirewallPolicyRuleMatcher{DestIpRanges: []string{"10.0.0.0/8"}}},
		&compute.FirewallPolicyRule{Priority: 3, Action: "deny", RuleName: "rest", Match: &compute.FirewallPolicyRuleMatcher{DestIpRanges: []string{"0.0.0.0/0"}}})
	expect("allowed; egress app-prod allowed app-to-db", "", prod...)
	policy(&compute.FirewallPolicyRule{Priority: 1, Action: "deny", RuleName: "names", Match: &compute.FirewallPolicyRuleMatcher{DestFqdns: []string{"db.example.com"}}})
	expect("unknown; egress app-prod unknown ?", "also matches fqdn db.example.com", prod...)
	// The same rule with the action the others lead to: the verdict is known,
	// which rule decides is not.
	policy(&compute.FirewallPolicyRule{Priority: 1, Action: "allow", RuleName: "names", Match: &compute.FirewallPolicyRuleMatcher{DestFqdns: []string{"db.example.com"}}})
	expect("allowed; egress app-prod allowed ?", "where it does not, VPC firewall rule app-to-db (priority 900, allow) decides, and the verdict is the same", prod...)
	policy(&compute.FirewallPolicyRule{Priority: 1, Action: "apply_security_profile_group", RuleName: "ips", SecurityProfileGroup: "groups/ips",
		Match: &compute.FirewallPolicyRuleMatcher{DestIpRanges: []string{"0.0.0.0/0"}}})
	expect("unknown; egress app-prod unknown ?", "layer 7 inspection", prod...)

	// Without the policies the rules that were read are not the whole answer.
	h.gce.fail["GET /projects/proj/zones/us-central1-a/instances/app-dev/getEffectiveFirewalls"] = fakeErr{403, "forbidden", "Required 'compute.instances.getEffectiveFirewalls' permission"}
	expect("unknown; egress app-dev unknown ?", "egress of app-dev: denied by the rules that were read", "app-dev", "db-1", "--port", "tcp:5432")
}

// Networks: the interfaces that share one are the ones checked; without one,
// a note says so, and network tags do not count.
func TestFirewallCheckNetworks(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	other := apiBase + "projects/proj/global/networks/other"
	h.gce.networks["proj/other"] = &compute.Network{Name: "other"}
	lone := h.gce.addInstance("proj", "us-central1-a", "lone", "10.0.0.5", "")
	lone.NetworkInterfaces[0].Network = other
	addRules(h,
		&compute.Firewall{Name: "other-from-app", Network: other, Allowed: tcpAllowed("80"), SourceTags: []string{"app"}},
		&compute.Firewall{Name: "other-from-dev", Network: other, Allowed: tcpAllowed("80"), SourceRanges: []string{"10.0.0.6/32"}})
	o := runCheck(t, h, "app-prod", "lone", "--port", "80")
	if outcome(o) != "denied; egress app-prod allowed implied-allow-egress; ingress lone denied implied-deny-ingress" || !strings.Contains(strings.Join(o.Notes, "\n"), "VPC peering or VPN") {
		t.Errorf("two networks: %s, %q", outcome(o), o.Notes)
	}
	// 10.0.0.5 is app-prod in one network and lone in the other: the network
	// of the other end tells which.
	if o := runCheck(t, h, "10.0.0.5", "db-vm", "--port", "80"); o.Source.Name != "app-prod" {
		t.Errorf("source = %+v", o.Source)
	}
	// A second interface of app-dev is in the network of lone.
	dev := h.gce.instance("us-central1-a", "app-dev")
	dev.NetworkInterfaces = append(dev.NetworkInterfaces, &compute.NetworkInterface{Name: "nic1", Network: other, NetworkIP: "10.0.0.66"})
	addRules(h, &compute.Firewall{Name: "other-from-nic1", Network: other, Allowed: tcpAllowed("80"), SourceRanges: []string{"10.0.0.66/32"}})
	o = runCheck(t, h, "app-dev", "lone", "--port", "80")
	if outcome(o) != "allowed; egress app-dev allowed implied-allow-egress; ingress lone allowed other-from-nic1" || o.Steps[0].Interface != "nic1" || len(o.Notes) != 0 {
		t.Errorf("shared network: %s, %+v", outcome(o), o)
	}
}

// An instance in a peered network is found by its address, and its own rules
// are checked too; one in a network that is not peered is another machine.
func TestFirewallCheckPeering(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	data := apiBase + "projects/proj/global/networks/data"
	h.gce.networks["proj/data"] = &compute.Network{Name: "data"}
	h.gce.addInstance("proj", "us-central1-a", "db-data", "10.0.0.40", "").NetworkInterfaces[0].Network = data
	addRules(h, &compute.Firewall{Name: "no-db-data", Network: data, Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5432"}}}, SourceRanges: []string{"0.0.0.0/0"}})
	args := []string{"app-dev", "10.0.0.40", "--port", "tcp:5432"}
	peer := func(state string) {
		h.gce.networks["proj/default"] = &compute.Network{Name: "default", Peerings: []*compute.NetworkPeering{{Name: "to-data", State: state, Network: data}}}
	}
	for _, state := range []string{"INACTIVE", "ACTIVE"} {
		peer(state)
		want := "allowed; egress app-dev allowed implied-allow-egress"
		if state == "ACTIVE" {
			want = "denied; egress app-dev allowed implied-allow-egress; ingress db-data denied no-db-data"
		}
		if o := runCheck(t, h, args...); outcome(o) != want {
			t.Errorf("%s: %s, want %s\n%q", state, outcome(o), want, o.Notes)
		}
	}
	delete(h.gce.networks, "proj/default")
	if o := runCheck(t, h, args...); len(o.Steps) != 1 || !strings.Contains(h.stderr.String(), "VPC peerings of network default were not read") {
		t.Errorf("not read: %s\n%s", outcome(o), h.stderr.String())
	}
}

// An address that moved to another instance since the last sync is that
// instance's.
func TestFirewallCheckStaleAddress(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	args := []string{"10.0.0.5", "db-1", "--port", "tcp:5432"}
	if o := runCheck(t, h, args...); o.Source.Name != "app-prod" {
		t.Fatalf("source = %+v", o.Source)
	}
	h.gce.instance("us-central1-a", "app-prod").NetworkInterfaces[0].NetworkIP = "10.0.0.8"
	h.gce.instance("us-central1-a", "app-dev").NetworkInterfaces[0].NetworkIP = "10.0.0.5"
	if o := runCheck(t, h, args...); o.Source.Name != "app-dev" || o.Source.Address != "10.0.0.5" {
		t.Errorf("source = %+v", o.Source)
	}
	delete(h.gce.instances, "proj/us-central1-a/app-dev")
	h.gce.addInstance("proj", "us-central1-a", "app-2", "10.0.0.5", "")
	if o := runCheck(t, h, args...); o.Source.Name != "app-2" {
		t.Errorf("source after a deletion = %+v", o.Source)
	}
}

func TestFirewallCheckTable(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	checkCase(h)
	if err := h.run("compute", "firewall", "check", "app-dev", "db-1", "--port", "tcp:5432"); err != nil {
		t.Fatal(err)
	}
	if got := h.stderr.String(); !strings.Contains(got, "tcp:5432 from app-dev to db-1\n") {
		t.Errorf("title = %q", got)
	}
	out := h.stdout.String()
	for _, want := range []string{"verdict            denied\n", "source             app-dev, 10.0.0.6, network default\n",
		"destination        db-1, 10.0.0.9, Cloud SQL\n", "egress of app-dev  denied by VPC firewall rule no-db (priority 1000, deny)\n",
		"not reached"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}

	h = newGCPHarness(t, app.Flags{Output: "yaml"}, nil)
	checkCase(h)
	if err := h.run("compute", "firewall", "check", "app-dev", "db-1", "--port", "tcp:5432"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); !strings.Contains(out, "verdict: denied\n") || !strings.Contains(out, "name: no-db\n") || !strings.Contains(out, "result: decides\n") {
		t.Errorf("yaml:\n%s", out)
	}
}

func TestFirewallCheckErrors(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	h.nonInteractive()
	for _, tc := range []struct {
		class, want string
		args        []string
	}{
		{"usage", "--port is required", []string{"app-prod", "db-1"}},
		{"usage", "<source> and <destination> are required", []string{"app-prod", "--port", "80"}},
		{"usage", "expected one port", []string{"app-prod", "db-1", "--port", "tcp:80-90"}},
		{"usage", "has no IPv6 address", []string{"2001:db8::7", "db-vm", "--port", "80"}},
		{"notfound", "no Cloud SQL instance of that name", []string{"app-prod", "nope", "--port", "80"}},
		{"notfound", `instance "nope"`, []string{"nope", "db-1", "--port", "80"}},
		{"notfound", "neither 198.51.100.7 nor 198.51.100.8 is an instance", []string{"198.51.100.7", "198.51.100.8", "--port", "80"}},
	} {
		if err := h.run(append([]string{"compute", "firewall", "check"}, tc.args...)...); err == nil || exitClass(err) != tc.class || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v = %s %v", tc.args, exitClass(err), err)
		}
	}
}

// A name two zones hold is told apart by the id: the command has no --zone.
func TestFirewallCheckAmbiguous(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	checkCase(h)
	h.gce.addInstance("proj", "us-central1-b", "app-dev", "10.0.0.7", "")
	h.nonInteractive()
	err := h.run("compute", "firewall", "check", "app-dev", "db-1", "--port", "80")
	if exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "the instance id") || strings.Contains(err.Error(), "--zone") {
		t.Errorf("two zones = %v", err)
	}
}

// On a terminal the ends are picked, or typed, and the port is asked.
func TestFirewallCheckAsks(t *testing.T) {
	h, _ := interactiveGCP(t, nil)
	checkCase(h)
	p := h.answer("instance", prompttest.Label("app-dev"), "cloud-sql", prompttest.Label("db-1"), "tcp:x", "tcp:5432")
	if o := runCheck(t, h); outcome(o) != "denied; egress app-dev denied no-db" {
		t.Errorf("picked: %s", outcome(o))
	}
	p.Done()
	if v := prompttest.Values(p.Find("Source of the traffic").Options); strings.Contains(v, "cloud-sql") {
		t.Errorf("sources offered: %s", v)
	}
	p = h.answer("address", "app", "198.51.100.7")
	if o := runCheck(t, h, "app-prod", "--port", "80"); o.Destination.Address != "198.51.100.7" || o.Verdict != verdictAllowed {
		t.Errorf("typed: %+v", o)
	}
	p.Done()
}
