package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// nicFixture is lua-vpn with the subnetworks of its region: default (IPv4
// only) and sub (dual-stack, external IPv6), and spare, a reserved
// standard tier address of the region.
func nicFixture(h *gcpHarness) {
	luaVPN(h)
	h.gce.mu.Lock()
	h.gce.subnets["proj/asia-east2"] = []*compute.Subnetwork{
		{Name: "default", Network: apiBase + "projects/proj/global/networks/default", IpCidrRange: "10.205.0.0/16"},
		{Name: "sub", Network: apiBase + "projects/proj/global/networks/sub", IpCidrRange: "10.205.112.0/24", StackType: stackIPv4IPv6, Ipv6AccessType: "EXTERNAL"},
	}
	h.gce.mu.Unlock()
	h.gce.addAddress("asia-east2", &compute.Address{Name: "spare", Address: "34.96.1.1", AddressType: addrExternal, NetworkTier: "STANDARD"})
}

// nicOf returns a copy of the interface nic of lua-vpn, as the fake holds
// it.
func nicOf(h *gcpHarness, nic string) compute.NetworkInterface {
	h.t.Helper()
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	ni := interfaceOf(h.gce.instances["proj/asia-east2-c/lua-vpn"], nic)
	if ni == nil {
		h.t.Fatalf("lua-vpn has no %s", nic)
	}
	return *ni
}

// nicUpdate runs instance nic update with args.
func (h *gcpHarness) nicUpdate(args ...string) error {
	h.t.Helper()
	return h.run(append([]string{"compute", "instance", "nic", "update"}, args...)...)
}

// The flow of the lua-vpn request: a dry run shows the stack type, the
// external IPv4 and the two static addresses that would go, and writes
// nothing; with --yes the interface is IPv4 only without an external IP,
// the addresses are deleted once Compute Engine reports them RESERVED,
// and address list shows them no more; the same command again is
// unchanged.
func TestNICUpdate(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.unassignLag = 2
	args := []string{"compute", "instance", "nic", "update", "lua-vpn", "nic1", "--zone", "asia-east2-c", "--no-external-ip", "--stack-type", "ipv4-only", "--release-ips"}
	if err := h.runDry(args...); err != nil {
		t.Fatalf("dry run: %v\n%s", err, h.stderr.String())
	}
	want := []string{
		"instance/lua-vpn/nic1/stack-type would_update IPV4_IPV6 -> IPV4_ONLY, removes IPv6 2600:1900:41a1:874::/96 (static lua-vpn-pub-ipv6-2)",
		"instance/lua-vpn/nic1/external-ip would_delete 34.96.243.6 (static lua-vpn-pub-ip2, premium tier) -> none",
		"address/lua-vpn-pub-ipv6-2 would_delete external IPv6, premium tier",
		"address/lua-vpn-pub-ip2 would_delete external IPv4, premium tier",
	}
	if got := rows(h.report()); !slices.Equal(got, want) {
		t.Errorf("dry run rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	if s := h.stderr.String(); !strings.Contains(s, "released      lua-vpn-pub-ipv6-2 (2600:1900:41a1:874::/96), lua-vpn-pub-ip2 (34.96.243.6)") ||
		strings.Contains(s, "billed") || strings.Contains(s, "ssh") {
		t.Errorf("dry run stderr:\n%s", s)
	}

	if err := h.run(append(args, "--yes")...); err != nil {
		t.Fatalf("run: %v\n%s", err, h.stderr.String())
	}
	rep := h.report()
	var ids []string
	for _, c := range rep.Changes {
		ids = append(ids, c.Resource+" "+string(c.Action)+" "+c.ID)
	}
	if want := []string{"instance/lua-vpn/nic1/stack-type updated ", "instance/lua-vpn/nic1/external-ip deleted ",
		"address/lua-vpn-pub-ipv6-2 deleted 2600:1900:41a1:874::/96", "address/lua-vpn-pub-ip2 deleted 34.96.243.6"}; !slices.Equal(ids, want) {
		t.Errorf("rows = %q, want %q", ids, want)
	}
	if got, want := h.gce.writes(), []string{"PATCH instances/lua-vpn/updateNetworkInterface", "POST instances/lua-vpn/deleteAccessConfig",
		"DELETE addresses/lua-vpn-pub-ipv6-2", "DELETE addresses/lua-vpn-pub-ip2"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	nic1 := nicOf(h, "nic1")
	if nic1.StackType != stackIPv4Only || len(nic1.AccessConfigs) != 0 || len(nic1.Ipv6AccessConfigs) != 0 || nic1.NetworkIP != "10.205.112.2" {
		t.Errorf("nic1 after the change: %+v", nic1)
	}
	if nic0 := nicOf(h, "nic0"); nic0.StackType != stackIPv4IPv6 || natConfig(&nic0).NatIP != "35.241.120.99" {
		t.Errorf("nic0 changed: %+v", nic0)
	}
	for _, n := range []string{"lua-vpn-pub-ip2", "lua-vpn-pub-ipv6-2"} {
		if h.gce.address("asia-east2", n) != nil {
			t.Errorf("address %s is still there", n)
		}
	}
	if a := h.gce.address("asia-east2", "lua-vpn-priv-ip-2"); a == nil || a.Status != addrInUse {
		t.Errorf("the internal address of nic1 = %+v; it stays in use", a)
	}
	if !strings.Contains(h.stderr.String(), "network interface nic1 of instance lua-vpn changed") {
		t.Errorf("stderr:\n%s", h.stderr.String())
	}

	if err := h.run("compute", "address", "list", "--region", "asia-east2"); err != nil {
		t.Fatal(err)
	}
	var list []addressView
	h.jsonOut(&list)
	if got := addressNames(list); !slices.Equal(got, []string{"lua-vpn-priv-ip-2", "spare"}) {
		t.Errorf("address list after the change = %v", got)
	}

	if err := h.run(append(args, "--yes")...); err != nil {
		t.Fatalf("again: %v", err)
	}
	if got, want := rows(h.report()), []string{"instance/lua-vpn/nic1/stack-type unchanged IPV4_ONLY", "instance/lua-vpn/nic1/external-ip unchanged none"}; !slices.Equal(got, want) {
		t.Errorf("again: rows = %q, want %q", got, want)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("again: writes %v", w)
	}
}

// Without --release-ips the unassigned static addresses stay reserved: a
// warning says the external IPv4 one is billed, a note covers the IPv6
// one, each with the command that deletes it.
func TestNICUpdateKeepsAddresses(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	if err := h.run("compute", "address", "list"); err != nil {
		t.Fatal(err)
	}
	// Compute Engine shows the addresses in use a while after the change.
	h.gce.unassignLag = 2
	if err := h.nicUpdate("lua-vpn", "nic1", "--no-external-ip", "--stack-type", "ipv4-only", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	s := h.stderr.String()
	for _, want := range []string{
		"warning: static address lua-vpn-pub-ip2 (34.96.243.6) stays reserved, and is billed while it is: polyctl gcp compute address delete lua-vpn-pub-ip2 --region asia-east2 --project proj --profile lab deletes it, or pass --release-ips",
		"note: static address lua-vpn-pub-ipv6-2 (2600:1900:41a1:874::/96) stays reserved: polyctl gcp compute address delete lua-vpn-pub-ipv6-2 --region asia-east2 --project proj --profile lab deletes it",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stderr lacks %q:\n%s", want, s)
		}
	}
	if w := h.gce.writes(); slices.ContainsFunc(w, func(c string) bool { return strings.Contains(c, "addresses/") }) {
		t.Errorf("an address was written: %v", w)
	}
	// The inventory holds them as the change leaves them.
	if err := h.run("compute", "address", "list", "--status", "reserved"); err != nil {
		t.Fatal(err)
	}
	var reserved []addressView
	h.jsonOut(&reserved)
	if got := addressNames(reserved); !slices.Equal(got, []string{"lua-vpn-pub-ip2", "lua-vpn-pub-ipv6-2", "spare"}) || !strings.Contains(h.stderr.String(), "(local inventory)") {
		t.Errorf("reserved = %v\n%s", got, h.stderr.String())
	}
	h.gce.mu.Lock()
	h.gce.unassignLag = 0
	clear(h.gce.lagging)
	h.gce.mu.Unlock()
	for _, n := range []string{"lua-vpn-pub-ip2", "lua-vpn-pub-ipv6-2"} {
		if a := h.gce.address("asia-east2", n); a == nil || a.Status != addrReserved {
			t.Errorf("address %s = %+v, want RESERVED", n, a)
		}
	}
}

// A change that fails after the command unassigned static addresses
// releases nothing: the error names each address that stays reserved,
// with its address delete command. When the new external IPv4 cannot be
// added after the old one was removed, the error says so and names the
// address to give back; the instance is read again for the inventory.
func TestNICUpdateFails(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	add := "POST /projects/proj/zones/asia-east2-c/instances/lua-vpn/addAccessConfig"
	h.gce.fail[add] = fakeErr{400, "badRequest", "The IP address 34.96.1.1 is already being used by another resource."}
	err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "spare", "--release-ips", "--yes")
	want := "network interface nic1 of instance lua-vpn has no external IPv4 now: run the same command again to go on, or pass --external-ip lua-vpn-pub-ip2 to give it its address back; " +
		"nothing was released: static address lua-vpn-pub-ip2 (34.96.243.6) stays reserved, polyctl gcp compute address delete lua-vpn-pub-ip2 --region asia-east2 --project proj --profile lab deletes it"
	if exitClass(err) != "general" || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("add fails = %v", err)
	}
	if a := h.gce.address("asia-east2", "lua-vpn-pub-ip2"); a == nil || a.Status != addrReserved {
		t.Errorf("lua-vpn-pub-ip2 = %+v", a)
	}
	h.gce.mu.Lock()
	calls := slices.Clone(h.gce.calls)
	h.gce.mu.Unlock()
	i := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, add) })
	if i < 0 || !slices.ContainsFunc(calls[i+1:], func(c string) bool {
		return strings.HasPrefix(c, "GET /projects/proj/zones/asia-east2-c/instances/lua-vpn")
	}) {
		t.Errorf("the instance was not read again: %v", calls)
	}
	// The stack type changed, then the removal of the external IPv4
	// failed: the IPv6 range is unassigned, the IPv4 address is not.
	h = newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.fail["POST /projects/proj/zones/asia-east2-c/instances/lua-vpn/deleteAccessConfig"] = fakeErr{503, "backendError", "Backend Error"}
	err = h.nicUpdate("lua-vpn", "nic1", "--no-external-ip", "--stack-type", "ipv4-only", "--release-ips", "--yes")
	want = "; nothing was released: static address lua-vpn-pub-ipv6-2 (2600:1900:41a1:874::/96) stays reserved, " +
		"polyctl gcp compute address delete lua-vpn-pub-ipv6-2 --region asia-east2 --project proj --profile lab deletes it"
	if exitClass(err) != "general" || !strings.HasSuffix(err.Error(), want) || strings.Contains(err.Error(), "lua-vpn-pub-ip2 (") {
		t.Errorf("delete fails = %v", err)
	}
	if w := h.gce.writes(); slices.ContainsFunc(w, func(c string) bool { return strings.HasPrefix(c, "DELETE addresses/") }) {
		t.Errorf("an address was released: %v", w)
	}
	// Without --release-ips, the warning before the change named them.
	h = newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.fail[add] = fakeErr{400, "badRequest", "The IP address 34.96.1.1 is already being used by another resource."}
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "spare", "--yes"); err == nil || strings.Contains(err.Error(), "nothing was released") {
		t.Errorf("without --release-ips = %v", err)
	}
}

// An address something else took by the time --release-ips gets to it is
// skipped and kept; the inventory holds it as Compute Engine shows it.
func TestNICUpdateReleaseTaken(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.addInstance("proj", "asia-east2-c", "web-9", "10.205.31.50", "")
	h.gce.afterRequest = func(f *fakeCompute, method, path string) {
		if method == "POST" && strings.HasSuffix(path, "/instances/lua-vpn/deleteAccessConfig") {
			f.instances["proj/asia-east2-c/web-9"].NetworkInterfaces[0].AccessConfigs = []*compute.AccessConfig{{Name: "External NAT", Type: natType, NatIP: "34.96.243.6"}}
		}
	}
	if err := h.run("compute", "address", "list"); err != nil {
		t.Fatal(err)
	}
	if err := h.nicUpdate("lua-vpn", "nic1", "--no-external-ip", "--release-ips", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := rows(h.report()); !slices.Contains(got, "address/lua-vpn-pub-ip2 skipped in use by instance web-9; kept") {
		t.Errorf("rows = %q", got)
	}
	if err := h.run("compute", "address", "list"); err != nil {
		t.Fatal(err)
	}
	var all []addressView
	h.jsonOut(&all)
	i := slices.IndexFunc(all, func(v addressView) bool { return v.Name == "lua-vpn-pub-ip2" })
	if i < 0 || all[i].Status != addrInUse || len(all[i].UsedBy) != 1 || !strings.Contains(all[i].UsedBy[0], "web-9") || !strings.Contains(h.stderr.String(), "(local inventory)") {
		t.Errorf("inventory = %+v\n%s", all, h.stderr.String())
	}
}

// --external-ip takes a reserved address of the region by name or IP,
// with its tier, or ephemeral; the static address it replaces is
// unassigned. The address in place already is unchanged.
func TestNICUpdateExternalIP(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "spare", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got, want := rows(h.report()), []string{"instance/lua-vpn/nic1/external-ip updated 34.96.243.6 (static lua-vpn-pub-ip2, premium tier) -> 34.96.1.1 (static spare, standard tier)"}; !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	if got, want := h.gce.writes(), []string{"POST instances/lua-vpn/deleteAccessConfig", "POST instances/lua-vpn/addAccessConfig"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	if ac := natConfig(ptr(nicOf(h, "nic1"))); ac == nil || ac.NatIP != "34.96.1.1" || ac.NetworkTier != "STANDARD" || ac.Type != natType {
		t.Errorf("access config = %+v", ac)
	}
	if !strings.Contains(h.stderr.String(), "warning: static address lua-vpn-pub-ip2 (34.96.243.6) stays reserved") {
		t.Errorf("stderr:\n%s", h.stderr.String())
	}

	// By IP: the address in place is unchanged.
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "34.96.1.1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"instance/lua-vpn/nic1/external-ip unchanged 34.96.1.1 (static spare, standard tier)"}) {
		t.Errorf("rows = %q", got)
	}

	// Ephemeral, in the tier of the address it replaces.
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "ephemeral", "--release-ips", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	got := rows(h.report())
	if len(got) != 2 || !strings.HasPrefix(got[0], "instance/lua-vpn/nic1/external-ip updated 34.96.1.1 (static spare, standard tier) -> 34.9.0.") ||
		!strings.HasSuffix(got[0], "(ephemeral, standard tier)") || got[1] != "address/spare deleted external IPv4, standard tier" {
		t.Errorf("rows = %q", got)
	}
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "ephemeral", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); len(got) != 1 || !strings.Contains(got[0], "external-ip unchanged") {
		t.Errorf("ephemeral again: rows = %q", got)
	}

	// None, then ephemeral: created.
	if err := h.nicUpdate("lua-vpn", "nic1", "--no-external-ip", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := h.nicUpdate("lua-vpn", "nic1", "--external-ip", "ephemeral", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); len(got) != 1 || !strings.HasPrefix(got[0], "instance/lua-vpn/nic1/external-ip created none -> 34.9.0.") {
		t.Errorf("created: rows = %q", got)
	}
}

// The addresses --external-ip cannot take: in use (exit code 1), not an
// external IPv4 or not a name (exit code 2), not in the region (exit
// code 4); nothing is written.
func TestNICUpdateExternalIPRefused(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.addAddress("us-central1", &compute.Address{Name: "far", Address: "35.1.0.9", NetworkTier: "PREMIUM"})
	for _, c := range []struct {
		args       []string
		class, msg string
	}{
		{[]string{"nic0", "--external-ip", "lua-vpn-pub-ip2"}, "general", "address lua-vpn-pub-ip2 (34.96.243.6, region asia-east2) is in use by instance lua-vpn: --external-ip takes an address nothing uses"},
		{[]string{"nic0", "--external-ip", "lua-vpn-pub-ipv6-2"}, "usage", "address lua-vpn-pub-ipv6-2 (2600:1900:41a1:874::/96) is an external IPv6 address: --external-ip takes an external IPv4 address of region asia-east2"},
		{[]string{"nic0", "--external-ip", "10.205.112.2"}, "usage", "is an internal IPv4 address"},
		{[]string{"nic0", "--external-ip", "Bad_Name"}, "usage", "--external-ip"},
		{[]string{"nic0", "--external-ip", "far"}, "notfound", `static address "far" in gcp/lab, project proj, region asia-east2`},
		{[]string{"nic0", "--external-ip", "35.1.0.9"}, "notfound", `static address "35.1.0.9"`},
		{[]string{"nic0", "--external-ip", ""}, "usage", "--external-ip takes the name or the IP of a reserved address, or ephemeral"},
	} {
		err := h.nicUpdate(append([]string{"lua-vpn"}, append(c.args, "--yes")...)...)
		if exitClass(err) != c.class || err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%v: %v (%s), want %s with %q", c.args, err, exitClass(err), c.class, c.msg)
		}
		if w := h.gce.writes(); len(w) != 0 {
			t.Errorf("%v wrote %v", c.args, w)
		}
	}
}

// The usage and lookup errors: no change flag, contradicting flags, a bad
// stack type, no --yes (exit code 2); several interfaces without <nic>
// (exit code 5, naming them); an unknown interface (exit code 4).
func TestNICUpdateArgs(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	for _, c := range []struct {
		args       []string
		class, msg string
	}{
		{[]string{"lua-vpn", "nic1"}, "usage", "nothing to change: pass --no-external-ip, --external-ip <name|ip|ephemeral> or --stack-type ipv4-only|ipv4-ipv6"},
		{[]string{"lua-vpn", "nic1", "--no-external-ip", "--external-ip", "spare"}, "usage", "contradict"},
		{[]string{"lua-vpn", "nic1", "--stack-type", "ipv6-only"}, "usage", `--stack-type takes ipv4-only or ipv4-ipv6, got "ipv6-only"`},
		{[]string{"lua-vpn", "nic1", "--no-external-ip"}, "usage", "--yes"},
		{[]string{"lua-vpn", "--no-external-ip", "--yes"}, "ambiguous", "ambiguous network interface of instance lua-vpn: candidates are [nic0: network default, internal 10.205.31.44, external 35.241.120.99, IPv6 2600:1900:41a0:490:0:2::/96; nic1: network sub, internal 10.205.112.2, external 34.96.243.6, IPv6 2600:1900:41a1:874::/96]; pass <nic> (nic0 or nic1) to choose"},
		{[]string{"lua-vpn", "nic7", "--no-external-ip", "--yes"}, "notfound", "network interface nic7 of instance lua-vpn (gcp/lab, project proj, zone asia-east2-c) (it has nic0, nic1)"},
	} {
		err := h.nicUpdate(c.args...)
		if exitClass(err) != c.class || err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%v: %v (%s), want %s with %q", c.args, err, exitClass(err), c.class, c.msg)
		}
		if w := h.gce.writes(); len(w) != 0 {
			t.Errorf("%v wrote %v", c.args, w)
		}
	}
	// The CLI turns this one into exit code 2 (internal/cli/argsusage.go).
	if err := h.nicUpdate("lua-vpn", "nic1", "extra", "--no-external-ip"); err == nil || !strings.Contains(err.Error(), "accepts between 1 and 2 arg(s)") {
		t.Errorf("three arguments: %v", err)
	}
	if ac := natConfig(ptr(nicOf(h, "nic1"))); ac == nil || ac.NatIP != "34.96.243.6" {
		t.Errorf("nic1 changed: %+v", ac)
	}
}

// The stack types: ipv4-ipv6 needs a dual-stack subnetwork (exit code 1
// otherwise) and gets the IPv6 of the subnetwork; an IPv6-only interface
// is exit code 7; a fingerprint that changed meanwhile is read again.
func TestNICUpdateStackType(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.gce.mu.Lock()
	nic0 := interfaceOf(h.gce.instances["proj/asia-east2-c/lua-vpn"], "nic0")
	nic0.StackType, nic0.Ipv6AccessConfigs = stackIPv4Only, nil
	h.gce.mu.Unlock()
	err := h.nicUpdate("lua-vpn", "nic0", "--stack-type", "ipv4-ipv6", "--yes")
	if exitClass(err) != "general" || err == nil || !strings.Contains(err.Error(), "subnetwork default of network interface nic0 of instance lua-vpn (gcp/lab, project proj, zone asia-east2-c) is IPV4_ONLY: an IPV4_IPV6 interface needs a dual-stack subnetwork") {
		t.Errorf("ipv4-ipv6 on an IPv4 subnetwork: %v (%s)", err, exitClass(err))
	}

	if err := h.nicUpdate("lua-vpn", "nic1", "--stack-type", "IPV4_ONLY", "--yes"); err != nil {
		t.Fatal(err)
	}
	h.gce.staleNICs = 1
	if err := h.nicUpdate("lua-vpn", "nic1", "--stack-type", "ipv4-ipv6", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	got := rows(h.report())
	if len(got) != 1 || !strings.HasPrefix(got[0], "instance/lua-vpn/nic1/stack-type updated IPV4_ONLY -> IPV4_IPV6, IPv6 2600:1900:4000:") {
		t.Errorf("rows = %q", got)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"PATCH instances/lua-vpn/updateNetworkInterface", "PATCH instances/lua-vpn/updateNetworkInterface"}) {
		t.Errorf("writes = %v: the stale fingerprint is read again once", w)
	}
	if ni := nicOf(h, "nic1"); ni.StackType != stackIPv4IPv6 || len(ni.Ipv6AccessConfigs) != 1 {
		t.Errorf("nic1 = %+v", ni)
	}

	h.gce.mu.Lock()
	nic0.StackType = stackIPv6Only
	h.gce.mu.Unlock()
	if err := h.nicUpdate("lua-vpn", "nic0", "--stack-type", "ipv4-only", "--yes"); exitClass(err) != "unsupported" {
		t.Errorf("IPv6-only: %v (%s), want exit code 7", err, exitClass(err))
	}
}

// Removing the external IP of nic0 warns that ssh over the internet to it
// stops; an instance left without any external IPv4 needs --iap.
func TestNICUpdateSSHNotes(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "203.0.113.10")
	if err := h.runDry("compute", "instance", "nic", "update", "web-1", "--no-external-ip"); err != nil {
		t.Fatal(err)
	}
	s := h.stderr.String()
	for _, want := range []string{
		"warning: nic0 of instance web-1 loses its external IP 203.0.113.10: ssh over the internet to that IP stops; ssh through IAP (instance ssh --iap) is not affected",
		"note: instance web-1 keeps no external IPv4: instance ssh needs --iap",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stderr lacks %q:\n%s", want, s)
		}
	}
	// Stopped, with an ephemeral external IP: none at the next start.
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/web-1"]
	in.Status, in.NetworkInterfaces[0].AccessConfigs[0].NatIP = statusTerminated, ""
	h.gce.mu.Unlock()
	if err := h.runDry("compute", "instance", "nic", "update", "web-1", "--no-external-ip"); err != nil {
		t.Fatal(err)
	}
	if want := "warning: nic0 of instance web-1 gets no external IP at its next start any more: ssh over the internet stops; ssh through IAP (instance ssh --iap) is not affected"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
	}
	// ssh goes to the first interface with an external IP: nic1 when nic0
	// has none; while nic0 has one, nic1 is not what ssh uses.
	h = newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	if err := h.runDry("compute", "instance", "nic", "update", "lua-vpn", "nic1", "--no-external-ip"); err != nil || strings.Contains(h.stderr.String(), "warning: nic1") {
		t.Errorf("nic1 behind nic0 = %v\n%s", err, h.stderr.String())
	}
	h.gce.mu.Lock()
	h.gce.instances["proj/asia-east2-c/lua-vpn"].NetworkInterfaces[0].AccessConfigs = nil
	h.gce.mu.Unlock()
	if err := h.runDry("compute", "instance", "nic", "update", "lua-vpn", "nic1", "--no-external-ip"); err != nil {
		t.Fatal(err)
	}
	if want := "warning: nic1 of instance lua-vpn loses its external IP 34.96.243.6"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
	}
}

// On a terminal: the interface, what to change and the new value are
// chosen from lists (the reserved addresses of the region, the current
// value marked), and the change is confirmed.
func TestNICUpdateTerminal(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	nicFixture(h)
	h.rt.Flags.NonInteractive = false
	p := h.answer("1", "external-ip", "address:spare")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.nicUpdate("lua-vpn"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	p.Done()
	if len(p.Asked) != 3 || p.Asked[0].Title != "Network interface of lua-vpn" || !strings.Contains(prompttest.Labels(p.Asked[0].Options), "nic1: network sub") {
		t.Fatalf("asked %+v", p.Asked)
	}
	ext := p.Asked[2]
	labels := prompttest.Labels(ext.Options)
	if ext.Default != "address:lua-vpn-pub-ip2" || !strings.Contains(labels, "spare") || !strings.Contains(labels, "lua-vpn-pub-ip2") ||
		strings.Contains(labels, "ipv6") || strings.Contains(labels, "priv") {
		t.Errorf("external IPv4 choices (default %s): %s", ext.Default, labels)
	}
	if ac := natConfig(ptr(nicOf(h, "nic1"))); ac == nil || ac.NatIP != "34.96.1.1" {
		t.Errorf("nic1 = %+v", ac)
	}

	// The stack type, the current one preselected; a no keeps it.
	p = h.answer("stack-type", stackIPv4Only)
	h.rt.Stdin = strings.NewReader("n\n")
	if err := h.nicUpdate("lua-vpn", "nic1"); exitClass(err) != "nothing" {
		t.Errorf("declined: %v", err)
	}
	p.Done()
	if p.Asked[1].Default != stackIPv4IPv6 {
		t.Errorf("stack type preselected %q", p.Asked[1].Default)
	}
	if ni := nicOf(h, "nic1"); ni.StackType != stackIPv4IPv6 {
		t.Errorf("declined, yet the stack type is %s", ni.StackType)
	}
}

func ptr[T any](v T) *T { return &v }
