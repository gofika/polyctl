package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestAddressPromote(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	in := h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "35.1.0.5")
	h.gce.mu.Lock()
	in.NetworkInterfaces[0].AccessConfigs[0].NetworkTier = "STANDARD"
	h.gce.mu.Unlock()

	if err := h.runDry("compute", "address", "promote", "web-1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"address/web-1-external-ip would_create promote 35.1.0.5 to a static external address",
		"address/web-1-internal-ip would_create promote 10.128.0.5 to a static internal address",
	}
	if got := rows(h.report()); !slices.Equal(got, want) || len(h.gce.writes()) != 0 {
		t.Errorf("dry run: %v, writes %v", got, h.gce.writes())
	}
	if err := h.run("compute", "address", "promote", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := h.gce.writes(); !slices.Equal(got, []string{"POST addresses", "POST addresses"}) {
		t.Errorf("writes = %v", got)
	}
	ext, internal := h.gce.address("us-central1", "web-1-external-ip"), h.gce.address("us-central1", "web-1-internal-ip")
	if ext == nil || ext.Address != "35.1.0.5" || ext.NetworkTier != "STANDARD" || internal == nil || internal.Address != "10.128.0.5" ||
		internal.Purpose != "GCE_ENDPOINT" || !strings.HasSuffix(internal.Subnetwork, "/subnetworks/default") {
		t.Errorf("addresses = %+v / %+v", ext, internal)
	}
	if h.gce.instance("us-central1-a", "web-1").Status != statusRunning {
		t.Error("the instance was stopped")
	}

	// Again: both are static, nothing is written.
	if err := h.run("compute", "address", "promote", "web-1"); err != nil {
		t.Fatal(err)
	}
	want = []string{"address/web-1-external-ip unchanged 35.1.0.5 already static", "address/web-1-internal-ip unchanged 10.128.0.5 already static"}
	if got := rows(h.report()); !slices.Equal(got, want) || len(h.gce.writes()) != 0 {
		t.Errorf("again: %v, writes %v", got, h.gce.writes())
	}

	// A name held by another IP: exit code 1 before anything is reserved.
	h.gce.addInstance("proj", "us-central1-a", "web-2", "10.128.0.6", "35.1.0.6")
	h.gce.addAddress("us-central1", &compute.Address{Name: "web-2-internal-ip", Address: "10.128.0.99", AddressType: "INTERNAL", Subnetwork: "default"})
	err := h.run("compute", "address", "promote", "web-2")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "address web-2-internal-ip already exists with IP 10.128.0.99, while the instance uses 10.128.0.6") ||
		strings.Contains(err.Error(), "stops") || len(h.gce.writes()) != 0 {
		t.Errorf("name taken: %v, writes %v", err, h.gce.writes())
	}

	// A stopped instance without an external IP: only the internal one.
	off := h.gce.addInstance("proj", "us-central1-a", "off-1", "10.128.0.8", "")
	h.gce.mu.Lock()
	off.Status, off.NetworkInterfaces[0].AccessConfigs = statusTerminated, nil
	h.gce.mu.Unlock()
	if err := h.run("compute", "address", "promote", "off-1"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"address/off-1-internal-ip created 10.128.0.8 is static now"}) {
		t.Errorf("stopped: %v", got)
	}
}

// addressFixture is app-vpn, whose nic1 uses three static addresses
// (internal, external IPv4, external IPv6), with a reserved address in
// its region, one in another region and a global one.
func addressFixture(h *gcpHarness) {
	appVPN(h)
	h.gce.addAddress("asia-east2", &compute.Address{Name: "spare", Address: "34.96.1.1", AddressType: addrExternal, NetworkTier: "STANDARD"})
	h.gce.addAddress("us-central1", &compute.Address{Name: "old-ip", Address: "35.1.0.9", NetworkTier: "PREMIUM"})
	h.gce.addAddress("global", &compute.Address{Name: "lb-ip", Address: "34.120.0.1", NetworkTier: "PREMIUM"})
}

// addressNames are the names of a list of addresses.
func addressNames(vs []addressView) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Name)
	}
	return out
}

// list shows the static addresses of every region and the global ones
// from the inventory, with their kind, status and users; the flags keep
// one scope or one kind, and a filter that keeps nothing is exit code 0.
func TestAddressList(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	addressFixture(h)
	list := func(args ...string) []addressView {
		t.Helper()
		if err := h.run(append([]string{"compute", "address", "list"}, args...)...); err != nil {
			t.Fatalf("list %v: %v\n%s", args, err, h.stderr.String())
		}
		var out []addressView
		h.jsonOut(&out)
		return out
	}
	all := list()
	want := []string{"app-vpn-priv-ip-2", "app-vpn-pub-ip2", "app-vpn-pub-ipv6-2", "spare", "lb-ip", "old-ip"}
	if got := addressNames(all); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	if strings.Contains(h.stderr.String(), "local inventory") {
		t.Errorf("the first list is read from Google Cloud: %s", h.stderr.String())
	}
	v6, internal, spare, global, untyped := all[2], all[0], all[3], all[4], all[5]
	if v6.Address != "2001:db8:a1:874::/96" || v6.IPVersion != ipv6 || v6.Type != addrExternal || v6.Status != addrInUse ||
		!slices.Equal(v6.UsedBy, []string{"app-vpn"}) || len(v6.Users) != 1 || !strings.HasSuffix(v6.Users[0], "/zones/asia-east2-c/instances/app-vpn") ||
		v6.Scope != "regional" || v6.Region != "asia-east2" || v6.Project != "proj" || v6.Profile != "lab" || v6.ID == "" {
		t.Errorf("ipv6 = %+v", v6)
	}
	if internal.Type != addrInternal || internal.IPVersion != ipv4 || internal.Status != addrInUse || internal.Subnetwork != "sub" || internal.Purpose != "GCE_ENDPOINT" {
		t.Errorf("internal = %+v", internal)
	}
	if spare.Status != addrReserved || spare.NetworkTier != "STANDARD" || spare.UsedBy == nil || len(spare.UsedBy) != 0 {
		t.Errorf("spare = %+v", spare)
	}
	if global.Scope != "global" || global.Region != "" || untyped.Type != addrExternal {
		t.Errorf("global = %+v, untyped = %+v", global, untyped)
	}

	// Read from the inventory now; the flags filter it.
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"--status", "reserved"}, []string{"spare", "lb-ip", "old-ip"}},
		{[]string{"--status", "in_use"}, []string{"app-vpn-priv-ip-2", "app-vpn-pub-ip2", "app-vpn-pub-ipv6-2"}},
		{[]string{"--status", "In-Use", "--ip-version", "ipv6"}, []string{"app-vpn-pub-ipv6-2"}},
		{[]string{"--type", "internal"}, []string{"app-vpn-priv-ip-2"}},
		{[]string{"--type", "EXTERNAL", "--ip-version", "IPv4"}, []string{"app-vpn-pub-ip2", "spare", "lb-ip", "old-ip"}},
		{[]string{"--region", "asia-east2", "--status", "reserved"}, []string{"spare"}},
		{[]string{"--global"}, []string{"lb-ip"}},
	} {
		if got := addressNames(list(c.args...)); !slices.Equal(got, c.want) {
			t.Errorf("list %v = %v, want %v", c.args, got, c.want)
		}
		if !strings.Contains(h.stderr.String(), "(local inventory") {
			t.Errorf("list %v is not read from the inventory: %s", c.args, h.stderr.String())
		}
	}
	if got := list("--region", "europe-west1"); len(got) != 0 || !strings.Contains(h.stderr.String(), "no static addresses via gcp/lab (local inventory, synced just now), region europe-west1") {
		t.Errorf("empty = %v, %s", got, h.stderr.String())
	}
	if got := list("--region", "europe-west1", "--project", "proj"); len(got) != 0 || !strings.Contains(h.stderr.String(), "no static addresses via gcp/lab (local inventory, synced just now), project proj, region europe-west1") {
		t.Errorf("empty with --project = %v, %s", got, h.stderr.String())
	}
	for _, args := range [][]string{{"--status", "unused"}, {"--type", "ipv6"}, {"--ip-version", "6"}, {"--global", "--region", "asia-east2"}} {
		err := h.run(append([]string{"compute", "address", "list"}, args...)...)
		if exitClass(err) != "usage" {
			t.Errorf("list %v = %v, want a usage error", args, err)
		}
	}
	if err := h.run("compute", "address", "list", "--status", "unused"); err == nil || !strings.Contains(err.Error(), "--status takes reserved, in-use, reserving") {
		t.Errorf("bad status = %v", err)
	}
	// --offline reads the inventory.
	h.rt.Flags.Offline = true
	if got := list("--ip-version", "ipv6"); !slices.Equal(addressNames(got), []string{"app-vpn-pub-ipv6-2"}) {
		t.Errorf("offline = %v", addressNames(got))
	}
}

func TestAddressListTable(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	addressFixture(h)
	if err := h.run("compute", "address", "list", "--region", "asia-east2"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, s := range []string{"ADDRESS", "VERSION", "TIER", "USED-BY", "2001:db8:a1:874::/96", "IPV6", "app-vpn", "STANDARD"} {
		if !strings.Contains(out, s) {
			t.Errorf("table lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "REGION") || !strings.Contains(h.stderr.String(), "4 static addresses via gcp/lab, project proj, region asia-east2") {
		t.Errorf("the title says the region: %s\n%s", h.stderr.String(), out)
	}
}

// get finds an address by name or by IP, an IPv6 range with or without
// its length, in every region and globally, and reads it live.
func TestAddressGet(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	addressFixture(h)
	get := func(args ...string) addressView {
		t.Helper()
		if err := h.run(append([]string{"compute", "address", "get"}, args...)...); err != nil {
			t.Fatalf("get %v: %v", args, err)
		}
		var v addressView
		h.jsonOut(&v)
		return v
	}
	v := get("app-vpn-pub-ipv6-2")
	if v.Name != "app-vpn-pub-ipv6-2" || v.Profile != "lab" || v.Address != "2001:db8:a1:874::/96" || v.Status != addrInUse ||
		!slices.Equal(v.UsedBy, []string{"app-vpn"}) || !strings.Contains(h.stderr.String(), "address app-vpn-pub-ipv6-2") {
		t.Errorf("get = %+v\n%s", v, h.stderr.String())
	}
	for ref, name := range map[string]string{
		"2001:db8:a1:874::":          "app-vpn-pub-ipv6-2",
		"2001:db8:a1:874:0:0:0:0/96": "app-vpn-pub-ipv6-2",
		"203.0.113.6":                "app-vpn-pub-ip2",
		"10.20.112.2":                "app-vpn-priv-ip-2",
		"34.120.0.1":                 "lb-ip",
	} {
		if got := get(ref); got.Name != name {
			t.Errorf("get %s = %s, want %s", ref, got.Name, name)
		}
	}
	if got := get("lb-ip", "--global"); got.Scope != "global" {
		t.Errorf("global = %+v", got)
	}
	if err := h.run("compute", "address", "get", "lb-ip", "--region", "asia-east2"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), `address "lb-ip" in gcp/lab, project proj, region asia-east2`) {
		t.Errorf("wrong scope = %v", err)
	}
	if err := h.run("compute", "address", "get", "nope"); exitClass(err) != "notfound" {
		t.Errorf("missing = %v", err)
	}
	if err := h.run("compute", "address", "get", "Not_A_Name"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}
	// One name in two regions: exit code 5 naming the flags, --region picks.
	h.gce.addAddress("us-central1", &compute.Address{Name: "spare", Address: "35.1.0.10", NetworkTier: "PREMIUM"})
	err := h.run("compute", "address", "get", "spare")
	if exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "--region <r> or --global") {
		t.Errorf("ambiguous = %v", err)
	}
	if got := get("spare", "--region", "us-central1"); got.Address != "35.1.0.10" {
		t.Errorf("pinned = %+v", got)
	}
	h.rt.Flags.Offline = true
	if err := h.run("compute", "address", "get", "spare"); exitClass(err) != "offline" {
		t.Errorf("offline = %v", err)
	}
}

func TestAddressGetTable(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	addressFixture(h)
	if err := h.run("compute", "address", "get", "203.0.113.6"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); !strings.Contains(out, "instance app-vpn") || !strings.Contains(out, "PREMIUM") || !strings.Contains(out, "IN_USE") {
		t.Errorf("get = %s", out)
	}
}

// delete refuses an address in use, needs --yes in scripts, releases a
// reserved address (a global one too) and takes it out of the inventory.
func TestAddressDelete(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	addressFixture(h)
	if err := h.run("compute", "address", "list"); err != nil {
		t.Fatal(err)
	}
	// In use: refused, with the command that unassigns an external IPv4
	// or an IPv6 range (an internal IPv4 stays with its interface).
	for name, want := range map[string]string{
		"app-vpn-pub-ip2": "address app-vpn-pub-ip2 (203.0.113.6, gcp/lab, project proj, region asia-east2) is in use by instance app-vpn: delete it once nothing uses it; " +
			"polyctl gcp compute instance nic update app-vpn nic1 --zone asia-east2-c --project proj --profile lab --no-external-ip unassigns it",
		"app-vpn-pub-ipv6-2": "is in use by instance app-vpn: delete it once nothing uses it; polyctl gcp compute instance nic update app-vpn nic1 --zone asia-east2-c --project proj --profile lab --stack-type ipv4-only unassigns it",
		"app-vpn-priv-ip-2":  "is in use by instance app-vpn: delete it once nothing uses it",
	} {
		err := h.run("compute", "address", "delete", name, "--yes")
		if exitClass(err) != "general" || !strings.HasSuffix(err.Error(), want) || len(h.gce.writes()) != 0 {
			t.Errorf("%s in use = %v, writes %v", name, err, h.gce.writes())
		}
	}
	// An IPv6-only interface keeps its IPv6: no command unassigns it.
	h.gce.mu.Lock()
	h.gce.instances["proj/asia-east2-c/app-vpn"].NetworkInterfaces[1].StackType = stackIPv6Only
	h.gce.mu.Unlock()
	if err := h.run("compute", "address", "delete", "app-vpn-pub-ipv6-2", "--yes"); exitClass(err) != "general" || !strings.HasSuffix(err.Error(), "delete it once nothing uses it") {
		t.Errorf("IPv6-only = %v", err)
	}
	h.gce.mu.Lock()
	h.gce.instances["proj/asia-east2-c/app-vpn"].NetworkInterfaces[1].StackType = stackIPv4IPv6
	h.gce.mu.Unlock()
	if err := h.run("compute", "address", "delete", "spare"); exitClass(err) != "usage" || len(h.gce.writes()) != 0 {
		t.Errorf("without --yes = %v", err)
	}
	if err := h.runDry("compute", "address", "delete", "spare"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"address/spare would_delete external IPv4, standard tier"}) || len(h.gce.writes()) != 0 {
		t.Errorf("dry run = %v, writes %v", got, h.gce.writes())
	}
	if err := h.run("compute", "address", "delete", "spare", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"address/spare deleted external IPv4, standard tier"}) {
		t.Errorf("report = %v", got)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"DELETE addresses/spare"}) || h.gce.address("asia-east2", "spare") != nil {
		t.Errorf("writes = %v", w)
	}
	if !strings.Contains(h.stderr.String(), "34.96.1.1") || !strings.Contains(h.stderr.String(), "RESERVED") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	// Without waiting, an error the operation already carries fails the
	// command, and the inventory keeps the address.
	h.gce.opFailOnce["deleteAddress"] = compute.OperationErrorErrors{Code: "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE", Message: "in use"}
	if err := h.run("compute", "address", "delete", "old-ip", "--yes", "--no-wait"); exitClass(err) != "general" || !strings.Contains(err.Error(), "RESOURCE_IN_USE_BY_ANOTHER_RESOURCE") ||
		strings.Contains(h.stderr.String(), "is being deleted") {
		t.Errorf("failed operation = %v\n%s", err, h.stderr.String())
	}
	h.gce.addAddress("us-central1", &compute.Address{Name: "old-ip", Address: "35.1.0.9", NetworkTier: "PREMIUM"})
	// By IP, global, without waiting.
	if err := h.run("compute", "address", "delete", "34.120.0.1", "--yes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	h.gce.mu.Lock()
	gone := h.gce.addresses["proj/global/lb-ip"] == nil
	h.gce.mu.Unlock()
	if !gone || !strings.Contains(h.stderr.String(), "address lb-ip is being deleted") {
		t.Errorf("global: gone %v, %s", gone, h.stderr.String())
	}
	// The inventory no longer holds them.
	if err := h.run("compute", "address", "list"); err != nil {
		t.Fatal(err)
	}
	var left []addressView
	h.jsonOut(&left)
	if got := addressNames(left); slices.Contains(got, "spare") || slices.Contains(got, "lb-ip") || !slices.Contains(got, "old-ip") || !strings.Contains(h.stderr.String(), "(local inventory") {
		t.Errorf("after delete = %v\n%s", got, h.stderr.String())
	}

	// On a terminal, without <name|ip>: the reserved addresses only.
	h.rt.Flags.NonInteractive = false
	p := h.answer("0")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "address", "delete"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "app-vpn") || !strings.Contains(l, "old-ip") {
		t.Errorf("offered: %s", l)
	}
	if h.gce.address("us-central1", "old-ip") != nil {
		t.Error("old-ip is still there")
	}
}

// The commands that reserve or release static addresses, or change what
// uses them, make the addresses of the inventory due: the next list reads
// them again. instance delete stores the addresses it leaves unused as
// RESERVED instead, waiting or not: Compute Engine shows them in use until
// the deletion is through, and a list then would keep that. A dry run
// leaves the inventory fresh.
func TestAddressListAfterWrites(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "35.1.0.5")
	h.gce.addInstance("proj", "us-central1-a", "web-2", "10.128.0.6", "35.1.0.6")
	h.gce.addInstance("proj", "us-central1-a", "web-3", "10.128.0.7", "35.1.0.7")
	list := func() ([]addressView, bool) {
		t.Helper()
		if err := h.run("compute", "address", "list"); err != nil {
			t.Fatal(err)
		}
		var out []addressView
		h.jsonOut(&out)
		return out, strings.Contains(h.stderr.String(), "(local inventory")
	}
	if got, _ := list(); len(got) != 0 {
		t.Fatalf("before = %v", addressNames(got))
	}
	for _, n := range []string{"web-1", "web-2", "web-3"} {
		if err := h.run("compute", "address", "promote", n); err != nil {
			t.Fatal(err)
		}
	}
	got, cached := list()
	if cached || len(got) != 6 || got[0].Name != "web-1-external-ip" || got[0].Status != addrInUse {
		t.Errorf("after promote: cached %v, %+v", cached, got)
	}
	if err := h.runDry("compute", "instance", "delete", "web-1"); err != nil {
		t.Fatal(err)
	}
	if _, cached := list(); !cached {
		t.Error("a dry run made the inventory due")
	}
	// --release-ips deletes the two addresses: the inventory drops them.
	for _, c := range []struct {
		args []string
		left int
	}{{[]string{"web-1", "--wait"}, 6}, {[]string{"web-2"}, 6}, {[]string{"web-3", "--release-ips"}, 4}} {
		if err := h.run(append([]string{"compute", "instance", "delete", "--yes"}, c.args...)...); err != nil {
			t.Fatal(err)
		}
		got, cached = list()
		for _, v := range got {
			if strings.HasPrefix(v.Name, c.args[0]+"-") && (v.Status != addrReserved || len(v.UsedBy) != 0) {
				t.Errorf("after delete %v: %+v", c.args, v)
			}
		}
		if !cached || len(got) != c.left {
			t.Errorf("after delete %v: cached %v, %v", c.args, cached, addressNames(got))
		}
	}
}

// A lookup in every scope that finds nothing while a region could not be
// read cannot tell where the address is: exit code 1, not 4, which a
// script takes for an address that is gone. What the regions that answered
// hold is found as before, with a warning.
func TestAddressLookupUnreachable(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	addressFixture(h)
	h.gce.unreachable = "regions/asia-east2"
	for _, args := range [][]string{{"get", "spare"}, {"get", "34.96.1.1"}, {"delete", "spare", "--yes"}} {
		err := h.run(append([]string{"compute", "address"}, args...)...)
		if exitClass(err) != "general" || err == nil || !strings.HasSuffix(err.Error(), `is: regions/asia-east2 of gcp/lab, project proj could not be reached`) || len(h.gce.writes()) != 0 {
			t.Errorf("%v = %v", args, err)
		}
	}
	if err := h.run("compute", "address", "get", "old-ip"); err != nil || !strings.Contains(h.stderr.String(), "warning: gcp/lab, project proj: unreachable scopes: regions/asia-east2") {
		t.Errorf("old-ip = %v\n%s", err, h.stderr.String())
	}
	// --region reads the region itself.
	if err := h.run("compute", "address", "get", "spare", "--region", "asia-east2"); err != nil {
		t.Errorf("--region = %v", err)
	}
}
