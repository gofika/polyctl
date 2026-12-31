package gcp

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// addrDetector answers fixed addresses, or err.
type addrDetector struct {
	addrs []netip.Addr
	err   error
}

func (d *addrDetector) PublicAddrs(context.Context) ([]netip.Addr, error) { return d.addrs, d.err }

// accessHarness is a harness with defaults.gcp (plus extra) whose machine
// is at 203.0.113.7 and 2001:db8::7.
func accessHarness(t *testing.T, flags app.Flags, extra map[string]any) (*gcpHarness, *addrDetector) {
	t.Helper()
	d := defaultsUS()
	for k, v := range extra {
		d[k] = v
	}
	h := newGCPHarness(t, flags, d)
	det := &addrDetector{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")}}
	h.rt.IPDetector = det
	return h, det
}

// accessRows renders the rows of the login port and of the instance tag
// as "resource action detail" lines.
func accessRows(rep platform.Report) string {
	var b []string
	for _, c := range rep.Changes {
		if strings.HasPrefix(c.Resource, "firewall-rule/polyctl-bastion-") || (strings.HasPrefix(c.Resource, "instance/") && !strings.Contains(c.Resource[len("instance/"):], "/")) {
			b = append(b, strings.TrimSpace(c.Resource+" "+string(c.Action)+" "+c.Detail))
		}
	}
	return strings.Join(b, "\n")
}

func tagsOf(in *compute.Instance) []string {
	if in == nil || in.Tags == nil {
		return nil
	}
	return in.Tags.Items
}

func TestInstanceCreateOpensTheLoginPort(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()

	if err := h.run("compute", "instance", "create", "web-1", "--tag", "http-server"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	got := accessRows(h.report())
	want := "firewall-rule/polyctl-bastion-ssh created login port tcp:22 of polyctl instances, priority 1000\n" +
		"firewall-rule/polyctl-bastion-ssh/rule created tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/web-1 created e2-small, boot 10GB pd-balanced, tags http-server,polyctl-bastion-ssh, ip-forward false"
	if got != want {
		t.Errorf("rows:\n%s\nwant\n%s", got, want)
	}
	fw := h.gce.firewall("polyctl-bastion-ssh")
	if fw == nil {
		t.Fatal("no rule")
	}
	// IPv4 only: a rule holds one family.
	if lastSegment(fw.Network) != "default" || fw.Direction != dirIngress || allowedLabel(fw.Allowed) != "tcp:22" ||
		!slices.Equal(fw.SourceRanges, []string{"203.0.113.7/32"}) || !slices.Equal(fw.TargetTags, []string{"polyctl-bastion-ssh"}) ||
		fw.Description != "polyctl access: "+me+"=203.0.113.7/32" {
		t.Errorf("rule = %+v", fw)
	}
	if tags := tagsOf(h.gce.instance("us-central1-a", "web-1")); !slices.Equal(tags, []string{"http-server", "polyctl-bastion-ssh"}) {
		t.Errorf("tags = %v", tags)
	}

	// A second instance from the same address: the rule is left alone.
	if err := h.run("compute", "instance", "create", "web-2"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.firewallWrites(); len(w) != 0 {
		t.Errorf("writes = %v", w)
	}
	if got := accessRows(h.report()); !strings.Contains(got, "firewall-rule/polyctl-bastion-ssh unchanged") || !strings.Contains(got, "rule unchanged tcp:22 from 203.0.113.7/32") {
		t.Errorf("again:\n%s", got)
	}

	// Another machine's entry stays; mine is replaced when my IP changed.
	h.gce.mu.Lock()
	h.gce.firewalls["proj/polyctl-bastion-ssh"].SourceRanges = []string{"198.51.100.2/32", "203.0.113.7/32"}
	h.gce.firewalls["proj/polyctl-bastion-ssh"].Description = "polyctl access: bob@pc=198.51.100.2/32 " + me + "=203.0.113.7/32"
	h.gce.mu.Unlock()
	det.addrs = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	if err := h.run("compute", "instance", "create", "web-3"); err != nil {
		t.Fatal(err)
	}
	got = accessRows(h.report())
	if !strings.Contains(got, "rule created tcp:22 from 203.0.113.9/32 ("+me+")") || !strings.Contains(got, "rule deleted tcp:22 from 203.0.113.7/32 ("+me+"), replaced") {
		t.Errorf("replace:\n%s", got)
	}
	fw = h.gce.firewall("polyctl-bastion-ssh")
	if !slices.Equal(fw.SourceRanges, []string{"198.51.100.2/32", "203.0.113.9/32"}) || fw.Description != "polyctl access: bob@pc=198.51.100.2/32 "+me+"=203.0.113.9/32" {
		t.Errorf("after replace = %v %q", fw.SourceRanges, fw.Description)
	}
	if w := h.gce.firewallWrites(); !slices.Equal(w, []string{"PATCH firewalls/polyctl-bastion-ssh"}) {
		t.Errorf("replace writes = %v", w)
	}

	// Detection fails: a warning, the instance is created without it.
	det.err = errors.New("timeout")
	if err := h.run("compute", "instance", "create", "web-4"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "warning: cannot tell this machine's public IP") || slices.Contains(tagsOf(h.gce.instance("us-central1-a", "web-4")), "polyctl-bastion-ssh") {
		t.Errorf("no address: %s / %v", h.stderr.String(), tagsOf(h.gce.instance("us-central1-a", "web-4")))
	}
	det.err = nil

	// --access=false: nothing about the login port.
	if err := h.run("compute", "instance", "create", "web-5", "--access=false"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(h.report()); strings.Contains(got, "firewall-rule") || slices.Contains(tagsOf(h.gce.instance("us-central1-a", "web-5")), "polyctl-bastion-ssh") {
		t.Errorf("--access=false:\n%s", got)
	}

	// --tag names the rule's tag already: it is not added twice.
	if err := h.run("compute", "instance", "create", "web-6", "--tag", "polyctl-bastion-ssh"); err != nil {
		t.Fatal(err)
	}
	if tags := tagsOf(h.gce.instance("us-central1-a", "web-6")); !slices.Equal(tags, []string{"polyctl-bastion-ssh"}) {
		t.Errorf("--tag polyctl-bastion-ssh: tags = %v", tags)
	}
}

func TestInstanceCreateLoginPortSettings(t *testing.T) {
	// defaults.gcp.access false turns it off; --access turns it on again.
	h, _ := accessHarness(t, app.Flags{}, map[string]any{"access": false})
	if err := h.run("compute", "instance", "create", "web-1"); err != nil {
		t.Fatal(err)
	}
	if h.gce.firewall("polyctl-bastion-ssh") != nil {
		t.Error("defaults.gcp.access false opened the port")
	}
	if err := h.run("compute", "instance", "create", "web-2", "--access"); err != nil || h.gce.firewall("polyctl-bastion-ssh") == nil {
		t.Errorf("--access = %v", err)
	}

	// A rule that lets every address reach 22 already: skipped.
	h, _ = accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "allow-ssh", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
		SourceRanges: []string{"0.0.0.0/0"}})
	if err := h.run("compute", "instance", "create", "web-1"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(h.report()); !strings.Contains(got, "firewall-rule/polyctl-bastion-ssh skipped tcp:22 from 203.0.113.7/32 already allowed by allow-ssh") ||
		h.gce.firewall("polyctl-bastion-ssh") != nil || slices.Contains(tagsOf(h.gce.instance("us-central1-a", "web-1")), "polyctl-bastion-ssh") {
		t.Errorf("skip:\n%s", got)
	}

	// A rule of another network does not count; its tag rule neither
	// when the instance lacks the tag.
	h, _ = accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "other-ssh", Network: "other", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp"}}, SourceRanges: []string{"0.0.0.0/0"}})
	h.gce.addFirewall(&compute.Firewall{Name: "tagged-ssh", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "all"}}, SourceRanges: []string{"0.0.0.0/0"},
		TargetTags: []string{"ssh"}})
	if err := h.run("compute", "instance", "create", "web-1"); err != nil || h.gce.firewall("polyctl-bastion-ssh") == nil {
		t.Errorf("other rules = %v", err)
	}
	if err := h.run("compute", "instance", "create", "web-2", "--tag", "ssh"); err != nil || !strings.Contains(accessRows(h.report()), "already allowed by tagged-ssh") {
		t.Errorf("tagged = %v", err)
	}

	// A rule that targets the instance's service account counts, the
	// project's default one or the one --service-account names.
	h, _ = accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "sa-ssh", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
		SourceRanges: []string{"0.0.0.0/0"}, TargetServiceAccounts: []string{"123-compute@developer.gserviceaccount.com", "sa@proj.iam.gserviceaccount.com"}})
	if err := h.run("compute", "instance", "create", "web-1"); err != nil || !strings.Contains(accessRows(h.report()), "already allowed by sa-ssh") {
		t.Errorf("default service account = %v:\n%s", err, accessRows(h.report()))
	}
	if err := h.run("compute", "instance", "create", "web-2", "--service-account", "sa@proj.iam.gserviceaccount.com"); err != nil ||
		!strings.Contains(accessRows(h.report()), "already allowed by sa-ssh") {
		t.Errorf("--service-account = %v:\n%s", err, accessRows(h.report()))
	}
	if err := h.run("compute", "instance", "create", "web-3", "--service-account", "other@proj.iam.gserviceaccount.com"); err != nil ||
		h.gce.firewall("polyctl-bastion-ssh") == nil {
		t.Errorf("another service account = %v:\n%s", err, accessRows(h.report()))
	}

	// Dry run: the same rows as would_..., nothing written.
	h, _ = accessHarness(t, app.Flags{DryRun: true}, nil)
	if err := h.run("compute", "instance", "create", "web-1"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(h.report()); !strings.Contains(got, "firewall-rule/polyctl-bastion-ssh would_create") || !strings.Contains(got, "rule would_create tcp:22 from 203.0.113.7/32") ||
		len(h.gce.writes()) != 0 || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("dry run:\n%s", got)
	}
}

func TestInstanceCreateLoginPortRuleNames(t *testing.T) {
	// polyctl-bastion-ssh is another network's: this one gets its own.
	h, _ := accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "polyctl-bastion-ssh", Network: "other", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
		SourceRanges: []string{"198.51.100.2/32"}, TargetTags: []string{"polyctl-bastion-ssh"}, Description: "polyctl access: bob@pc=198.51.100.2/32"})
	if err := h.run("compute", "instance", "create", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	fw := h.gce.firewall("polyctl-bastion-ssh-default")
	if fw == nil || lastSegment(fw.Network) != "default" || !slices.Equal(fw.TargetTags, []string{"polyctl-bastion-ssh"}) {
		t.Fatalf("rule of default = %+v", fw)
	}
	if rep := h.report(); rep.Changes[3].Resource != "firewall-rule/polyctl-bastion-ssh" || rep.Changes[3].ID != "polyctl-bastion-ssh-default" {
		t.Errorf("row = %+v", rep.Changes[3])
	}
	// Found again by that name: unchanged.
	if err := h.run("compute", "instance", "create", "web-2"); err != nil || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("again = %v, %v", err, h.gce.firewallWrites())
	}

	// A rule of that name polyctl did not write: refused before any write.
	h, _ = accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "polyctl-bastion-ssh", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
		SourceRanges: []string{"10.0.0.0/8"}, TargetTags: []string{"polyctl-bastion-ssh"}, Description: "mine"})
	err := h.run("compute", "instance", "create", "web-1")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "not polyctl's") || len(h.gce.writes()) != 0 {
		t.Errorf("foreign = %v, writes %v", err, h.gce.writes())
	}
}

func TestInstanceAccessCommand(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "203.0.113.10")

	// In scripts the instance is required; --ip must be an address.
	if err := h.run("compute", "instance", "access"); err == nil || !strings.Contains(err.Error(), "accepts 1 arg") {
		t.Errorf("no argument = %v", err)
	}
	if err := h.run("compute", "instance", "access", "web-1", "--ip", "nope"); exitClass(err) != "usage" {
		t.Errorf("--ip nope = %v", err)
	}

	if err := h.run("compute", "instance", "access", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	want := "firewall-rule/polyctl-bastion-ssh created login port tcp:22 of polyctl instances, priority 1000\n" +
		"firewall-rule/polyctl-bastion-ssh/rule created tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/web-1 updated polyctl-bastion-ssh attached"
	if got := accessRows(h.report()); got != want {
		t.Errorf("access:\n%s\nwant\n%s", got, want)
	}
	if tags := tagsOf(h.gce.instance("us-central1-a", "web-1")); !slices.Equal(tags, []string{"polyctl-bastion-ssh", "web"}) {
		t.Errorf("tags = %v", tags)
	}

	// Again: nothing is written.
	if err := h.run("compute", "instance", "access", "web-1"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(h.report()); !strings.Contains(got, "rule unchanged") || !strings.Contains(got, "already attached") || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("again = %v:\n%s", h.gce.firewallWrites(), got)
	}

	// --ip: that address replaces this machine's entry; an IPv6 one is refused.
	if err := h.run("compute", "instance", "access", "web-1", "--ip", "198.51.100.4"); err != nil {
		t.Fatal(err)
	}
	if fw := h.gce.firewall("polyctl-bastion-ssh"); !slices.Equal(fw.SourceRanges, []string{"198.51.100.4/32"}) {
		t.Errorf("--ip ranges = %v", fw.SourceRanges)
	}
	if err := h.run("compute", "instance", "access", "web-1", "--ip", "2001:db8::9"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "IPv4") {
		t.Errorf("--ip v6 = %v", err)
	}

	// Detection fails: an error naming --ip.
	det.err = errors.New("timeout")
	if err := h.run("compute", "instance", "access", "web-1"); exitClass(err) != "general" || !strings.Contains(err.Error(), "--ip") {
		t.Errorf("no address = %v", err)
	}
	det.err = nil

	// A Windows instance: RDP.
	win := h.gce.addInstance("proj", "us-central1-a", "win-1", "10.128.0.6", "203.0.113.11")
	h.gce.mu.Lock()
	win.Disks[0].GuestOsFeatures = []*compute.GuestOsFeature{{Type: "WINDOWS"}}
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "access", "win-1", "--zone", "us-central1-a"); err != nil {
		t.Fatal(err)
	}
	if fw := h.gce.firewall("polyctl-bastion-rdp"); fw == nil || allowedLabel(fw.Allowed) != "tcp:3389" ||
		!slices.Contains(tagsOf(h.gce.instance("us-central1-a", "win-1")), "polyctl-bastion-rdp") {
		t.Errorf("rdp rule = %+v", fw)
	}
}

// An instance on a Shared VPC network of another project is refused
// before anything is read or written in the instance's project.
func TestInstanceAccessSharedVPC(t *testing.T) {
	h, _ := accessHarness(t, app.Flags{}, nil)
	in := h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "203.0.113.10")
	h.gce.mu.Lock()
	in.NetworkInterfaces[0].Network = apiBase + "projects/host/global/networks/default"
	h.gce.mu.Unlock()
	err := h.run("compute", "instance", "access", "web-1")
	if !errors.Is(err, platform.ErrNotSupported) || !strings.Contains(err.Error(), "Shared VPC") || len(h.gce.writes()) != 0 {
		t.Errorf("shared VPC = %v, writes %v", err, h.gce.writes())
	}
}

// A deny rule ahead of an allow rule: that allow rule does not count, and
// a bastion rule behind a deny rule is refused before any write.
func TestInstanceCreateLoginPortDenyRules(t *testing.T) {
	allow := &compute.Firewall{Name: "default-allow-ssh", Network: "default", Priority: 65534,
		Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}}, SourceRanges: []string{"0.0.0.0/0"}}
	deny := func(prio int64) *compute.Firewall {
		return &compute.Firewall{Name: "deny-ssh", Network: "default", Priority: prio,
			Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"22"}}}, SourceRanges: []string{"0.0.0.0/0"}}
	}

	// Deny at 2000: default-allow-ssh (65534) is blocked, the bastion rule
	// (1000) comes first.
	h, _ := accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(allow)
	h.gce.addFirewall(deny(2000))
	if err := h.run("compute", "instance", "create", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := accessRows(h.report()); !strings.Contains(got, "firewall-rule/polyctl-bastion-ssh created") {
		t.Errorf("deny 2000:\n%s", got)
	}

	// Deny at 100: the bastion rule would let nothing in either.
	h, _ = accessHarness(t, app.Flags{}, nil)
	h.gce.addFirewall(allow)
	h.gce.addFirewall(deny(100))
	err := h.run("compute", "instance", "create", "web-1")
	if err == nil || !strings.Contains(err.Error(), "denied by firewall rule deny-ssh (priority 100)") || len(h.gce.writes()) != 0 || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("deny 100 = %v, writes %v %v", err, h.gce.writes(), h.gce.firewallWrites())
	}
}

// A rule with destination ranges is of the instances whose internal address
// they hold; a new instance has none yet.
func TestAccessRuleReaches(t *testing.T) {
	to := func(ranges ...string) *compute.Firewall { return &compute.Firewall{DestinationRanges: ranges} }
	web := &gceAccess{inst: &compute.Instance{NetworkInterfaces: []*compute.NetworkInterface{{NetworkIP: "10.0.0.5"}}}}
	for _, tc := range []struct {
		a    *gceAccess
		fw   *compute.Firewall
		want bool
	}{
		{web, to(), true}, {web, to("10.0.0.9/32", "10.0.0.0/29"), true}, {web, to("10.0.0.9/32"), false},
		{&gceAccess{}, to(), true}, {&gceAccess{}, to("10.0.0.0/8"), false},
	} {
		if got := tc.a.reaches(tc.fw); got != tc.want {
			t.Errorf("reaches(%v) = %v", tc.fw.DestinationRanges, got)
		}
	}
}

// A bastion rule another run inserted between this run's read and its
// insert: this machine's entry is added to it.
func TestInstanceAccessInsertRace(t *testing.T) {
	h, _ := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "203.0.113.10")
	h.gce.mu.Lock()
	h.gce.firewallRace = func() {
		h.gce.firewalls["proj/polyctl-bastion-ssh"] = &compute.Firewall{Name: "polyctl-bastion-ssh",
			Network: apiBase + "projects/proj/global/networks/default", Direction: dirIngress, Priority: defaultFirewallPriority,
			Allowed:      []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
			SourceRanges: []string{"198.51.100.2/32"}, TargetTags: []string{"polyctl-bastion-ssh"},
			Description: "polyctl access: bob@pc=198.51.100.2/32",
			SelfLink:    apiBase + "projects/proj/global/firewalls/polyctl-bastion-ssh"}
	}
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "access", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	fw := h.gce.firewall("polyctl-bastion-ssh")
	if !slices.Equal(fw.SourceRanges, []string{"198.51.100.2/32", "203.0.113.7/32"}) || !strings.Contains(fw.Description, me+"=203.0.113.7/32") ||
		!slices.Contains(tagsOf(h.gce.instance("us-central1-a", "web-1")), "polyctl-bastion-ssh") {
		t.Errorf("rule = %+v", fw)
	}
}

// A bastion rule whose allowed list no longer covers the login port is
// refused before anything is written, not reported as open.
func TestInstanceAccessRuleOnAnotherPort(t *testing.T) {
	h, _ := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.128.0.5", "203.0.113.10")
	h.gce.addFirewall(&compute.Firewall{Name: "polyctl-bastion-ssh", Network: "default",
		Allowed:      []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"2222"}}},
		SourceRanges: []string{"203.0.113.7/32"}, TargetTags: []string{"polyctl-bastion-ssh"},
		Description: "polyctl access: " + me + "=203.0.113.7/32"})
	err := h.run("compute", "instance", "access", "web-1")
	if err == nil || !strings.Contains(err.Error(), "no longer allows tcp:22") || len(h.gce.writes()) != 0 || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("err = %v, writes %v %v", err, h.gce.writes(), h.gce.firewallWrites())
	}
}
