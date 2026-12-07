package aliyun

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// addrDetector answers fixed addresses, or err.
type addrDetector struct {
	addrs []netip.Addr
	err   error
}

func (d *addrDetector) PublicAddrs(context.Context) ([]netip.Addr, error) { return d.addrs, d.err }

// accessHarness is a compute harness on the site network (siteNet) with the
// key pair ops, whose machine is at 203.0.113.7.
func accessHarness(t *testing.T) (*harness, *fakeECS, *addrDetector) {
	t.Helper()
	h, f, _ := computeHarness(t, app.Flags{})
	siteNet(f)
	f.addKeyPair("ops", "aa", "2026-11-17T16:10Z")
	det := &addrDetector{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}}
	h.rt.IPDetector = det
	return h, f, det
}

// accessRows renders the login port rows of a report as "resource action
// detail" lines, and the rows of the instance as "resource action".
func accessRows(rep platform.Report) string {
	var b []string
	for _, c := range rep.Changes {
		switch {
		case strings.HasPrefix(c.Resource, "security-group/polyctl-bastion-"):
			b = append(b, strings.TrimSpace(c.Resource+" "+string(c.Action)+" "+c.Detail))
		case strings.HasPrefix(c.Resource, "instance/") && !strings.HasSuffix(c.Resource, " status"):
			b = append(b, c.Resource+" "+string(c.Action))
		}
	}
	return strings.Join(b, "\n")
}

// bastion returns the bastion group of vpc-1 named name.
func (f *fakeECS) bastion(name string) *fakeGroup {
	for i := range f.groups {
		if f.groups[i].Name == name && f.groups[i].VPC == "vpc-1" {
			return &f.groups[i]
		}
	}
	return nil
}

// ruleSources lists the sources of a group's rules on port, with their
// descriptions: "203.0.113.7/32=akira@host".
func (f *fakeECS) ruleSources(id, port string) []string {
	var out []string
	for _, r := range f.rules[id] {
		if r["PortRange"] == port+"/"+port {
			d, _ := r["Description"].(string)
			src, _ := r["SourceCidrIp"].(string)
			if src == "" {
				src, _ = r["Ipv6SourceCidrIp"].(string)
			}
			out = append(out, src+"="+d)
		}
	}
	slices.Sort(out)
	return out
}

func TestInstanceCreateOpensTheLoginPort(t *testing.T) {
	h, f, det := accessHarness(t)
	me := platform.SourceIdentity()
	create := func(name string, extra ...string) error {
		return h.run(append([]string{"ecs", "instance", "create", "--region", "cn-shanghai", name, "--type", "ecs.u1-c1m2.large",
			"--security-group", "sg-common", "--key-pair", "ops"}, extra...)...)
	}

	// A dry run reports the group, the rule and the instance, and writes
	// nothing.
	h.rt.Flags.DryRun = true
	if err := create("site-a"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	want := "security-group/polyctl-bastion-ssh would_create login port tcp:22 of polyctl instances\n" +
		"security-group/polyctl-bastion-ssh/rule would_create tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/site-a would_create"
	if got := accessRows(reportOf(t, h)); got != want || len(f.writes) != 0 {
		t.Errorf("dry run (writes %v):\n%s\nwant\n%s", f.writes, got, want)
	}
	h.rt.Flags.DryRun = false

	// The group is created, tagged, with this machine's rule, and the
	// instance is launched in both groups.
	if err := create("site-a"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if !slices.Equal(f.writes, []string{"CreateSecurityGroup", "AuthorizeSecurityGroup", "RunInstances"}) {
		t.Fatalf("writes = %v", f.writes)
	}
	g := f.bastion("polyctl-bastion-ssh")
	if g == nil || g.Tags[managedTag] != "true" {
		t.Fatalf("group = %+v", g)
	}
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"203.0.113.7/32=" + me}) {
		t.Errorf("rules = %v", got)
	}
	run := h.api.callsFor("RunInstances")[0]
	if run.Get("SecurityGroupId") != "" || run.Get("SecurityGroupIds.1") != "sg-1" || run.Get("SecurityGroupIds.2") != g.ID {
		t.Errorf("RunInstances groups = %v", run)
	}

	// The same machine with a new IP: its rule is replaced, the group is
	// reused, another machine's rule stays.
	bob := f.addRule(g.ID, "tcp", "22/22", "198.51.100.2/32", "Accept")
	for _, r := range f.rules[g.ID] {
		if r["SecurityGroupRuleId"] == bob {
			r["Description"] = "bob@pc"
		}
	}
	det.addrs = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	f.writes = nil
	if err := create("site-b"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	got := accessRows(reportOf(t, h))
	for _, w := range []string{"security-group/polyctl-bastion-ssh unchanged", "rule created tcp:22 from 203.0.113.9/32 (" + me + ")",
		"rule deleted tcp:22 from 203.0.113.7/32 (" + me + "), replaced"} {
		if !strings.Contains(got, w) {
			t.Errorf("replace lacks %q:\n%s", w, got)
		}
	}
	if !slices.Equal(f.writes, []string{"AuthorizeSecurityGroup", "RevokeSecurityGroup", "RunInstances"}) {
		t.Errorf("writes = %v", f.writes)
	}
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"198.51.100.2/32=bob@pc", "203.0.113.9/32=" + me}) {
		t.Errorf("rules = %v", got)
	}
}

func TestInstanceCreateAccessSkipsAndTurnsOff(t *testing.T) {
	h, f, det := accessHarness(t)
	// A group that opens 22 to every IPv4 address: nothing to open, also
	// when this machine has an IPv6 address (the instance has none).
	det.addrs = append(det.addrs, netip.MustParseAddr("2001:db8::7"))
	f.addGroup("sg-open", "open", "vpc-1")
	f.addRule("sg-open", "tcp", "22/22", "0.0.0.0/0", "Accept")
	if err := h.run("ecs", "instance", "create", "--region", "cn-shanghai", "aa", "--type", "t", "--security-group", "open", "--key-pair", "ops"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := accessRows(reportOf(t, h)); !strings.HasPrefix(got, "security-group/polyctl-bastion-ssh skipped tcp:22 from 203.0.113.7/32 already allowed by open") {
		t.Errorf("skip:\n%s", got)
	}
	if run := h.api.callsFor("RunInstances")[0]; run.Get("SecurityGroupId") != "sg-open" || f.bastion("polyctl-bastion-ssh") != nil {
		t.Errorf("RunInstances = %v", run)
	}
	det.addrs = det.addrs[:1]

	// --access=false: no row, no group.
	if err := h.run("ecs", "instance", "create", "--region", "cn-shanghai", "bb", "--type", "t", "--security-group", "sg-common", "--key-pair", "ops",
		"--access=false"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(reportOf(t, h)); got != "instance/bb created" || f.bastion("polyctl-bastion-ssh") != nil {
		t.Errorf("--access=false:\n%s", got)
	}

	// The address cannot be found: a warning, and the instance is made.
	det.err = errors.New("timeout")
	if err := h.run("ecs", "instance", "create", "--region", "cn-shanghai", "cc", "--type", "t", "--security-group", "sg-common", "--key-pair", "ops"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(reportOf(t, h)); got != "instance/cc created" || !strings.Contains(h.stderr.String(), "warning: cannot tell this machine's public IP: timeout") {
		t.Errorf("no address:\n%s\n%s", got, h.stderr.String())
	}
	det.err = nil

	// A group of that name that polyctl did not make is left alone.
	f.addGroup("sg-x", "polyctl-bastion-ssh", "vpc-1")
	f.writes = nil
	err := h.run("ecs", "instance", "create", "--region", "cn-shanghai", "dd", "--type", "t", "--security-group", "sg-common", "--key-pair", "ops")
	if err == nil || !strings.Contains(err.Error(), "not polyctl's") || len(f.writes) != 0 {
		t.Errorf("foreign group = %v, writes %v", err, f.writes)
	}
}

func TestInstanceEnsureOpensTheLoginPort(t *testing.T) {
	// A new chain: the bastion group goes into the VPC this run creates.
	h, f, _ := computeHarness(t, app.Flags{})
	f.images = realImages()
	h.rt.IPDetector = &addrDetector{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")}}
	me := platform.SourceIdentity()
	key := testKey(t, "ed25519")
	if err := h.run("ecs", "instance", "ensure", "--region", "cn-shanghai", "site-a", "--ssh-key", key, "--key-pair", "ops", "--eip=false"); err != nil {
		t.Fatalf("ensure: %v\n%s", err, h.stderr.String())
	}
	var g *fakeGroup
	for i := range f.groups {
		if f.groups[i].Name == "polyctl-bastion-ssh" {
			g = &f.groups[i]
		}
	}
	if g == nil || !strings.HasPrefix(g.VPC, "vpc-") || g.Tags[managedTag] != "true" {
		t.Fatalf("group = %+v (groups %+v)", g, f.groups)
	}
	// The new instance has no IPv6 address: the IPv6 one is not let in.
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"203.0.113.7/32=" + me}) {
		t.Errorf("rules = %v", got)
	}
	run := h.api.callsFor("RunInstances")[0]
	if !strings.HasPrefix(run.Get("SecurityGroupIds.1"), "sg-new") || run.Get("SecurityGroupIds.2") != g.ID {
		t.Errorf("RunInstances groups = %v", run)
	}

	// An existing instance: the group joins it, next to its others.
	h2, f2, _ := accessHarness(t)
	in := f2.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	in["OSType"] = "windows"
	if err := h2.run("ecs", "instance", "ensure", "--region", "cn-shanghai", "web-1", "--eip=false"); err != nil {
		t.Fatalf("%v\n%s", err, h2.stderr.String())
	}
	g2 := f2.bastion("polyctl-bastion-rdp")
	if g2 == nil || !slices.Equal(f2.ruleSources(g2.ID, "3389"), []string{"203.0.113.7/32=" + me}) {
		t.Fatalf("rdp group = %+v", g2)
	}
	if got := accessRows(reportOf(t, h2)); !strings.Contains(got, "security-group/polyctl-bastion-rdp created") || !strings.HasSuffix(got, "instance/web-1 updated") {
		t.Errorf("existing:\n%s", got)
	}
	if groups := in["SecurityGroupIds"].(map[string]any)["SecurityGroupId"].([]string); !slices.Equal(groups, []string{"sg-1", g2.ID}) {
		t.Errorf("groups = %v", groups)
	}
	// Again: nothing is written.
	f2.writes = nil
	if err := h2.run("ecs", "instance", "ensure", "--region", "cn-shanghai", "web-1", "--eip=false"); err != nil {
		t.Fatal(err)
	}
	if len(f2.writes) != 0 {
		t.Errorf("again wrote %v", f2.writes)
	}
}

func TestInstanceAccessCommand(t *testing.T) {
	h, f, det := accessHarness(t)
	me := platform.SourceIdentity()
	in := f.addVM("i-1", "web-1", instStopped, "t", "vpc-1", "vsw-b")

	// In scripts the instance is required; --ip must be an address.
	if err := h.run("ecs", "instance", "access"); err == nil || !strings.Contains(err.Error(), "accepts 1 arg") {
		t.Errorf("no argument = %v", err)
	}
	if err := h.run("ecs", "instance", "access", "web-1", "--ip", "nope"); !errors.Is(err, app.ErrUsage) {
		t.Errorf("--ip nope = %v", err)
	}

	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	g := f.bastion("polyctl-bastion-ssh")
	if g == nil {
		t.Fatal("no group")
	}
	want := "security-group/polyctl-bastion-ssh created login port tcp:22 of polyctl instances\n" +
		"security-group/polyctl-bastion-ssh/rule created tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/web-1 updated"
	if got := accessRows(reportOf(t, h)); got != want {
		t.Errorf("access:\n%s\nwant\n%s", got, want)
	}
	if groups := in["SecurityGroupIds"].(map[string]any)["SecurityGroupId"].([]string); !slices.Equal(groups, []string{"sg-1", g.ID}) {
		t.Errorf("groups = %v", groups)
	}

	// Again: nothing is written.
	f.writes = nil
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(reportOf(t, h)); !strings.Contains(got, "rule unchanged") || len(f.writes) != 0 {
		t.Errorf("again = %v:\n%s", f.writes, got)
	}

	// --ip: that address replaces this machine's entry.
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai", "--ip", "198.51.100.4"); err != nil {
		t.Fatal(err)
	}
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"198.51.100.4/32=" + me}) {
		t.Errorf("--ip rules = %v", got)
	}

	// Detection fails: an error naming --ip.
	det.err = errors.New("timeout")
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err == nil || errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--ip") {
		t.Errorf("no address = %v", err)
	}
	det.err = nil

	// An instance in 5 groups: ECS, not a hard-coded default, says whether
	// the quota has room.
	full := f.addVM("i-2", "web-2", instRunning, "t", "vpc-1", "vsw-b")
	full["SecurityGroupIds"] = map[string]any{"SecurityGroupId": []string{"sg-1", "sg-2", "sg-3", "sg-4", "sg-5"}}
	if err := h.run("ecs", "instance", "access", "web-2", "--region", "cn-shanghai"); err == nil || errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "quota") {
		t.Errorf("full = %v", err)
	}
	// The quota raised: the group is joined.
	f.groupQuota = 10
	if err := h.run("ecs", "instance", "access", "web-2", "--region", "cn-shanghai"); err != nil {
		t.Fatal(err)
	}
	if list := full["SecurityGroupIds"].(map[string]any)["SecurityGroupId"].([]string); len(list) != 6 {
		t.Errorf("groups = %v", list)
	}
}

func TestInstanceAccessIPv6(t *testing.T) {
	h, f, det := accessHarness(t)
	me := platform.SourceIdentity()
	det.addrs = append(det.addrs, netip.MustParseAddr("2001:db8::7"))
	f.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	v6 := f.addVM("i-2", "web-6", instRunning, "t", "vpc-1", "vsw-b")
	v6["NetworkInterfaces"] = map[string]any{"NetworkInterface": []map[string]any{{"Type": "Primary", "PrimaryIpAddress": "172.16.0.11",
		"NetworkInterfaceId": "eni-2", "Ipv6Sets": map[string]any{"Ipv6Set": []map[string]any{{"Ipv6Address": "2408:4000::11"}}}}}}

	// An IPv4-only instance: the IPv6 address is left out; an IPv6 --ip
	// is refused before anything is written.
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	g := f.bastion("polyctl-bastion-ssh")
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"203.0.113.7/32=" + me}) {
		t.Errorf("rules = %v", got)
	}
	f.writes = nil
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai", "--ip", "2001:db8::9"); !errors.Is(err, app.ErrUsage) ||
		!strings.Contains(err.Error(), "no IPv6 address") || len(f.writes) != 0 {
		t.Errorf("IPv6 --ip = %v, writes %v", err, f.writes)
	}

	// An instance with an IPv6 address: both are let in.
	if err := h.run("ecs", "instance", "access", "web-6", "--region", "cn-shanghai"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"2001:db8::7/128=" + me, "203.0.113.7/32=" + me}) {
		t.Errorf("rules = %v", got)
	}
}

// ECS does not put an instance in basic and advanced (enterprise) groups
// at once: the bastion group is of the type of the instance's groups.
func TestAccessEnterpriseGroups(t *testing.T) {
	h, f, _ := accessHarness(t)
	f.groups = append(f.groups, fakeGroup{ID: "sg-ent", Name: "ent", VPC: "vpc-1", Type: "enterprise"})

	// A new instance in an enterprise group: the bastion group is one too.
	if err := h.run("ecs", "instance", "create", "--region", "cn-shanghai", "site-a", "--type", "ecs.u1-c1m2.large",
		"--security-group", "sg-ent", "--key-pair", "ops"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	g := f.bastion("polyctl-bastion-ssh")
	if g == nil || g.Type != "enterprise" {
		t.Fatalf("group = %+v", g)
	}
	if run := h.api.callsFor("RunInstances")[0]; run.Get("SecurityGroupIds.1") != "sg-ent" || run.Get("SecurityGroupIds.2") != g.ID {
		t.Errorf("RunInstances groups = %v", run)
	}

	// An existing instance in an enterprise group joins it.
	in := f.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	in["SecurityGroupIds"] = map[string]any{"SecurityGroupId": []string{"sg-ent"}}
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if groups := in["SecurityGroupIds"].(map[string]any)["SecurityGroupId"].([]string); !slices.Equal(groups, []string{"sg-ent", g.ID}) {
		t.Errorf("groups = %v", groups)
	}

	// An instance in basic groups cannot take that enterprise bastion
	// group: refused before anything is written.
	f.addVM("i-2", "web-2", instRunning, "t", "vpc-1", "vsw-b")
	f.writes = nil
	err := h.run("ecs", "instance", "access", "web-2", "--region", "cn-shanghai")
	if !errors.Is(err, platform.ErrNotSupported) || !strings.Contains(err.Error(), "does not mix") || len(f.writes) != 0 {
		t.Errorf("mixed = %v, writes %v", err, f.writes)
	}
}

func TestAccessWeighsDropRules(t *testing.T) {
	// prio sets the priority of a rule addRule stored.
	prio := func(f *fakeECS, sg, id, p string) {
		for _, r := range f.rules[sg] {
			if r["SecurityGroupRuleId"] == id {
				r["Priority"] = p
			}
		}
	}

	// A drop of port 22 at priority 1 beats the bastion rule, which goes in
	// at priority 1 too: refused before anything is written.
	h, f, _ := accessHarness(t)
	f.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	f.addRule("sg-1", "tcp", "22/22", "0.0.0.0/0", "Drop")
	f.writes = nil
	err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai")
	if err == nil || !strings.Contains(err.Error(), "denied by security group rule tcp 0.0.0.0/0 drop of sg-common (priority 1)") || len(f.writes) != 0 {
		t.Errorf("drop at 1 = %v, writes %v", err, f.writes)
	}

	// An accept of everybody at priority 100 behind a drop of the address
	// at priority 50: not already allowed, so the bastion rule (priority 1,
	// ahead of the drop) is written and the group joined.
	h, f, _ = accessHarness(t)
	f.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	prio(f, "sg-1", f.addRule("sg-1", "tcp", "22/22", "0.0.0.0/0", "Accept"), "100")
	prio(f, "sg-1", f.addRule("sg-1", "tcp", "22/22", "198.51.100.0/24", "Drop"), "50")
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai", "--ip", "198.51.100.7"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := accessRows(reportOf(t, h)); strings.Contains(got, "already allowed") || !strings.Contains(got, "rule created tcp:22 from 198.51.100.7/32") ||
		!strings.Contains(got, "instance/web-1 updated") {
		t.Errorf("drop at 50:\n%s", got)
	}
	// Another address the drop does not cover is let in by the accept.
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai", "--ip", "203.0.113.50"); err != nil {
		t.Fatal(err)
	}
	if got := accessRows(reportOf(t, h)); !strings.Contains(got, "already allowed by sg-common") {
		t.Errorf("not dropped:\n%s", got)
	}
}

func TestAccessReplacesOnlyItsOwnRuleOfASharedSource(t *testing.T) {
	h, f, det := accessHarness(t)
	me := platform.SourceIdentity()
	f.addVM("i-1", "web-1", instRunning, "t", "vpc-1", "vsw-b")
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatal(err)
	}
	g := f.bastion("polyctl-bastion-ssh")
	// Another rule of the same source at another priority, listed first.
	f.addRule(g.ID, "tcp", "22/22", "203.0.113.7/32", "Accept")
	rules := f.rules[g.ID]
	office := rules[len(rules)-1]
	office["Priority"], office["Description"] = "50", "office"
	f.rules[g.ID] = append([]map[string]any{office}, rules[:len(rules)-1]...)

	// This machine's IP changes: its rule is replaced, the office rule stays.
	det.addrs = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	if err := h.run("ecs", "instance", "access", "web-1", "--region", "cn-shanghai"); err != nil {
		t.Fatal(err)
	}
	if got := f.ruleSources(g.ID, "22"); !slices.Equal(got, []string{"203.0.113.7/32=office", "203.0.113.9/32=" + me}) {
		t.Errorf("rules = %v\n%s", got, accessRows(reportOf(t, h)))
	}
}

func TestAccessWaitsForAJoinableStatus(t *testing.T) {
	// ensure --no-wait on a Starting instance: the login port is skipped,
	// nothing is written, and ensure succeeds.
	h, f, _ := accessHarness(t)
	f.addVM("i-1", "web-1", instStarting, "t", "vpc-1", "vsw-b")
	f.writes = nil
	if err := h.run("ecs", "instance", "ensure", "--region", "cn-shanghai", "web-1", "--eip=false", "--no-wait"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := accessRows(reportOf(t, h)); !strings.Contains(got, "security-group/polyctl-bastion-ssh skipped instance Starting") || len(f.writes) != 0 {
		t.Errorf("--no-wait = %v:\n%s", f.writes, got)
	}

	// access on a Stopping instance: refused before anything is written.
	f.addVM("i-2", "web-2", instStopping, "t", "vpc-1", "vsw-b")
	f.writes = nil
	err := h.run("ecs", "instance", "access", "web-2", "--region", "cn-shanghai")
	if err == nil || !strings.Contains(err.Error(), "Running or Stopped") || len(f.writes) != 0 {
		t.Errorf("Stopping = %v, writes %v", err, f.writes)
	}
}
