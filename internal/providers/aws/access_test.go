package aws

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// addrDetector answers fixed addresses, or err.
type addrDetector struct {
	addrs []netip.Addr
	err   error
}

func (d *addrDetector) PublicAddrs(context.Context) ([]netip.Addr, error) { return d.addrs, d.err }

// accessHarness is an instance harness whose machine is at ip, with the
// subnets of ap-east-1, the VPC's default group and a group web
// (sg-0aaa0000) that opens port 80.
func accessHarness(t *testing.T, flags app.Flags, defaults map[string]any) (*awsHarness, *addrDetector) {
	t.Helper()
	useFakeClock(t)
	d := map[string]any{"region": "ap-east-1", "subnet_id": "subnet-0def", "key_name": "site-key"}
	for k, v := range defaults {
		d[k] = v
	}
	h := newAWSHarness(t, flags, d)
	h.add("ap-east-1", newFakeKeyPair("site-key", genED25519(t)))
	h.addSubnets()
	h.addSG("ap-east-1", &fakeSG{id: "sg-0def0000", name: "default"})
	h.addSG("ap-east-1", &fakeSG{id: "sg-0aaa0000", name: "web", rules: []fakeRule{tcpRule(80, "0.0.0.0/0", "")}})
	det := &addrDetector{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}}
	h.rt.IPDetector = det
	return h, det
}

// rows renders the changes as "resource action detail" lines.
func rows(rep platform.Report) string {
	var b []string
	for _, c := range rep.Changes {
		if c.Resource == "key-pair/site-key" && c.Action == platform.Unchanged {
			continue
		}
		d := c.Detail
		if strings.HasPrefix(c.Resource, "instance/") {
			d = ""
		}
		b = append(b, strings.TrimSpace(c.Resource+" "+string(c.Action)+" "+d))
	}
	return strings.Join(b, "\n")
}

func TestCreateOpensTheLoginPort(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()

	// A dry run reports the group, the rule and the instance, and writes
	// nothing.
	h.rt.Flags.DryRun = true
	if err := h.run("ec2", "instance", "create", "web-1", "--type", "c6a.large"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	want := "security-group/polyctl-bastion-ssh would_create login port tcp:22 of polyctl instances\n" +
		"security-group/polyctl-bastion-ssh/rule would_create tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/web-1 would_create"
	if got := rows(h.report()); got != want {
		t.Errorf("dry run:\n%s\nwant\n%s", got, want)
	}
	if w := h.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	h.rt.Flags.DryRun = false

	// Without --sg the VPC's default group is named, then the new group.
	if err := h.run("ec2", "instance", "create", "web-1", "--type", "c6a.large"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := rows(h.report()); !strings.Contains(got, "security-group/polyctl-bastion-ssh created") ||
		!strings.Contains(got, "rule created tcp:22 from 203.0.113.7/32 ("+me+")") {
		t.Errorf("create:\n%s", got)
	}
	g := h.sgByName("ap-east-1", "polyctl-bastion-ssh", "vpc-0abc")
	if g == nil || len(g.rules) != 1 || g.rules[0].source != "203.0.113.7/32" || g.rules[0].desc != me || g.rules[0].from == nil || *g.rules[0].from != 22 {
		t.Fatalf("group = %+v", g)
	}
	tags := map[string]string{}
	for _, tg := range g.tags {
		tags[awssdk.ToString(tg.Key)] = awssdk.ToString(tg.Value)
	}
	if tags[managedTag] != "true" || tags["Name"] != "polyctl-bastion-ssh" {
		t.Errorf("tags = %v", tags)
	}
	// The inventory knows the new group at once, without a sync.
	if stored := h.stored("lab", platform.ResSecurityGroup); !slices.ContainsFunc(stored, func(r inventory.Resource) bool {
		return r.Name == "polyctl-bastion-ssh"
	}) {
		t.Errorf("inventory groups = %+v", stored)
	}
	if !strings.Contains(h.stderr.String(), "\nnext: `ssh ec2-user@203.0.113.") {
		t.Errorf("create does not tell how to log in:\n%s", h.stderr)
	}
	nic := h.ec2.inst.runs[0].NetworkInterfaces[0]
	if strings.Join(nic.Groups, ",") != "sg-0def0000,"+g.id {
		t.Errorf("launch groups = %v", nic.Groups)
	}

	// The same machine with a new IP: its entry is replaced, the group
	// is reused, another machine's entry stays.
	h.ec2.mu.Lock()
	g.rules = append(g.rules, tcpRule(22, "198.51.100.2/32", "bob@pc"))
	h.ec2.mu.Unlock()
	det.addrs = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	if err := h.run("ec2", "instance", "create", "web-2", "--type", "c6a.large", "--sg", "sg-0aaa0000"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	got := rows(h.report())
	for _, w := range []string{"security-group/polyctl-bastion-ssh unchanged", "rule created tcp:22 from 203.0.113.9/32 (" + me + ")",
		"rule deleted tcp:22 from 203.0.113.7/32 (" + me + "), replaced"} {
		if !strings.Contains(got, w) {
			t.Errorf("replace lacks %q:\n%s", w, got)
		}
	}
	var sources []string
	for _, r := range g.rules {
		sources = append(sources, r.source)
	}
	slices.Sort(sources)
	if strings.Join(sources, ",") != "198.51.100.2/32,203.0.113.9/32" || len(h.ec2.sg.creates) != 1 {
		t.Errorf("rules = %v, creates %d", sources, len(h.ec2.sg.creates))
	}
	if nic := h.ec2.inst.runs[1].NetworkInterfaces[0]; strings.Join(nic.Groups, ",") != "sg-0aaa0000,"+g.id {
		t.Errorf("launch groups = %v", nic.Groups)
	}
}

func TestCreateAccessSkipsAndTurnsOff(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	// A --sg that opens 22 to everybody: nothing to open.
	h.addSG("ap-east-1", &fakeSG{id: "sg-0bbb0000", name: "open", rules: []fakeRule{tcpRule(22, "0.0.0.0/0", "")}})
	if err := h.run("ec2", "instance", "create", "a", "--type", "c6a.large", "--sg", "sg-0bbb0000"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	rep := h.report()
	if got := rows(rep); !strings.HasPrefix(got, "security-group/polyctl-bastion-ssh skipped tcp:22 from 203.0.113.7/32 already allowed by open") {
		t.Errorf("skip:\n%s", got)
	}
	if nic := h.ec2.inst.runs[0].NetworkInterfaces[0]; strings.Join(nic.Groups, ",") != "sg-0bbb0000" || h.sgByName("ap-east-1", "polyctl-bastion-ssh", "") != nil {
		t.Errorf("launch groups = %v", nic.Groups)
	}

	// --access=false: no row, no lookup.
	h.ec2.reset()
	if err := h.run("ec2", "instance", "create", "b", "--type", "c6a.large", "--access=false"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); got != "instance/b created" || h.sgByName("ap-east-1", "polyctl-bastion-ssh", "") != nil {
		t.Errorf("--access=false:\n%s", got)
	}

	// The address cannot be found: a warning, and the instance is made.
	det.err = errors.New("timeout")
	if err := h.run("ec2", "instance", "create", "c", "--type", "c6a.large"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); got != "instance/c created" || !strings.Contains(h.stderr.String(), "warning: cannot tell this machine's public IP: timeout") {
		t.Errorf("no address:\n%s\n%s", got, h.stderr.String())
	}

	// defaults.aws.access: false turns it off; --access turns it on again.
	h2, _ := accessHarness(t, app.Flags{}, map[string]any{"access": false})
	if err := h2.run("ec2", "instance", "create", "d", "--type", "c6a.large"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h2.report()); got != "instance/d created" {
		t.Errorf("defaults off:\n%s", got)
	}
	if err := h2.run("ec2", "instance", "create", "e", "--type", "c6a.large", "--access"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h2.report()); !strings.Contains(got, "polyctl-bastion-ssh created") {
		t.Errorf("--access:\n%s", got)
	}

	// Five --sg and the bastion group: the quota per network interface is
	// adjustable, so AWS enforces it, not polyctl.
	h3, _ := accessHarness(t, app.Flags{}, nil)
	var sgs []string
	for _, id := range []string{"sg-01110000", "sg-02220000", "sg-03330000", "sg-04440000", "sg-05550000"} {
		h3.addSG("ap-east-1", &fakeSG{id: id, name: id})
		sgs = append(sgs, "--sg", id)
	}
	if err := h3.run(append([]string{"ec2", "instance", "create", "f", "--type", "c6a.large"}, sgs...)...); err != nil {
		t.Fatalf("raised quota = %v\n%s", err, h3.stderr.String())
	}
	if nic := h3.ec2.inst.runs[0].NetworkInterfaces[0]; len(nic.Groups) != 6 {
		t.Errorf("launch groups = %v", nic.Groups)
	}
}

func TestRunErrorSecurityGroupQuota(t *testing.T) {
	err := runError("ap-east-1", &fakeAPIError{errSGPerInstanceLimit, "The maximum number of security groups per interface has been reached."})
	if errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--access=false") || !strings.Contains(err.Error(), "quota") {
		t.Errorf("err = %v", err)
	}
}

func TestInstanceAccessCommand(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateRunning, sgs: []string{"sg-0aaa0000"}})
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa2", name: "win-1", typ: "t3.large", state: stateRunning, platform: "windows", sgs: []string{"sg-0aaa0000"}})

	// In scripts the instance is required.
	if err := h.run("ec2", "instance", "access"); err == nil || !strings.Contains(err.Error(), "accepts 1 arg") {
		t.Errorf("no argument = %v", err)
	}
	if err := h.run("ec2", "instance", "access", "web-1", "--ip", "nope"); !errors.Is(err, app.ErrUsage) {
		t.Errorf("--ip nope = %v", err)
	}

	if err := h.run("ec2", "instance", "access", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	rep := h.report()
	g := h.sgByName("ap-east-1", "polyctl-bastion-ssh", "vpc-0abc")
	if g == nil {
		t.Fatal("no group")
	}
	want := "security-group/polyctl-bastion-ssh created login port tcp:22 of polyctl instances\n" +
		"security-group/polyctl-bastion-ssh/rule created tcp:22 from 203.0.113.7/32 (" + me + ")\n" +
		"instance/web-1 updated"
	if got := rows(rep); got != want || rep.Changes[len(rep.Changes)-1].Detail != "polyctl-bastion-ssh attached" {
		t.Errorf("access:\n%s", got)
	}
	if groups := h.ec2.sg.groups; len(groups) != 1 || strings.Join(groups[0], ",") != "sg-0aaa0000,"+g.id {
		t.Errorf("attached = %v", groups)
	}

	// Again: nothing is written.
	h.ec2.reset()
	if err := h.run("ec2", "instance", "access", "web-1"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !strings.Contains(got, "rule unchanged") || len(h.writes()) != 0 {
		t.Errorf("again = %v:\n%s", h.writes(), got)
	}

	// --ip: that address replaces this machine's entry.
	if err := h.run("ec2", "instance", "access", "web-1", "--ip", "198.51.100.4"); err != nil {
		t.Fatal(err)
	}
	if len(g.rules) != 1 || g.rules[0].source != "198.51.100.4/32" {
		t.Errorf("--ip rules = %+v", g.rules)
	}

	// Windows: RDP, its own group.
	if err := h.run("ec2", "instance", "access", "win-1"); err != nil {
		t.Fatal(err)
	}
	if rdp := h.sgByName("ap-east-1", "polyctl-bastion-rdp", "vpc-0abc"); rdp == nil || *rdp.rules[0].from != 3389 {
		t.Errorf("rdp group = %+v", rdp)
	}

	// Detection fails: exit code 1, naming --ip.
	det.err = errors.New("timeout")
	if err := h.run("ec2", "instance", "access", "web-1"); err == nil || errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--ip") {
		t.Errorf("no address = %v", err)
	}
	det.err = nil

	// A group of that name that polyctl did not make is left alone.
	h2, _ := accessHarness(t, app.Flags{}, nil)
	h2.addSG("ap-east-1", &fakeSG{id: "sg-0ccc0000", name: "polyctl-bastion-ssh"})
	h2.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateRunning, sgs: []string{"sg-0aaa0000"}})
	if err := h2.run("ec2", "instance", "access", "web-1"); err == nil || !strings.Contains(err.Error(), "not polyctl's") || len(h2.writes()) != 0 {
		t.Errorf("foreign group = %v, writes %v", err, h2.writes())
	}

	// An instance with 5 groups: AWS, not a hard-coded default, says
	// whether the quota has room (the fake keeps the default of 5).
	h3, _ := accessHarness(t, app.Flags{}, nil)
	full := []string{"sg-01110000", "sg-02220000", "sg-03330000", "sg-04440000", "sg-05550000"}
	for _, id := range full {
		h3.addSG("ap-east-1", &fakeSG{id: id, name: id})
	}
	h3.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateRunning, sgs: full})
	if err := h3.run("ec2", "instance", "access", "web-1"); err == nil || errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "quota") {
		t.Errorf("full = %v", err)
	}
	// An instance that reports no VPC: refused, not matched to the group
	// of whichever VPC has one.
	h4, _ := accessHarness(t, app.Flags{}, nil)
	h4.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateStopping, vpc: "none"})
	if err := h4.run("ec2", "instance", "access", "web-1"); !errors.Is(err, platform.ErrNotSupported) || !strings.Contains(err.Error(), "no VPC") || len(h4.writes()) != 0 {
		t.Errorf("no VPC = %v, writes %v", err, h4.writes())
	}
}

func TestCreateWithTheBastionGroupAsSG(t *testing.T) {
	h, _ := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	g := h.addSG("ap-east-1", &fakeSG{id: "sg-0b0b0000", name: "polyctl-bastion-ssh",
		tags:  []ec2types.Tag{{Key: awssdk.String(managedTag), Value: awssdk.String("true")}},
		rules: []fakeRule{tcpRule(22, "198.51.100.2/32", "bob@pc")}})
	// --sg names the bastion group: its rule is added, and the instance
	// is launched with it once.
	if err := h.run("ec2", "instance", "create", "web-1", "--type", "c6a.large", "--sg", "sg-0aaa0000", "--sg", g.id); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := rows(h.report()); !strings.Contains(got, "rule created tcp:22 from 203.0.113.7/32 ("+me+")") {
		t.Errorf("create:\n%s", got)
	}
	if nic := h.ec2.inst.runs[0].NetworkInterfaces[0]; strings.Join(nic.Groups, ",") != "sg-0aaa0000,"+g.id {
		t.Errorf("launch groups = %v", nic.Groups)
	}
}

func TestAccessIPv6(t *testing.T) {
	h, det := accessHarness(t, app.Flags{}, nil)
	me := platform.SourceIdentity()
	det.addrs = append(det.addrs, netip.MustParseAddr("2001:db8::7"))

	// A --sg that opens 22 to every IPv4 address: nothing to open, also
	// when this machine has an IPv6 address (the instance gets none).
	h.addSG("ap-east-1", &fakeSG{id: "sg-0bbb0000", name: "open", rules: []fakeRule{tcpRule(22, "0.0.0.0/0", "")}})
	if err := h.run("ec2", "instance", "create", "a", "--type", "c6a.large", "--sg", "sg-0bbb0000"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if nic := h.ec2.inst.runs[0].NetworkInterfaces[0]; strings.Join(nic.Groups, ",") != "sg-0bbb0000" || h.sgByName("ap-east-1", "polyctl-bastion-ssh", "") != nil {
		t.Errorf("launch groups = %v\n%s", nic.Groups, rows(h.report()))
	}

	// A subnet that gives instances an IPv6 address: both are let in.
	h.ec2.mu.Lock()
	sn := h.ec2.find.subnets["ap-east-1/subnet-0def"]
	sn.AssignIpv6AddressOnCreation = awssdk.Bool(true)
	h.ec2.find.subnets["ap-east-1/subnet-0def"] = sn
	h.ec2.mu.Unlock()
	if err := h.run("ec2", "instance", "create", "b", "--type", "c6a.large"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := rows(h.report()); !strings.Contains(got, "rule created tcp:22 from 2001:db8::7/128 ("+me+")") {
		t.Errorf("IPv6 subnet:\n%s", got)
	}

	// An existing IPv4-only instance: the IPv6 address is left out, and an
	// IPv6 --ip is refused before anything is written.
	h2, det2 := accessHarness(t, app.Flags{}, nil)
	det2.addrs = append(det2.addrs, netip.MustParseAddr("2001:db8::7"))
	h2.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateRunning, sgs: []string{"sg-0aaa0000"}})
	h2.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa2", name: "web-6", typ: "t3.small", state: stateRunning, sgs: []string{"sg-0aaa0000"}, ipv6: "2406:da1e::6"})
	if err := h2.run("ec2", "instance", "access", "web-1"); err != nil {
		t.Fatalf("%v\n%s", err, h2.stderr.String())
	}
	g := h2.sgByName("ap-east-1", "polyctl-bastion-ssh", "vpc-0abc")
	if g == nil || len(g.rules) != 1 || g.rules[0].source != "203.0.113.7/32" {
		t.Fatalf("group = %+v", g)
	}
	h2.ec2.reset()
	if err := h2.run("ec2", "instance", "access", "web-1", "--ip", "2001:db8::9"); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "no IPv6 address") || len(h2.writes()) != 0 {
		t.Errorf("IPv6 --ip = %v, writes %v", err, h2.writes())
	}
	// An instance with an IPv6 address: its entry is added too.
	if err := h2.run("ec2", "instance", "access", "web-6"); err != nil {
		t.Fatalf("%v\n%s", err, h2.stderr.String())
	}
	if len(g.rules) != 2 || g.rules[1].source != "2001:db8::7/128" {
		t.Errorf("rules = %+v", g.rules)
	}
}

func TestAccessMultiInterfaceChecksTheLoginInterface(t *testing.T) {
	run := func(sgs, nicSGs []string) (*awsHarness, error) {
		h, _ := accessHarness(t, app.Flags{}, nil)
		h.addSG("ap-east-1", &fakeSG{id: "sg-0bbb0000", name: "open", rules: []fakeRule{tcpRule(22, "0.0.0.0/0", "")}})
		h.addSG("ap-east-1", &fakeSG{id: "sg-0b0b0000", name: "polyctl-bastion-ssh",
			tags: []ec2types.Tag{{Key: awssdk.String(managedTag), Value: awssdk.String("true")}}})
		h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web-1", typ: "t3.small", state: stateRunning,
			pub: "198.51.100.30", sgs: sgs, nics: 2, nicSGs: nicSGs})
		return h, h.run("ec2", "instance", "access", "web-1")
	}
	// The group that lets everybody in, or the bastion group, is on the
	// second (private) interface; the first holds the public IP: neither
	// counts, and polyctl does not attach to a multi-interface instance.
	for _, nicSGs := range [][]string{{"sg-0bbb0000"}, {"sg-0b0b0000"}} {
		if h, err := run([]string{"sg-0aaa0000"}, nicSGs); !errors.Is(err, platform.ErrNotSupported) {
			t.Errorf("second interface with %v = %v\n%s", nicSGs, err, rows(h.report()))
		}
	}
	// The interface with the public IP lets the address in: nothing to do.
	h, err := run([]string{"sg-0bbb0000"}, []string{"sg-0aaa0000"})
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !strings.Contains(got, "already allowed by open") {
		t.Errorf("first interface open:\n%s", got)
	}
}
