package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// One server may reach a database and nothing else may: an egress allow
// rule and an egress deny rule, each told how it stands to the other.
func TestFirewallDeny(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	fw := func(args ...string) string {
		t.Helper()
		if err := h.run(append([]string{"--yes", "compute", "firewall"}, args...)...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, h.stderr.String())
		}
		return h.stderr.String()
	}
	db := []string{"--direction", "egress", "--destination-range", "10.0.0.9"}
	fw(append([]string{"create", "app-to-db", "--allow", "tcp:5432", "--source-range", "10.0.0.5"}, db...)...)

	// At the same priority the deny rule wins, which the preview says.
	out := fw(append([]string{"create", "no-db", "--deny", "tcp:5432"}, db...)...)
	if !strings.Contains(out, "deny rule no-db: no allow rule of the network comes before it\n") ||
		!strings.Contains(out, "deny rule no-db: it wins over what these allow: app-to-db (priority 1000)\n") {
		t.Errorf("create deny:\n%s", out)
	}
	r := h.gce.firewall("no-db")
	if r == nil || len(r.Allowed) != 0 || allowedLabel(asAllowed(r.Denied)) != "tcp:5432" || r.Direction != dirEgress {
		t.Fatalf("rule = %+v", r)
	}
	if got := rows(h.report())[0]; got != "firewall/no-db created egress, deny tcp:5432, to 10.0.0.9/32, every instance, priority 1000, network default" {
		t.Errorf("report = %q", got)
	}
	if out := fw(append([]string{"ensure", "app-2-to-db", "--allow", "tcp:5432", "--source-range", "10.0.0.6"}, db...)...); !strings.Contains(out,
		"warning: rule app-2-to-db has no effect: deny rule no-db (priority 1000) comes first and matches everything it allows; a --priority below 1000 puts it first") {
		t.Errorf("allow behind deny:\n%s", out)
	}
	if out := fw("update", "app-to-db", "--priority", "900"); strings.Contains(out, "no effect") {
		t.Errorf("allow in front:\n%s", out)
	}
	if out := fw("update", "no-db", "--priority", "950"); !strings.Contains(out, "still let through by an allow rule that comes first: app-to-db (priority 900)") {
		t.Errorf("update deny:\n%s", out)
	}

	fw("update", "no-db", "--deny", "tcp:5432,3306")
	if got := rows(h.report())[0]; got != "firewall/no-db updated deny tcp:5432 -> tcp:3306,5432; priority 950 (unchanged)" && got != "firewall/no-db updated deny tcp:5432 -> tcp:5432,3306; priority 950 (unchanged)" {
		t.Errorf("update = %q", got)
	}
	fw(append([]string{"ensure", "no-db", "--deny", "tcp:3306", "--deny", "udp:53"}, db...)...)
	if r := h.gce.firewall("no-db"); len(r.Allowed) != 0 || !strings.Contains(allowedLabel(asAllowed(r.Denied)), "udp:53") {
		t.Errorf("ensure = %+v", r)
	}
	h.gce.firewallWrites()
	fw(append([]string{"ensure", "no-db", "--deny", "tcp:3306"}, db...)...)
	if w := h.gce.firewallWrites(); len(w) != 0 {
		t.Errorf("ensure again wrote %v", w)
	}

	fw("get", "no-db")
	if out := h.stdout.String(); !strings.Contains(out, `"denied"`) {
		t.Errorf("get:\n%s", out)
	}

	// What a rule does cannot be changed, and one rule does one thing.
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"is a deny rule, and Compute Engine cannot change", []string{"update", "no-db", "--allow", "tcp:5432"}},
		{"is an allow rule, and Compute Engine cannot change", []string{"update", "app-to-db", "--deny", "tcp:5432"}},
		{"polyctl does not turn it into an allow rule", append([]string{"ensure", "no-db", "--allow", "tcp:5432"}, db...)},
		{"polyctl does not turn it into a deny rule", append([]string{"ensure", "app-to-db", "--deny", "tcp:5432"}, db...)},
		{"pass --allow or --deny", append([]string{"create", "both", "--allow", "tcp:1", "--deny", "tcp:2"}, db...)},
		{"--allow or --deny is required", append([]string{"create", "none"}, db...)},
		{`--deny "tcp:x"`, append([]string{"create", "typo", "--deny", "tcp:x"}, db...)},
	} {
		if err := h.run(append([]string{"--yes", "compute", "firewall"}, tc.args...)...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v = %v", tc.args, err)
		}
	}
	if w := h.gce.firewallWrites(); len(w) != 0 {
		t.Errorf("refused commands wrote %v", w)
	}
}

// Writing a deny rule needs --yes in scripts and a yes on a terminal; an
// allow rule, a dry run, and a new description ask nothing.
func TestFirewallDenyConfirms(t *testing.T) {
	deny := []string{"compute", "firewall", "create", "no-db", "--direction", "egress", "--deny", "tcp:5432", "--destination-range", "10.0.0.9"}
	h := newGCPHarness(t, app.Flags{}, nil)
	h.nonInteractive()
	if err := h.run(deny...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("script without --yes = %v", err)
	}
	h.gce.addFirewall(&compute.Firewall{Name: "no-db", Network: "default", Direction: dirEgress, Priority: 1000,
		Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5432"}}}, DestinationRanges: []string{"10.0.0.9/32"}})
	if err := h.run("compute", "firewall", "update", "no-db", "--priority", "900"); err == nil || !strings.Contains(err.Error(), "--yes") || len(h.gce.firewallWrites()) != 0 {
		t.Errorf("update without --yes = %v", err)
	}
	if err := h.run("compute", "firewall", "update", "no-db", "--description", "only app-1"); err != nil {
		t.Errorf("description = %v", err)
	}

	h, _ = interactiveGCP(t, nil)
	h.rt.Stdin = strings.NewReader("n\n")
	if err := h.run(deny...); exitClass(err) != "nothing" || h.gce.firewall("no-db") != nil {
		t.Errorf("declined = %v", err)
	}
	if q := "Create deny rule no-db (egress deny tcp:5432, to 10.0.0.9/32, every instance, priority 1000, network default)?"; !strings.Contains(h.stderr.String(), q) {
		t.Errorf("question:\n%s", h.stderr.String())
	}

	// The questions of a new rule: what it does decides the direction.
	h.rt.Stdin = strings.NewReader("y\n")
	p := h.answer("no-db", "deny egress", []string{otherValue}, "tcp:5432", []string{otherValue}, "10.0.0.9", []string{})
	if err := h.run("compute", "firewall", "create"); err != nil {
		t.Fatalf("create: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	if fw := h.gce.firewall("no-db"); fw == nil || !isDeny(fw) || fw.Direction != dirEgress || !slices.Equal(fw.DestinationRanges, []string{"10.0.0.9/32"}) {
		t.Errorf("rule = %+v", fw)
	}
	// Ranges without --direction are of an ingress rule: only the action is
	// asked.
	p = h.answer(prompttest.Abort{})
	_ = h.run("compute", "firewall", "create", "x-1", "--source-range", "10.0.0.5")
	if v := prompttest.Values(p.Asked[0].Options); v != "allow ingress deny ingress" {
		t.Errorf("actions offered: %s", v)
	}
	// So does --direction, however it is written.
	for dir, want := range map[string]string{"egress": "allow egress deny egress", "Egress ": "allow egress deny egress", "": "allow ingress deny ingress"} {
		p = h.answer(prompttest.Abort{})
		_ = h.run("compute", "firewall", "create", "x-1", "--direction", dir, "--destination-range", "10.0.0.9")
		if v := prompttest.Values(p.Asked[0].Options); v != want {
			t.Errorf("--direction %q: actions offered: %s", dir, v)
		}
	}
}

// What someone else changes while the question is open is not undone: the
// rule is read again before it is written.
func TestFirewallChangedMeanwhile(t *testing.T) {
	for _, args := range [][]string{
		{"update", "no-db", "--source-range", ""},
		{"update", "no-db", "--add-source-range", "10.0.0.7"},
		{"ensure", "no-db", "--direction", "egress", "--deny", "tcp:3306", "--destination-range", "10.0.0.30"},
	} {
		h, _ := interactiveGCP(t, nil)
		to := func(dst string) {
			h.gce.addFirewall(&compute.Firewall{Name: "no-db", Network: "default", Direction: dirEgress, Priority: 1000, SourceRanges: []string{"10.0.0.6/32"},
				Denied: []*compute.FirewallDenied{{IPProtocol: "tcp", Ports: []string{"5432"}}}, DestinationRanges: []string{dst}})
		}
		to("10.0.0.9/32")
		h.rt.Stdin = &meanwhile{change: func() { to("10.0.0.20/32") }}
		err := h.run(append([]string{"compute", "firewall"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "changed by someone else") || len(h.gce.firewallWrites()) != 0 {
			t.Errorf("%v = %v", args, err)
		}
		if fw := h.gce.firewall("no-db"); !slices.Equal(fw.DestinationRanges, []string{"10.0.0.20/32"}) || !slices.Equal(fw.SourceRanges, []string{"10.0.0.6/32"}) {
			t.Errorf("%v left %+v", args, fw)
		}
	}
}

// An allow rule is read again too: a range that was taken out while the new
// ones were chosen stays out.
func TestFirewallAllowChangedMeanwhile(t *testing.T) {
	h, _ := interactiveGCP(t, nil)
	to := func(ranges ...string) {
		h.gce.addFirewall(&compute.Firewall{Name: "db", Network: "default", Direction: dirIngress, Priority: 1000, Allowed: tcpAllowed("5432"), SourceRanges: ranges})
	}
	to("10.0.0.5/32", "10.0.0.6/32")
	h.answer(prompttest.Label("Add source ranges"), prompttest.Then{Do: func() { to("10.0.0.5/32") }, Answer: []string{otherValue}}, "10.0.0.7")
	err := h.run("compute", "firewall", "update", "db")
	if err == nil || !strings.Contains(err.Error(), "changed by someone else") || !slices.Equal(h.gce.firewall("db").SourceRanges, []string{"10.0.0.5/32"}) {
		t.Errorf("update = %v, %v", err, h.gce.firewall("db").SourceRanges)
	}
}

// ruleStanding: which rules meet, and which leave another without effect.
func TestRuleStanding(t *testing.T) {
	rule := func(name string, prio int64, deny bool, spec, src, dst string, tags ...string) *compute.Firewall {
		list, err := parseAllow([]string{spec})
		if err != nil {
			t.Fatal(err)
		}
		fw := &compute.Firewall{Name: name, Network: "default", Direction: dirEgress, Priority: prio, TargetTags: tags}
		if src != "" {
			fw.SourceRanges = []string{src}
		}
		if dst != "" {
			fw.DestinationRanges = []string{dst}
		}
		if fw.Allowed = list; deny {
			fw.Allowed, fw.Denied = nil, asDenied(list)
		}
		return fw
	}
	sa := rule("deny-sa", 100, true, "all", "", "0.0.0.0/0")
	sa.TargetServiceAccounts = []string{"db@acme-prod.iam.gserviceaccount.com"}
	off := rule("deny-off", 100, true, "all", "", "0.0.0.0/0")
	off.Disabled = true
	in := rule("deny-in", 100, true, "all", "0.0.0.0/0", "")
	in.Direction = dirIngress
	other := rule("deny-other", 100, true, "all", "", "0.0.0.0/0")
	other.Network = "prod"
	for _, tc := range []struct {
		what string
		fw   *compute.Firewall
		all  []*compute.Firewall
		want string
	}{
		{"every protocol, port and address", rule("a", 1000, false, "tcp:5432", "10.0.0.5/32", "10.0.0.9/32"),
			[]*compute.Firewall{rule("d", 1000, true, "all", "", "0.0.0.0/0")}, "no effect"},
		{"a part of the ports", rule("a", 1000, false, "tcp:5432,3306", "", "10.0.0.9/32"),
			[]*compute.Firewall{rule("d", 900, true, "tcp:5432", "", "10.0.0.9/32")}, ""},
		{"a part of the addresses", rule("a", 1000, false, "tcp:5432", "", "10.0.0.0/8"),
			[]*compute.Firewall{rule("d", 900, true, "tcp:5432", "", "10.0.0.9/32")}, ""},
		{"a part of the instances", rule("a", 1000, false, "tcp:5432", "", "10.0.0.9/32"),
			[]*compute.Firewall{rule("d", 900, true, "tcp:5432", "", "10.0.0.9/32", "web")}, ""},
		{"no lower number than 0", rule("a", 1000, false, "tcp:5432", "", "10.0.0.9/32"),
			[]*compute.Firewall{rule("d", 0, true, "tcp:5432", "", "10.0.0.9/32")}, "matches everything it allows"},
		{"disabled, another direction, another network", rule("a", 1000, false, "tcp", "", "10.0.0.9/32"),
			[]*compute.Firewall{off, in, other}, ""},
		{"a service account target is not every instance", rule("a", 1000, false, "tcp", "", "10.0.0.9/32", "web"), []*compute.Firewall{sa}, ""},
		{"nothing in common", rule("d", 1000, true, "tcp:5432", "", "10.0.0.9/32"),
			[]*compute.Firewall{rule("a", 1000, false, "tcp:5432", "", "10.0.0.10/32"), rule("b", 1000, false, "udp:5432", "", "10.0.0.9/32"),
				rule("c", 1000, false, "tcp:1-5431", "", "10.0.0.9/32")}, "no allow rule of the network comes before it"},
		{"a tag and another tag", rule("d", 1000, true, "tcp:5432", "", "10.0.0.9/32", "db"),
			[]*compute.Firewall{rule("a", 900, false, "tcp", "", "10.0.0.0/8", "web"), rule("b", 900, false, "tcp", "", "10.0.0.0/8", "web", "db")},
			"still let through by an allow rule that comes first: b (priority 900)\n" +
				"still let through at an instance that is also a target of an allow rule that comes first: a (priority 900)"},
		{"other tags alone", rule("d", 1000, true, "tcp:5432", "", "10.0.0.9/32", "db"),
			[]*compute.Firewall{rule("a", 900, false, "tcp", "", "10.0.0.0/8", "web"), rule("b", 1000, false, "tcp", "", "10.0.0.0/8", "app")},
			"still let through at an instance that is also a target of an allow rule that comes first: a (priority 900)\n" +
				"at an instance that is also a target of these, it wins over what they allow: b (priority 1000)"},
		{"a tag and a service account", sa, []*compute.Firewall{rule("a", 90, false, "tcp", "", "10.0.0.0/8", "web")}, "also a target of an allow rule that comes first: a"},
	} {
		got := strings.Join(ruleStanding(tc.fw, tc.all), "\n")
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) || strings.Contains(got, "no allow rule") && strings.Contains(got, "comes first") {
			t.Errorf("%s: %q, want %q", tc.what, got, tc.want)
		}
	}
	if got := ruleStanding(rule("a", 1000, false, "tcp:5432", "", "10.0.0.9/32"), []*compute.Firewall{rule("d", 0, true, "tcp:5432", "", "10.0.0.9/32")}); strings.Contains(got[0], "--priority") {
		t.Errorf("priority 0 has no number below: %q", got)
	}
	var many []*compute.Firewall
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		many = append(many, rule(n, 1000, false, "tcp", "", "10.0.0.0/8"))
	}
	if got := ruleStanding(rule("deny", 1000, true, "tcp", "", "10.0.0.0/8"), many); !strings.HasSuffix(got[1], "e (priority 1000), 2 more") {
		t.Errorf("many = %q", got)
	}
}
