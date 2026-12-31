package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// An egress rule names both ends: create sends both lists, update changes
// and clears the sources, ensure adds to them.
func TestFirewallBothEnds(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	run := func(args ...string) {
		t.Helper()
		if err := h.run(append([]string{"compute", "firewall"}, args...)...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, h.stderr.String())
		}
	}
	ends := func() string {
		fw := h.gce.firewall("app-to-db")
		return strings.Join(fw.SourceRanges, ",") + " to " + strings.Join(fw.DestinationRanges, ",")
	}
	row := func() string { return rows(h.report())[0] }

	run("create", "app-to-db", "--direction", "egress", "--allow", "tcp:5432", "--source-range", "10.0.0.5", "--destination-range", "10.0.0.9", "--priority", "900")
	if fw := h.gce.firewall("app-to-db"); fw.Direction != dirEgress || ends() != "10.0.0.5/32 to 10.0.0.9/32" {
		t.Fatalf("created = %+v", fw)
	}
	rep := h.report()
	if got := rows(rep)[0]; got != "firewall/app-to-db created egress, tcp:5432, from 10.0.0.5/32, to 10.0.0.9/32, every instance, priority 900, network default" {
		t.Errorf("report = %q", got)
	}
	if a := rep.Changes[0].Attrs; a["source_ranges"] != "10.0.0.5/32" || a["destination_ranges"] != "10.0.0.9/32" {
		t.Errorf("attrs = %v", a)
	}

	run("update", "app-to-db", "--source-range", "10.0.0.5", "--source-range", "10.0.0.6")
	if got := row(); ends() != "10.0.0.5/32,10.0.0.6/32 to 10.0.0.9/32" || got != "firewall/app-to-db updated source ranges 10.0.0.5/32 -> 10.0.0.5/32,10.0.0.6/32; priority 900 (unchanged)" {
		t.Errorf("update: %s, %q", ends(), got)
	}
	run("update", "app-to-db", "--add-source-range", "10.0.0.7")
	if ends() != "10.0.0.5/32,10.0.0.6/32,10.0.0.7/32 to 10.0.0.9/32" {
		t.Errorf("add: %s", ends())
	}
	run("ensure", "app-to-db", "--direction", "egress", "--allow", "tcp:5432", "--source-range", "10.0.0.8", "--destination-range", "10.0.0.9")
	if got := row(); ends() != "10.0.0.5/32,10.0.0.6/32,10.0.0.7/32,10.0.0.8/32 to 10.0.0.9/32" || got != "firewall/app-to-db updated +source 10.0.0.8/32 (now 4 ranges); priority 900 (unchanged)" {
		t.Errorf("ensure: %s, %q", ends(), got)
	}
	// "" clears the list that limits the rule, with the whole rule sent
	// back; the destinations of an egress rule cannot be emptied.
	h.gce.firewallWrites()
	run("update", "app-to-db", "--source-range", "")
	if ends() != " to 10.0.0.9/32" || !slices.Equal(h.gce.firewallWrites(), []string{"PUT firewalls/app-to-db"}) ||
		!strings.Contains(h.stderr.String(), "without source ranges rule app-to-db applies to every address") {
		t.Errorf("clear: %s\n%s", ends(), h.stderr.String())
	}
	for _, args := range [][]string{{"--destination-range", ""}, {"--add-source-range", "10.0.0.5"}} {
		if err := h.run(append([]string{"compute", "firewall", "update", "app-to-db"}, args...)...); exitClass(err) != "usage" || len(h.gce.firewallWrites()) != 0 {
			t.Errorf("update %v = %v", args, err)
		}
	}
	// The rule applies to every source: a source would narrow it.
	run("ensure", "app-to-db", "--direction", "egress", "--allow", "tcp:5432", "--source-range", "10.0.0.5", "--destination-range", "10.0.0.9")
	if ends() != " to 10.0.0.9/32" || !strings.Contains(row(), "unchanged tcp:5432, to 10.0.0.9/32, every instance") {
		t.Errorf("ensure without sources: %s, %q", ends(), row())
	}

	// Another destination would be open to every source, not to the one named.
	if err := h.run("compute", "firewall", "ensure", "app-to-db", "--direction", "egress", "--allow", "tcp:5432", "--source-range", "10.0.0.5", "--destination-range", "10.0.0.10"); exitClass(err) != "general" ||
		!strings.Contains(err.Error(), "not only to 10.0.0.5/32") || ends() != " to 10.0.0.9/32" {
		t.Errorf("wider than asked = %v, %s", err, ends())
	}

	// An ingress rule takes both as well, when the direction is named.
	run("create", "to-alias", "--direction", "ingress", "--allow", "tcp:80", "--source-range", "10.0.0.0/8", "--destination-range", "10.0.0.128/25")
	if fw := h.gce.firewall("to-alias"); fw.Direction != dirIngress || !slices.Equal(fw.DestinationRanges, []string{"10.0.0.128/25"}) {
		t.Errorf("ingress = %+v", fw)
	}
}

// list has a DESTINATIONS column when a rule has some, and get shows both
// lists of a rule that has both.
func TestFirewallBothEndsShown(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	addRules(h, &compute.Firewall{Name: "in", Allowed: tcpAllowed("22"), SourceRanges: []string{"10.0.0.0/8"}})
	if err := h.run("compute", "firewall", "list"); err != nil || strings.Contains(h.stdout.String(), "DESTINATIONS") {
		t.Fatalf("list = %v\n%s", err, h.stdout.String())
	}
	addRules(h, &compute.Firewall{Name: "out", Direction: dirEgress, Allowed: tcpAllowed("5432"), SourceRanges: []string{"10.0.0.5/32"}, DestinationRanges: []string{"10.0.0.9/32", "10.0.0.10/32"}})
	if err := h.run("compute", "firewall", "list"); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(h.stdout.String(), "\n") {
		if strings.HasPrefix(line, "out") {
			out = strings.Fields(line)
		}
	}
	if !strings.Contains(h.stdout.String(), "DESTINATIONS") || len(out) < 2 || !slices.Equal(out[len(out)-2:], []string{"1", "2"}) {
		t.Errorf("list:\n%s", h.stdout.String())
	}
	if err := h.run("compute", "firewall", "get", "out"); err != nil || !strings.Contains(h.stdout.String(), "10.0.0.5/32") || !strings.Contains(h.stdout.String(), "10.0.0.9/32, 10.0.0.10/32") {
		t.Errorf("get = %v\n%s", err, h.stdout.String())
	}
}

// On a terminal, an egress rule is asked for its sources after its
// destinations (none: no limit), and update offers the limit.
func TestFirewallBothEndsAsked(t *testing.T) {
	h, _ := interactiveGCP(t, nil)
	p := h.answer([]string{otherValue}, "10.0.0.9", []string{otherValue}, "10.0.0.5")
	if err := h.run("compute", "firewall", "create", "app-to-db", "--direction", "egress", "--allow", "tcp:5432"); err != nil {
		t.Fatalf("create: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	if l := prompttest.Labels(p.Find("Source ranges of the rule (none: every address its instances send from)").Options); strings.Contains(l, "0.0.0.0/0") {
		t.Errorf("sources offered:\n%s", l)
	}
	fw := h.gce.firewall("app-to-db")
	if fw == nil || !slices.Equal(fw.SourceRanges, []string{"10.0.0.5/32"}) || !slices.Equal(fw.DestinationRanges, []string{"10.0.0.9/32"}) {
		t.Fatalf("rule = %+v", fw)
	}
	h.answer(prompttest.Label("Source ranges"), "10.0.0.5, 10.0.0.6")
	if err := h.run("compute", "firewall", "update", "app-to-db"); err != nil {
		t.Fatalf("update: %v", err)
	}
	h.answer(prompttest.Label("Add destination ranges"), []string{otherValue}, "10.0.0.128/25")
	if err := h.run("compute", "firewall", "update", "app-to-db"); err != nil {
		t.Fatalf("add: %v", err)
	}
	if fw := h.gce.firewall("app-to-db"); !slices.Equal(fw.SourceRanges, []string{"10.0.0.5/32", "10.0.0.6/32"}) || !slices.Equal(fw.DestinationRanges, []string{"10.0.0.128/25", "10.0.0.9/32"}) {
		t.Errorf("rule = %+v", fw)
	}
}
