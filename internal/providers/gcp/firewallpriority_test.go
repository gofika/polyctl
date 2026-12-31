package gcp

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

var detailParts = regexp.MustCompile("[,;] ")

// The priority a dry run shows is the one the run reports and Compute Engine
// gets, for every direction and action, 0 and the default included.
func TestFirewallPriorityReported(t *testing.T) {
	kinds := []struct {
		name       string
		rule, more []string
	}{
		{"ingress allow", []string{"--allow", "tcp:22", "--source-range", "10.0.0.0/24"}, []string{"--allow", "tcp:80", "--source-range", "10.0.0.0/24"}},
		{"ingress deny", []string{"--deny", "tcp:22", "--source-range", "10.0.0.0/24"}, []string{"--deny", "tcp:80", "--source-range", "10.0.0.0/24"}},
		{"egress allow", []string{"--direction", "egress", "--allow", "tcp:22", "--destination-range", "10.0.0.0/24"}, []string{"--direction", "egress", "--allow", "tcp:80", "--destination-range", "10.0.0.0/24"}},
		{"egress deny", []string{"--direction", "egress", "--deny", "tcp:22", "--destination-range", "10.0.0.0/24"}, []string{"--direction", "egress", "--deny", "tcp:80", "--destination-range", "10.0.0.0/24"}},
	}
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			h := newGCPHarness(t, app.Flags{}, nil)
			// both runs a command dry and then for real, and compares what
			// the two say with the rule Compute Engine has after them.
			both := func(name string, action platform.Action, detail string, want int64, args ...string) {
				t.Helper()
				args = append([]string{"compute", "firewall"}, append(args, "--yes")...)
				h.gce.firewallWrites()
				if err := h.runDry(args...); err != nil {
					t.Fatalf("%v (dry): %v\n%s", args, err, h.stderr.String())
				}
				if w := h.gce.firewallWrites(); len(w) != 0 {
					t.Fatalf("%v: a dry run wrote %v", args, w)
				}
				dry := h.report().Changes[0]
				if err := h.run(args...); err != nil {
					t.Fatalf("%v: %v\n%s", args, err, h.stderr.String())
				}
				done := h.report().Changes[0]
				if done.Action != action || dry.Detail != done.Detail || !slices.Contains(detailParts.Split(done.Detail, -1), detail) {
					t.Errorf("%v: %s %q, dry run %q, want %s with %q", args, done.Action, done.Detail, dry.Detail, action, detail)
				}
				p := strconv.FormatInt(want, 10)
				if dry.Attrs["priority"] != p || done.Attrs["priority"] != p || h.gce.firewall(name).Priority != want {
					t.Errorf("%v: priority %q in the dry run, %q in the report, %d written, want %s", args, dry.Attrs["priority"], done.Attrs["priority"], h.gce.firewall(name).Priority, p)
				}
			}
			rule := func(command, name string, flags ...string) []string {
				return append([]string{command, name}, append(slices.Clone(k.rule), flags...)...)
			}
			more := func(name string, flags ...string) []string {
				return append([]string{"ensure", name}, append(slices.Clone(k.more), flags...)...)
			}

			both("a", platform.Created, "priority 1000", 1000, rule("create", "a")...)
			both("b", platform.Created, "priority 0", 0, rule("create", "b", "--priority", "0")...)
			both("c", platform.Created, "priority 1000", 1000, rule("ensure", "c")...)
			both("d", platform.Created, "priority 0", 0, rule("ensure", "d", "--priority", "0")...)

			both("a", platform.Updated, "priority 1000 -> 0", 0, "update", "a", "--description", "x", "--priority", "0")
			both("a", platform.Updated, "priority 0 (unchanged)", 0, "update", "a", "--description", "y")
			both("a", platform.Updated, "priority 0 -> 900", 900, "update", "a", "--description", "z", "--priority", "900")
			both("a", platform.Unchanged, "priority 900", 900, "update", "a", "--priority", "900")

			both("b", platform.Unchanged, "priority 0", 0, rule("ensure", "b")...)
			both("b", platform.Updated, "priority 0 (unchanged)", 0, more("b")...)
			both("b", platform.Updated, "priority 0 -> 800", 800, rule("ensure", "b", "--description", "x", "--priority", "800")...)
			both("d", platform.Updated, "priority 0 -> 65535", 65535, more("d", "--priority", "65535")...)
		})
	}
}

// yaml has the priority as json does, and the table shows it.
func TestFirewallPriorityOutputs(t *testing.T) {
	for output, want := range map[string]string{"yaml": "priority: \"0\"\n", "table": "priority 0"} {
		h := newGCPHarness(t, app.Flags{Output: output}, nil)
		if err := h.run("compute", "firewall", "create", "web", "--allow", "tcp:80", "--source-range", "10.0.0.0/24", "--priority", "0"); err != nil {
			t.Fatal(err)
		}
		if got := h.stdout.String(); !strings.Contains(got, want) {
			t.Errorf("%s: no %q in\n%s", output, want, got)
		}
	}
}

// The rule that opens the login port says its priority too, the one it has
// when it is there already.
func TestAccessRulePriority(t *testing.T) {
	h, _ := accessHarness(t, app.Flags{}, nil)
	h.gce.addInstance("proj", "us-central1-a", "web-1", "10.0.0.5", "203.0.113.10")
	open := func() platform.Change {
		t.Helper()
		if err := h.run("compute", "instance", "access", "web-1"); err != nil {
			t.Fatalf("%v\n%s", err, h.stderr.String())
		}
		return h.report().Changes[0]
	}
	if c := open(); c.Action != platform.Created || c.Attrs["priority"] != "1000" || h.gce.firewall("polyctl-bastion-ssh").Priority != 1000 {
		t.Errorf("created: %+v", c)
	}
	fw := h.gce.firewall("polyctl-bastion-ssh")
	fw.Priority = 500
	h.gce.addFirewall(fw)
	if c := open(); c.Action != platform.Unchanged || c.Detail != "priority 500" || c.Attrs["priority"] != "500" {
		t.Errorf("unchanged: %+v", c)
	}
}
