package gcp

import (
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
)

// Every message of the commands names the login with the project, once, and
// json carries the project.
func TestMessagesNameTheProject(t *testing.T) {
	const where = "via gcp/lab, project proj"
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"no certificate expires within 30 days " + where, []string{"compute", "ssl-certificate", "list", "--expiring-in", "30"}},
		{"created firewall rule db on network default " + where, []string{"compute", "firewall", "create", "db", "--network", "default", "--allow", "tcp:80", "--source-range", "10.0.0.0/8"}},
		{"updated firewall rule web: source ranges 10.0.0.0/8 -> 10.1.0.0/16 " + where, []string{"compute", "firewall", "update", "web", "--source-range", "10.1.0.0/16"}},
		{"firewall rule web " + where + ": already as requested, nothing sent", []string{"compute", "firewall", "update", "web", "--source-range", "10.0.0.0/8"}},
		{"firewall rule web " + where, []string{"compute", "firewall", "delete", "web", "--yes"}},
		{"instance vm " + where + ", zone us-central1-a", []string{"compute", "instance", "reboot", "vm", "--yes"}},
		{"ip forwarding of instance vm set: false -> true " + where + ", zone us-central1-a (status RUNNING)", []string{"compute", "instance", "update", "vm", "--ip-forward"}},
		{"zone example-zone " + where + " (local inventory)", []string{"dns", "zone", "get", "example-zone"}},
		{"set new.example.com A to 192.0.2.7, 192.0.2.8 in zone example-zone " + where, []string{"dns", "record", "upsert", "example-zone", "new", "A", "192.0.2.7", "192.0.2.8"}},
		{"deleted record set www.example.com A in zone example-zone " + where, []string{"dns", "record", "delete", "example-zone", "www", "A", "--yes"}},
	} {
		var h *gcpHarness
		if tc.args[0] == "dns" {
			h, _ = dnsHarness(t)
		} else {
			h = newGCPHarness(t, app.Flags{}, nil)
		}
		h.gce.addInstance("proj", "us-central1-a", "vm", "10.0.0.2", "34.1.2.3")
		h.gce.addFirewall(&compute.Firewall{Name: "web", Network: "default", SourceRanges: []string{"10.0.0.0/8"}, Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"80"}}}})
		if err := h.run(tc.args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		got := h.stderr.String()
		if !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "gcp/lab") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		if out := h.stdout.String(); strings.HasPrefix(out, "{") && !strings.Contains(out, `"project": "proj"`) {
			t.Errorf("%v: no project in %s", tc.args, out)
		}
	}
}
