package gcp

import (
	"encoding/json"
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
		{"updated firewall rule web: source ranges 10.0.0.0/8 -> 10.0.0.0/24; priority 1000 (unchanged) " + where, []string{"compute", "firewall", "update", "web", "--source-range", "10.0.0.0/24"}},
		{"firewall rule web " + where + ": already as requested, nothing sent", []string{"compute", "firewall", "update", "web", "--source-range", "10.0.0.0/8"}},
		{"firewall rule web " + where, []string{"compute", "firewall", "delete", "web", "--yes"}},
		{"instance vm " + where + ", zone us-central1-a", []string{"compute", "instance", "reboot", "vm", "--yes"}},
		{"ip forwarding of instance vm set: false -> true " + where + ", zone us-central1-a (status RUNNING)", []string{"compute", "instance", "update", "vm", "--ip-forward"}},
		{"zone example-zone " + where + " (local inventory, synced just now)", []string{"dns", "zone", "get", "example-zone"}},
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

// Each row of zone list has the project of the zone.
func TestZoneListRowsHaveTheProject(t *testing.T) {
	h, g := multiDNS(t)
	g.addZone("p1", "one", "one.example", "public")
	g.addZone("p2", "two", "two.example", "public")
	if err := h.run("dns", "zone", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []struct{ ID, Profile, Project string }
	if err := json.Unmarshal(h.stdout.Bytes(), &rows); err != nil {
		t.Fatalf("%v in %s", err, h.stdout.String())
	}
	projects := map[string]bool{}
	for _, r := range rows {
		if project, _ := splitZoneID(r.ID); r.Project != project || r.Profile != "lab" {
			t.Errorf("row %+v, want project %q", r, project)
		}
		projects[r.Project] = true
	}
	if len(projects) < 2 {
		t.Errorf("projects listed: %v", projects)
	}
}

// A place in a project is a zone or a region by the form of its name, also
// for an AI zone.
func TestPlaceOfTellsZonesFromRegions(t *testing.T) {
	for location, want := range map[string]string{
		"us-central1-a": "zone", "us-central1-ai1a": "zone", "us-south1-ai1b": "zone", "northamerica-northeast1-c": "zone",
		"us-central1": "region", "europe-west12": "region", "global": "", "": "",
	} {
		got := placeOf("lab", "p1", location)
		if (want == "zone") != (got.Zone == location && location != "") || (want == "region") != (got.Region == location && location != "") {
			t.Errorf("%q: zone %q, region %q, want a %s", location, got.Zone, got.Region, want)
		}
	}
}
