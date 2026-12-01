package gcp

import (
	"reflect"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// What the Google Cloud tables fold: the project, region, zone or network
// every row shares, and the columns that are blank on every row.
func TestTablesFold(t *testing.T) {
	headers := func(t *testing.T, what string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: headers %v, want %v", what, got, want)
		}
	}

	g, folded := zoneGrid([]platform.Zone{
		{ID: "p1/example-com", Name: "example.com", Status: "public", Nameservers: []string{"ns-cloud-a1.googledomains.com"}},
		{ID: "p1/example-org", Name: "example.org", Status: "public", Nameservers: []string{"ns-cloud-a1.googledomains.com"}},
	}).Fold()
	headers(t, "zones of one project", g.Headers, []string{"ZONE", "DNS_NAME", "VISIBILITY", "NAMESERVERS"})
	if folded != "project p1" {
		t.Errorf("zones of one project: folded %q", folded)
	}
	g, folded = zoneGrid([]platform.Zone{
		{ID: "p1/example-com", Name: "example.com", Status: "public", Extra: map[string]any{"description": "main"}},
		{ID: "p2/corp", Name: "corp.internal", Status: "private"},
	}).Fold()
	headers(t, "zones of two projects", g.Headers, []string{"ZONE", "PROJECT", "DNS_NAME", "VISIBILITY", "DESCRIPTION"})
	if folded != "" {
		t.Errorf("zones of two projects: folded %q", folded)
	}

	g, folded = subnetGrid([]subnetView{
		{Name: "a", Project: "p1", Region: "us-central1", Network: "net-a", Range: "10.0.0.0/24"},
		{Name: "b", Project: "p1", Region: "us-central1", Network: "net-b", Range: "10.0.1.0/24"},
	}).Fold()
	headers(t, "plain subnetworks of one region", g.Headers, []string{"NAME", "NETWORK", "RANGE"})
	if folded != "project p1, region us-central1" {
		t.Errorf("subnetworks of one region: folded %q", folded)
	}

	// Load balancers whose health was not read have no HEALTH column.
	g, _ = lbListGrid([]lbRow{
		{Name: "fr-a", Project: "p1", Region: "us-central1", Protocol: "TCP", IPAddress: "34.1.2.3", Port: "80", Backends: []string{"bs-a"}, Health: "-"},
		{Name: "fr-b", Project: "p1", Protocol: "TCP", IPAddress: "34.1.2.4", Port: "443", Backends: []string{"bs-b"}, Health: "-"},
	}, []string{headerProject}).Fold()
	headers(t, "load balancers without health", g.Headers, []string{"NAME", "REGION", "PROTOCOL", "IP", "PORT", "BACKEND"})
	g, _ = lbListGrid([]lbRow{
		{Name: "fr-a", Project: "p1", Region: "us-central1", Protocol: "TCP", IPAddress: "34.1.2.3", Port: "80", Backends: []string{"bs-a"}, Health: "1/1 healthy"},
		{Name: "fr-b", Project: "p1", Region: "us-central1", Protocol: "TCP", IPAddress: "34.1.2.4", Port: "443", Health: "-"},
	}, []string{headerProject}).Fold()
	headers(t, "load balancers with health", g.Headers, []string{"NAME", "PROTOCOL", "IP", "PORT", "BACKEND", "HEALTH"})

	// The default project and a disabled one the credentials do not list
	// have no name, number or state.
	g, _ = projectGrid([]projectRow{{ProjectID: "p1", Enabled: true, Default: true}}).Fold()
	headers(t, "project without details", g.Headers, []string{"PROJECT_ID", "ENABLED"})
	g, _ = recordGrid([]platform.Record{{ID: "r1", Name: "example.com", Type: "A", Value: "192.0.2.1", TTL: 300}}).Fold()
	headers(t, "records", g.Headers, []string{"NAME", "TYPE", "VALUE", "TTL", "ID"})
}

// A list of one project names it in the title and not in a column; the
// network, region or zone every row shares follows in the heading.
func TestListsFoldWhatRowsShare(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	h.gce.addFirewall(&compute.Firewall{Name: "a-ssh", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}}})
	h.gce.addFirewall(&compute.Firewall{Name: "a-web", Network: "default", Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"80"}}}})
	if err := h.run("compute", "firewall", "list"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(strings.SplitN(h.stdout.String(), "\n", 2)[0]); !reflect.DeepEqual(got, []string{"NAME", "DIR", "PRI", "ALLOW", "SOURCES"}) {
		t.Errorf("firewall list headers = %v\n%s", got, h.stdout.String())
	}
	if got, want := h.stderr.String(), "2 firewall rules in project proj via gcp/lab, network default\n"; got != want {
		t.Errorf("firewall list heading = %q, want %q", got, want)
	}

	h.gce.addRule("us-central1", "fr-web", "", "34.1.2.3", "80-80", nil)
	h.gce.addRule("global", "fr-global", "", "34.1.2.4", "443-443", nil)
	if err := h.run("compute", "forwarding-rule", "list"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	if got := strings.Fields(strings.SplitN(out, "\n", 2)[0]); !reflect.DeepEqual(got, []string{"NAME", "REGION", "IP", "PORT", "PROTOCOL", "SCHEME"}) ||
		!strings.Contains(out, "global") || !strings.Contains(out, "us-central1") {
		t.Errorf("forwarding-rule list:\n%s", out)
	}
	if got, want := h.stderr.String(), "2 forwarding rules in project proj via gcp/lab\n"; got != want {
		t.Errorf("forwarding-rule list heading = %q, want %q", got, want)
	}
	if err := h.run("compute", "forwarding-rule", "list", "--global"); err != nil {
		t.Fatal(err)
	}
	if got, want := h.stderr.String(), "1 forwarding rule in project proj via gcp/lab, region global\n"; got != want {
		t.Errorf("global forwarding-rule list heading = %q, want %q", got, want)
	}
}
