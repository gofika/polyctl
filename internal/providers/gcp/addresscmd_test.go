package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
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
