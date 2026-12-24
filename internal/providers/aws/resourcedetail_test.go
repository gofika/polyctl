package aws

import (
	"encoding/json"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// The DETAIL of an instance in the inventory is its state and addresses.
func TestInstanceResourceDetail(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	data, err := json.Marshal(instanceInfo{ID: "i-1", Name: "web-1", State: "running", Region: "us-east-1", PrivateIP: "10.0.0.5", PublicIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	got := h.rt.ResourceDetails([]inventory.Resource{{Platform: platform.AWS, Profile: "default", Type: platform.ResInstance, ID: "i-1", Name: "web-1", Data: data}})
	if len(got) != 1 || got[0] != "running, 203.0.113.10, 10.0.0.5" {
		t.Errorf("detail = %q", got)
	}
}
