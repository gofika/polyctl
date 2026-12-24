package aws

import (
	"encoding/json"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// What the inventory list says of an instance: its state and addresses, the
// account and the zone it is in.
func TestInstanceResourceFacts(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	data, err := json.Marshal(instanceInfo{ID: "i-1", Name: "web-1", State: "running", Region: "us-east-1", AZ: "us-east-1a", PrivateIP: "10.0.0.5", PublicIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	got := h.rt.ResourceFacts([]inventory.Resource{{Platform: platform.AWS, Profile: "default", Type: platform.ResInstance, ID: "i-1", Name: "web-1", ParentID: "111122223333/us-east-1", Data: data}})
	if want := (app.ResourceFacts{Detail: "running, 203.0.113.10, 10.0.0.5", Account: "111122223333", Where: "us-east-1a"}); len(got) != 1 || got[0] != want {
		t.Errorf("facts = %+v, want %+v", got, want)
	}
}
