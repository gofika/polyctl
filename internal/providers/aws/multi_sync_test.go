package aws

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

func (h *multiHarness) addProdInstance(region string, in *fakeInstance) {
	h.prod.mu.Lock()
	defer h.prod.mu.Unlock()
	h.prod.inst.init()
	if in.az == "" {
		in.az = region + "a"
	}
	if in.arch == "" {
		in.arch = "x86_64"
	}
	if in.rootDevice == "" {
		in.rootDevice = "/dev/xvda"
	}
	h.prod.inst.byRegion[region] = append(h.prod.inst.byRegion[region], in)
}

func (h *multiHarness) syncInstances() ([]app.SyncReport, error) {
	return h.rt.SyncAccount(context.Background(), config.AccountRef{Profile: "lab", Platform: platform.AWS}, []platform.ResourceType{platform.ResInstance})
}

func (h *multiHarness) instanceParents() []string {
	h.t.Helper()
	db, err := h.rt.DB()
	if err != nil {
		h.t.Fatal(err)
	}
	rows, err := db.List(context.Background(), inventory.Query{Platform: platform.AWS, Profile: "lab", Type: platform.ResInstance})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.ID+"@"+r.ParentID)
	}
	sort.Strings(out)
	return out
}

func TestSyncCoversEveryEnabledAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
	if _, err := h.syncInstances(); err != nil {
		t.Fatal(err)
	}
	want := []string{"i-0aaaaaaaaaaaaaaa1@" + acctMain + "/ap-east-1", "i-0bbbbbbbbbbbbbbb2@" + acctProd + "/eu-west-1"}
	if got := h.instanceParents(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("rows = %v, want %v", got, want)
	}

	// A disabled account is not synced: its rows go at the next sync.
	h.setMeta(metaDisabledAccounts, acctProd)
	if _, err := h.syncInstances(); err != nil {
		t.Fatal(err)
	}
	if got := h.instanceParents(); len(got) != 1 || got[0] != want[0] {
		t.Errorf("rows with prod disabled = %v", got)
	}
}

func TestSyncKeepsTheRowsOfAFailedAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
	if _, err := h.syncInstances(); err != nil {
		t.Fatal(err)
	}
	h.prod.mu.Lock()
	h.prod.find.regionErr = map[string]error{"eu-west-1": &fakeAPIError{"AuthFailure", "expired"}}
	h.prod.mu.Unlock()
	h.addInstance("ap-east-1", running("i-0ccccccccccccccc3", "new"))
	reps, err := h.syncInstances()
	if err != nil || len(reps) != 1 || reps[0].Err == nil || platform.AsRegionSyncError(reps[0].Err) == nil {
		t.Fatalf("sync = %+v, %v", reps, err)
	}
	if !strings.Contains(reps[0].Error, "polyctl aws account disable "+acctProd+" --profile lab") {
		t.Errorf("the failure does not name the way out: %s", reps[0].Error)
	}
	got := h.instanceParents()
	if len(got) != 3 {
		t.Errorf("rows = %v, want the rows of prod kept and the new one of main", got)
	}

	// Every account failing is a plain error with its exit code.
	h.ec2.mu.Lock()
	h.ec2.find.regionErr = map[string]error{"ap-east-1": &fakeAPIError{"AuthFailure", "expired"}}
	h.ec2.mu.Unlock()
	reps, _ = h.syncInstances()
	if len(reps) != 1 || reps[0].Err == nil || platform.AsRegionSyncError(reps[0].Err) != nil || !errors.Is(reps[0].Err, platform.ErrUnauthorized) {
		t.Fatalf("sync with every account failing = %+v", reps)
	}
	if got := h.instanceParents(); len(got) != 3 {
		t.Errorf("rows after a total failure = %v", got)
	}
}
