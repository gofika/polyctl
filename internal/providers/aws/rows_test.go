package aws

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func TestParentOfAndLocationOf(t *testing.T) {
	for _, tc := range []struct{ account, region, parent string }{
		{"111111111111", "us-east-1", "111111111111/us-east-1"},
		{"111111111111", "", "111111111111"},
		{"", "us-east-1", "us-east-1"},
	} {
		if got := parentOf(tc.account, tc.region); got != tc.parent {
			t.Errorf("parentOf(%q, %q) = %q", tc.account, tc.region, got)
		}
		if a, r := locationOf(tc.parent); a != tc.account || r != tc.region {
			t.Errorf("locationOf(%q) = %q, %q", tc.parent, a, r)
		}
	}
}

func TestStampRows(t *testing.T) {
	res := stampRows("222222222222", []platform.Resource{
		instanceInfo{ID: "i-1", Region: "eu-west-1"}.resource(),
		dbInstance{ID: "db1", Region: "eu-west-1"}.resource(),
		sgResource(platform.SecurityGroup{ID: "sg-1", Region: "eu-west-1"}),
		{Type: platform.ResZone, ID: "Z1", Data: platform.Zone{ID: "Z1"}},
	})
	if res[0].ParentID != "222222222222/eu-west-1" || res[0].Data.(instanceInfo).Account != "222222222222" {
		t.Errorf("instance = %+v", res[0])
	}
	if res[1].ID != "222222222222/eu-west-1/db1" {
		t.Errorf("db id = %q", res[1].ID)
	}
	if res[2].ParentID != "222222222222/eu-west-1" || res[3].ParentID != "222222222222" {
		t.Errorf("parents = %q, %q", res[2].ParentID, res[3].ParentID)
	}
}
