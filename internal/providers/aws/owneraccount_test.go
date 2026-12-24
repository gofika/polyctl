package aws

import (
	"context"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/platform"
)

// The account of a hosted zone or a registered domain is the parent of its
// row, else the account of a console login; a row synced before, by a login
// with access keys, names none, and neither does one of a login that covers
// the profiles of the AWS files, whose own account may be another.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	console := map[string]string{metaMethod: methodConsole, metaAccountID: "111111111111"}
	keys := map[string]string{metaMethod: methodKeys, metaRegion: "us-east-1"}
	files := map[string]string{metaMethod: methodProfile, metaAccountID: "111111111111"}
	for _, tc := range []struct {
		meta   map[string]string
		parent string
		want   string
	}{
		{keys, "123456789012", "123456789012"},
		{console, "123456789012", "123456789012"},
		{console, "", "111111111111"},
		{keys, "", ""},
		{files, "123456789012", "123456789012"},
		{files, "", ""},
	} {
		if got := p.OwnerAccount(tc.meta, platform.ResZone, "Z1", tc.parent, nil).ID; got != tc.want {
			t.Errorf("OwnerAccount(%v, parent %q) = %q, want %q", tc.meta, tc.parent, got, tc.want)
		}
	}
}

// A sync stores the account of the credentials as the parent of every
// zone row, asking sts once; when sts cannot say, the sync still succeeds
// and the rows have no parent.
func TestSyncZonesCarryTheAccount(t *testing.T) {
	ctx := context.Background()
	zones := []r53types.HostedZone{
		{Id: awssdk.String("/hostedzone/Z1"), Name: awssdk.String("example.com.")},
		{Id: awssdk.String("/hostedzone/Z2"), Name: awssdk.String("example.net.")},
	}
	f := newFakeRoute53()
	f.zones = zones
	c := testClient(f)
	id := &fakeSTS{out: &sts.GetCallerIdentityOutput{Account: awssdk.String("123456789012")}}
	c.sts = id
	for range 2 {
		res, err := c.Sync(ctx, platform.ResZone)
		if err != nil || len(res) != 2 || res[0].ParentID != "123456789012" || res[1].ParentID != "123456789012" {
			t.Fatalf("Sync = %+v, %v", res, err)
		}
	}
	if id.calls != 1 {
		t.Errorf("sts was asked %d times, want once", id.calls)
	}

	f = newFakeRoute53()
	f.zones = zones
	c = testClient(f)
	c.sts = &fakeSTS{err: &fakeAPIError{"AccessDenied", "x"}}
	if res, err := c.Sync(ctx, platform.ResZone); err != nil || len(res) != 2 || res[0].ParentID != "" {
		t.Errorf("Sync without an identity = %+v, %v", res, err)
	}
	// A client without sts (a test client) does the same.
	f = newFakeRoute53()
	f.zones = zones
	if res, err := testClient(f).Sync(ctx, platform.ResZone); err != nil || len(res) != 2 || res[0].ParentID != "" {
		t.Errorf("Sync without sts = %+v, %v", res, err)
	}
}

// A login that covers the profiles of the AWS files reaches several
// accounts, so none of them tells whose it is.
func TestLoginHolder(t *testing.T) {
	p := &provider{}
	for _, tc := range []struct {
		meta map[string]string
		want string
	}{
		{map[string]string{metaMethod: methodKeys, metaAccountID: "111122223333"}, "111122223333"},
		{map[string]string{metaMethod: methodConsole, metaAccountID: "111122223333"}, "111122223333"},
		{map[string]string{metaMethod: methodProfile, metaAccountID: "111122223333"}, ""},
	} {
		if kind, name := p.LoginHolder(tc.meta); kind != "account" || name != tc.want {
			t.Errorf("LoginHolder(%v) = %q %q, want %q", tc.meta, kind, name, tc.want)
		}
	}
}
