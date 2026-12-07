package aws

import (
	"context"
	"errors"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// routeRoute53 gives each fake account its own Route 53, by the key id of
// the credentials.
func routeRoute53(t *testing.T, byKey map[string]*fakeRoute53) {
	t.Helper()
	old := newRoute53
	newRoute53 = func(cfg awssdk.Config) route53API {
		if cfg.Credentials != nil {
			if c, err := cfg.Credentials.Retrieve(context.Background()); err == nil && byKey[c.AccessKeyID] != nil {
				return byKey[c.AccessKeyID]
			}
		}
		return newFakeRoute53()
	}
	t.Cleanup(func() { newRoute53 = old })
}

func TestDNSCallsFindTheAccountOfTheZone(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	main, prod := newFakeRoute53(), newFakeRoute53()
	main.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZMAIN"), Name: awssdk.String("example.com.")}}
	prod.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZPROD"), Name: awssdk.String("example.net.")}}
	prod.sets["ZPROD"] = []r53types.ResourceRecordSet{{Name: awssdk.String("www.example.net."), Type: "A", TTL: awssdk.Int64(60),
		ResourceRecords: []r53types.ResourceRecord{{Value: awssdk.String("192.0.2.1")}}}}
	routeRoute53(t, map[string]*fakeRoute53{"KEY" + acctMain: main, "KEY" + acctProd: prod})
	ctx := context.Background()
	c, err := openProfile(ctx, h.rt, "lab")
	if err != nil {
		t.Fatal(err)
	}
	zones, err := c.ListZones(ctx)
	if err != nil || len(zones) != 2 {
		t.Fatalf("ListZones = %+v, %v", zones, err)
	}
	if zones[1].Extra["account_id"] != acctProd {
		t.Errorf("the zone of prod does not name its account: %+v", zones[1])
	}
	// A new client knows nothing of the list: it finds the zone.
	c, _ = openProfile(ctx, h.rt, "lab")
	recs, err := c.ListRecords(ctx, "ZPROD")
	if err != nil || len(recs) != 1 || recs[0].Value != "192.0.2.1" {
		t.Fatalf("ListRecords of the zone of prod = %+v, %v", recs, err)
	}
	if _, err := c.CreateRecord(ctx, "ZPROD", recs[0]); err != nil && len(prod.changes) == 0 {
		t.Fatalf("CreateRecord = %v", err)
	}
	if len(main.changes) != 0 || len(prod.changes) == 0 {
		t.Errorf("the change went to the wrong account: main %d, prod %d", len(main.changes), len(prod.changes))
	}
}

func TestZoneRefreshKeepsTheZonesOfAFailedAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	main, prod := newFakeRoute53(), newFakeRoute53()
	main.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZMAIN"), Name: awssdk.String("example.com.")}}
	prod.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZPROD"), Name: awssdk.String("example.net.")}}
	routeRoute53(t, map[string]*fakeRoute53{"KEY" + acctMain: main, "KEY" + acctProd: prod})
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Refresh = "", false }()
	zoneRows := func() int {
		t.Helper()
		db, err := h.rt.DB()
		if err != nil {
			t.Fatal(err)
		}
		rows, err := db.List(context.Background(), inventory.Query{Platform: platform.AWS, Profile: "lab", Type: platform.ResZone})
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	if err := h.run("route53", "zone", "list"); err != nil || zoneRows() != 2 {
		t.Fatalf("zone list = %v, %d rows", err, zoneRows())
	}
	prod.getZoneErr = &fakeAPIError{"Throttling", "slow down"}
	h.rt.Flags.Refresh = true
	if err := h.run("route53", "zone", "list"); err != nil {
		t.Fatal(err)
	}
	if n := zoneRows(); n != 2 {
		t.Errorf("zone list --refresh with prod failing left %d rows, want the zone of prod kept", n)
	}
	// A lookup that reads the zones live keeps them too.
	if _, err := resolveZone(context.Background(), h.rt, "example.com"); err != nil {
		t.Fatal(err)
	}
	if n := zoneRows(); n != 2 {
		t.Errorf("resolveZone with prod failing left %d rows", n)
	}
}

func TestDNSCallsSkipADisabledHomeAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	main, prod := newFakeRoute53(), newFakeRoute53()
	main.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZMAIN"), Name: awssdk.String("example.com.")}}
	prod.zones = []r53types.HostedZone{{Id: awssdk.String("/hostedzone/ZPROD"), Name: awssdk.String("example.net.")}}
	routeRoute53(t, map[string]*fakeRoute53{"KEY" + acctMain: main, "KEY" + acctProd: prod})
	h.setMeta(metaDisabledAccounts, acctMain)
	ctx := context.Background()
	c, err := openProfile(ctx, h.rt, "lab")
	if err != nil {
		t.Fatal(err)
	}
	ac, err := c.forZone(ctx, "ZPROD")
	if err != nil || ac.ownerAccount(ctx) != acctProd {
		t.Fatalf("forZone(ZPROD) with main disabled = %v, %v", ac, err)
	}
	// The zone of the disabled home account is not found, nor is any
	// call made with its client.
	if ac, err := c.forZone(ctx, "ZMAIN"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("forZone(ZMAIN) with main disabled = %v, %v, want not found", ac, err)
	}
}
