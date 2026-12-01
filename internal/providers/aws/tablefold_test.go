package aws

import (
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// What the EC2, Route 53 and ELBv2 tables fold: the availability zone or
// the VPC every row shares, and the columns that are blank on every row.
func TestTablesFold(t *testing.T) {
	headers := func(t *testing.T, what string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: headers %v, want %v", what, got, want)
		}
	}

	g, folded := instanceGrid([]instanceInfo{
		{ID: "i-1", Name: "web-01", State: "running", Type: "t3.micro", AZ: "us-east-1a", PrivateIP: "10.0.0.1"},
		{ID: "i-2", Name: "web-02", State: "running", Type: "t3.micro", AZ: "us-east-1a", PrivateIP: "10.0.0.2"},
	}).Fold()
	headers(t, "instances of one zone without a public address", g.Headers, []string{"ID", "NAME", "STATE", "TYPE", "PRIVATE_IP"})
	if folded != "az us-east-1a" {
		t.Errorf("instances of one zone: folded %q", folded)
	}
	g, folded = instanceGrid([]instanceInfo{
		{ID: "i-1", State: "running", Type: "t3.micro", AZ: "us-east-1a", PrivateIP: "10.0.0.1", PublicIP: "192.0.2.1"},
		{ID: "i-2", State: "stopped", Type: "t3.micro", AZ: "us-east-1b", PrivateIP: "10.0.0.2"},
	}).Fold()
	headers(t, "instances of two zones without a name", g.Headers, []string{"ID", "STATE", "TYPE", "AZ", "PRIVATE_IP", "PUBLIC_IP"})
	if folded != "" {
		t.Errorf("instances of two zones: folded %q", folded)
	}

	g, folded = volumeListGrid([]volumeRow{
		{ID: "vol-1", Size: 8, Type: "standard", State: "available", AZ: "us-east-1a"},
		{ID: "vol-2", Size: 20, Type: "standard", State: "available", AZ: "us-east-1a"},
	}).Fold()
	headers(t, "unattached volumes", g.Headers, []string{"ID", "SIZE", "TYPE", "STATE"})
	if folded != "az us-east-1a" {
		t.Errorf("volumes of one zone: folded %q", folded)
	}
	g, _ = volumeListGrid([]volumeRow{
		{ID: "vol-1", Name: "data", Size: 8, Type: "gp3", Iops: 3000, Throughput: 125, State: "in-use", AZ: "us-east-1a", InstanceID: "i-1", Device: "/dev/sdf"},
		{ID: "vol-2", Size: 20, Type: "gp3", Iops: 3000, Throughput: 125, State: "available", AZ: "us-east-1b"},
	}).Fold()
	headers(t, "volumes of two zones", g.Headers, []string{"ID", "NAME", "SIZE", "TYPE", "IOPS", "THROUGHPUT", "STATE", "AZ", "INSTANCE", "DEVICE"})

	g, _ = snapshotListGrid([]snapshotInfo{{ID: "snap-1", VolumeID: "vol-1", Size: 8, State: "completed", Progress: "100%", StartTime: "2026-01-02T03:04:05Z"}}).Fold()
	headers(t, "snapshot without a name or description", g.Headers, []string{"ID", "VOLUME", "SIZE", "STATE", "PROGRESS", "STARTED"})

	g, folded = sgListGrid([]platform.SecurityGroup{{ID: "sg-1", Name: "default", VPC: "vpc-1", Description: "default VPC security group"}, {ID: "sg-2", Name: "web", VPC: "vpc-1"}}).Fold()
	headers(t, "security groups of one VPC", g.Headers, []string{"ID", "NAME", "RULES", "DESCRIPTION"})
	if folded != "vpc vpc-1" {
		t.Errorf("security groups of one VPC: folded %q", folded)
	}
	g, folded = sgListGrid([]platform.SecurityGroup{{ID: "sg-1", Name: "default", VPC: "vpc-1"}, {ID: "sg-2", Name: "default", VPC: "vpc-2"}}).Fold()
	headers(t, "security groups of two VPCs", g.Headers, []string{"ID", "NAME", "VPC", "RULES"})
	if folded != "" {
		t.Errorf("security groups of two VPCs: folded %q", folded)
	}

	g, folded = lbListGrid([]lbRow{{Name: "a", Type: "network", Scheme: "internal", State: "active", VPC: "vpc-1", DNSName: "a.elb.example"}}).Fold()
	headers(t, "one load balancer", g.Headers, []string{"NAME", "TYPE", "SCHEME", "STATE", "DNS"})
	if folded != "vpc vpc-1" {
		t.Errorf("one load balancer: folded %q", folded)
	}
	g, folded = tgListGrid([]platform.LBTargetGroup{{Name: "a", Protocol: "TCP", Port: 80, TargetType: "instance", VPC: "vpc-1"}, {Name: "b", Protocol: "TCP", Port: 443, TargetType: "instance", VPC: "vpc-1"}}).Fold()
	headers(t, "target groups of one VPC", g.Headers, []string{"NAME", "PROTOCOL", "PORT", "TARGET TYPE", "LOAD BALANCERS"})
	if folded != "vpc vpc-1" {
		t.Errorf("target groups of one VPC: folded %q", folded)
	}

	// Private hosted zones have no delegation set, simple records no set
	// identifier, and the list of registered domains no nameservers.
	g, _ = zoneGrid([]platform.Zone{{ID: "Z1", Name: "corp.internal", Status: "private"}}).Fold()
	headers(t, "private zones", g.Headers, []string{"ID", "NAME", "STATUS", "RECORDS"})
	g, _ = recordGrid([]platform.Record{{ID: "r1", Name: "example.com", Type: "A", Value: "192.0.2.1", TTL: 300}}).Fold()
	headers(t, "simple records", g.Headers, []string{"NAME", "TYPE", "VALUE", "TTL", "ID"})
	g, _ = recordGrid([]platform.Record{{ID: "r1", Name: "example.com", Type: "A", Value: "192.0.2.1", TTL: 300, Extra: map[string]any{"set_identifier": "eu"}}}).Fold()
	headers(t, "a routing-policy set", g.Headers, []string{"NAME", "TYPE", "VALUE", "TTL", "SET", "ID"})
	renew := true
	g, _ = domainGrid([]platform.Domain{{Name: "example.com", ExpiresAt: "2027-01-02", AutoRenew: &renew}}).Fold()
	headers(t, "registered domains as the list reports them", g.Headers, []string{"NAME", "EXPIRES", "AUTO_RENEW"})
	g, _ = keyPairGrid([]keyPairInfo{{Name: "deploy", Type: "ed25519", Fingerprint: "abc"}}).Fold()
	headers(t, "key pair without a creation time", g.Headers, []string{"NAME", "TYPE", "FINGERPRINT"})
}
