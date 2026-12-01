package aliyun

import (
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// What the Alibaba Cloud tables fold: the zone, VPC, region, resource
// group or resolution line every row shares, and the columns that are
// blank on every row.
func TestTablesFold(t *testing.T) {
	check := func(t *testing.T, what string, gotHeaders []string, gotFolded string, wantHeaders []string, wantFolded string) {
		t.Helper()
		if !reflect.DeepEqual(gotHeaders, wantHeaders) {
			t.Errorf("%s: headers %v, want %v", what, gotHeaders, wantHeaders)
		}
		if gotFolded != wantFolded {
			t.Errorf("%s: folded %q, want %q", what, gotFolded, wantFolded)
		}
	}

	line := func(l string) map[string]any { return map[string]any{"line": l, "status": "ENABLE"} }
	g, folded := recordGrid([]platform.Record{
		{ID: "1", Name: "www.example.com", Type: "A", Value: "203.0.113.1", TTL: 600, Extra: line("default")},
		{ID: "2", Name: "example.com", Type: "MX", Value: "mx.example.com", TTL: 600, Extra: line("default")},
	}).Fold()
	check(t, "records of one line", g.Headers, folded, []string{"NAME", "TYPE", "VALUE", "TTL", "STATUS", "ID"}, "line default")
	g, folded = recordGrid([]platform.Record{
		{ID: "1", Name: "geo.example.com", Type: "A", Value: "203.0.113.1", TTL: 600, Extra: line("default")},
		{ID: "2", Name: "geo.example.com", Type: "A", Value: "203.0.113.2", TTL: 600, Extra: line("telecom")},
	}).Fold()
	check(t, "records of two lines", g.Headers, folded, []string{"NAME", "TYPE", "VALUE", "TTL", "LINE", "STATUS", "ID"}, "")

	g, folded = instanceGrid([]Instance{
		{ID: "i-1", Name: "web-01", Status: "Running", Type: "ecs.g7.large", Zone: "cn-hangzhou-h", PrivateIP: "10.0.0.1"},
		{ID: "i-2", Name: "web-02", Status: "Running", Type: "ecs.g7.large", Zone: "cn-hangzhou-h", PrivateIP: "10.0.0.2"},
	}).Fold()
	check(t, "instances of one zone without a public address", g.Headers, folded, []string{"ID", "NAME", "STATUS", "TYPE", "PRIVATE IP"}, "zone cn-hangzhou-h")
	g, folded = instanceGrid([]Instance{
		{ID: "i-1", Name: "web-01", Status: "Running", Type: "ecs.g7.large", Zone: "cn-hangzhou-h", PrivateIP: "10.0.0.1", PublicIP: "203.0.113.1"},
		{ID: "i-2", Name: "web-02", Status: "Stopped", Type: "ecs.g7.large", Zone: "cn-hangzhou-i", PrivateIP: "10.0.0.2"},
	}).Fold()
	check(t, "instances of two zones", g.Headers, folded, []string{"ID", "NAME", "STATUS", "TYPE", "ZONE", "PRIVATE IP", "PUBLIC IP"}, "")

	lbs := []albLoadBalancer{
		{ID: "alb-1", Name: "site-a", Status: "Active", VpcID: "vpc-1", Region: "cn-hangzhou", DNSName: "a.alb.example"},
		{ID: "alb-2", Name: "site-b", Status: "Active", VpcID: "vpc-1", Region: "cn-hangzhou", DNSName: "b.alb.example"},
	}
	g, folded = albLBGrid(lbs).Fold()
	check(t, "load balancers of one VPC", g.Headers, folded, []string{"ID", "NAME", "STATUS", "DNS_NAME"}, "vpc vpc-1, region cn-hangzhou")
	g, folded = albLBGrid(lbs, "REGION").Fold()
	check(t, "load balancers of --region", g.Headers, folded, []string{"ID", "NAME", "STATUS", "DNS_NAME"}, "vpc vpc-1")
	lbs[1].VpcID, lbs[1].Region = "vpc-2", "cn-hongkong"
	g, folded = albLBGrid(lbs).Fold()
	check(t, "load balancers of two regions", g.Headers, folded, []string{"ID", "NAME", "STATUS", "VPC", "REGION", "DNS_NAME"}, "")

	g, folded = albListenerGrid([]albListener{{ID: "lsn-1", Protocol: "HTTP", Port: 80, Status: "Running"}}).Fold()
	check(t, "a listener without server groups", g.Headers, folded, []string{"ID", "PROTOCOL", "PORT", "STATUS"}, "")

	g, folded = albSGGrid([]albServerGroup{
		{ID: "sgp-1", Name: "site-a-http", Protocol: "HTTP", VpcID: "vpc-1", Status: "Available", ServerCount: 2},
		{ID: "sgp-2", Name: "site-b-http", Protocol: "HTTP", VpcID: "vpc-1", Status: "Available"},
	}).Fold()
	check(t, "server groups of one VPC", g.Headers, folded, []string{"NAME", "ID", "PROTOCOL", "STATUS", "SERVERS"}, "vpc vpc-1")

	g, folded = albACLGrid([]albACL{
		{ID: "acl-1", Name: "office-allow", Status: "Available", ResourceGroupID: "rg-1"},
		{ID: "acl-2", Name: "deny", Status: "Available", ResourceGroupID: "rg-1"},
	}).Fold()
	check(t, "ACLs of one resource group", g.Headers, folded, []string{"NAME", "ID", "STATUS"}, "resource_group rg-1")

	sgs := []securityGroup{{ID: "sg-1", Name: "web", VPC: "vpc-1", RuleCount: 2}, {ID: "sg-2", Name: "db", VPC: "vpc-1", RuleCount: 1}}
	g, folded = sgListGrid(sgs).Fold()
	check(t, "security groups of one VPC without a description", g.Headers, folded, []string{"NAME", "ID", "RULES"}, "vpc vpc-1")
	g, folded = sgListGrid(sgs, "VPC").Fold()
	check(t, "security groups of --vpc", g.Headers, folded, []string{"NAME", "ID", "RULES"}, "")
	sgs[1].VPC, sgs[1].Description = "vpc-2", "database"
	g, folded = sgListGrid(sgs).Fold()
	check(t, "security groups of two VPCs", g.Headers, folded, []string{"NAME", "ID", "VPC", "RULES", "DESCRIPTION"}, "")

	vpcs := []vpcInfo{{ID: "vpc-1", Name: "main", CIDR: "10.0.0.0/8", Status: "Available"}}
	g, folded = vpcGrid(vpcs, false).Fold()
	check(t, "VPCs without the default one", g.Headers, folded, []string{"NAME", "ID", "CIDR", "STATUS"}, "")
	g, folded = vpcGrid(vpcs, true).Fold()
	check(t, "VPCs with --all", g.Headers, folded, []string{"NAME", "ID", "CIDR", "STATUS", "DEFAULT"}, "")

	vsws := []vSwitch{
		{ID: "vsw-1", Name: "a", VPC: "vpc-1", Zone: "cn-hangzhou-h", CIDR: "10.0.0.0/24", Status: "Available", AvailableIPs: 250},
		{ID: "vsw-2", Name: "b", VPC: "vpc-1", Zone: "cn-hangzhou-i", CIDR: "10.0.1.0/24", Status: "Available", AvailableIPs: 251},
	}
	g, folded = vswGrid(vsws).Fold()
	check(t, "vSwitches of one VPC in two zones", g.Headers, folded, []string{"NAME", "ID", "ZONE", "CIDR", "STATUS", "AVAILABLE IPS"}, "vpc vpc-1")
	g, folded = vswGrid(vsws, "VPC").Fold()
	check(t, "vSwitches of --vpc", g.Headers, folded, []string{"NAME", "ID", "ZONE", "CIDR", "STATUS", "AVAILABLE IPS"}, "")

	g, folded = eipGrid([]eipAddress{{AllocationID: "eip-1", IP: "203.0.113.9", Status: "Available"}}).Fold()
	check(t, "an unbound EIP without a name", g.Headers, folded, []string{"ALLOCATION_ID", "IP", "STATUS"}, "")

	g, folded = keyPairGrid([]keyPairInfo{{Name: "ops"}}).Fold()
	check(t, "a key pair without a fingerprint", g.Headers, folded, []string{"NAME"}, "")
}
