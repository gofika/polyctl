package aws

import (
	"reflect"
	"testing"
)

// The ACM and RDS lists can span regions (--region all): the region is a
// column when the rows are of several, and in the heading otherwise.
func TestRegionalTablesFold(t *testing.T) {
	g, folded := dbListGrid([]dbView{
		{ID: "db-1", Profile: "acme", Region: "us-east-1", Class: "db.t3.micro", Status: "creating", Engine: "mysql", AllocatedStorageGB: 20},
		{ID: "db-2", Profile: "acme", Region: "us-east-1", Class: "db.t3.micro", Status: "creating", Engine: "mysql", AllocatedStorageGB: 20},
	}).Fold()
	if want := []string{"ID", "CLASS", "STATUS", "ENGINE", "STORAGE"}; !reflect.DeepEqual(g.Headers, want) || folded != "region us-east-1" {
		t.Errorf("RDS instances of one region, being created: %v, %q", g.Headers, folded)
	}
	g, folded = dbListGrid([]dbView{
		{ID: "db-1", Profile: "acme", Region: "us-east-1", Class: "db.t3.micro", Status: "available", Engine: "mysql", EngineVersion: "8.4.3", AllocatedStorageGB: 20, Endpoint: "db-1.example", Port: 3306},
		{ID: "db-2", Profile: "acme", Region: "eu-west-1", Class: "db.t3.micro", Status: "available", Engine: "mysql", EngineVersion: "8.4.3", AllocatedStorageGB: 20},
	}).Fold()
	if want := []string{"ID", "REGION", "CLASS", "STATUS", "ENGINE", "VERSION", "STORAGE", "ENDPOINT"}; !reflect.DeepEqual(g.Headers, want) || folded != "" {
		t.Errorf("RDS instances of two regions: %v, %q", g.Headers, folded)
	}

	g, folded = acmListGrid([]acmRow{{ARN: "arn:1", Domain: "example.com", Status: "PENDING_VALIDATION", Type: "AMAZON_ISSUED", KeyAlgorithm: "RSA_2048", Region: "us-east-1"}}).Fold()
	if want := []string{"DOMAIN", "STATUS", "TYPE", "KEY", "ARN"}; !reflect.DeepEqual(g.Headers, want) || folded != "region us-east-1" {
		t.Errorf("a certificate not issued yet: %v, %q", g.Headers, folded)
	}
	g, folded = acmListGrid([]acmRow{
		{ARN: "arn:1", Domain: "example.com", Status: "ISSUED", Type: "IMPORTED", KeyAlgorithm: "RSA_2048", Region: "us-east-1"},
		{ARN: "arn:2", Domain: "example.com", Status: "ISSUED", Type: "IMPORTED", KeyAlgorithm: "RSA_2048", Region: "eu-west-1"},
	}).Fold()
	if want := []string{"DOMAIN", "STATUS", "TYPE", "KEY", "REGION", "ARN"}; !reflect.DeepEqual(g.Headers, want) || folded != "" {
		t.Errorf("certificates of two regions: %v, %q", g.Headers, folded)
	}
}
