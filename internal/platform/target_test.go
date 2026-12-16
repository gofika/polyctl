package platform

import (
	"encoding/json"
	"testing"
)

// A target names the login, the account that holds the thing and, where it
// matters, the region or zone. What is not known is left out.
func TestTargetString(t *testing.T) {
	for _, tc := range []struct {
		target Target
		want   string
	}{
		{Target{}, ""},
		{Target{Platform: Cloudflare, Profile: "default"}, "cloudflare/default"},
		{Target{Platform: Cloudflare, Profile: "default", Account: "acc1", AccountName: "Acme"}, "cloudflare/default, account Acme"},
		{Target{Platform: Cloudflare, Profile: "default", Account: "acc1", AccountName: "Acme", ShowID: true}, "cloudflare/default, account Acme (acc1)"},
		{Target{Platform: Cloudflare, Profile: "default", Account: "acc1"}, "cloudflare/default, account acc1"},
		{Target{Platform: AWS, Profile: "ops", Account: "123456789012", AccountName: "prod", ShowID: true, Region: "ap-east-1"}, "aws/ops, account prod (123456789012), region ap-east-1"},
		{Target{Platform: AWS, Profile: "ops", Region: "ap-east-1"}, "aws/ops, region ap-east-1"},
		{Target{Platform: GCP, Profile: "lab", Project: "p1", Zone: "us-west1-a"}, "gcp/lab, project p1, zone us-west1-a"},
		{Target{Platform: GCP, Profile: "lab"}.WithOwner(Owner{ID: "p1"}), "gcp/lab, project p1"},
		{Target{Platform: Aliyun, Profile: "cn"}.WithOwner(Owner{ID: "15"}), "aliyun/cn, account 15"},
	} {
		if got := tc.target.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
		via := ""
		if tc.want != "" {
			via = "via " + tc.want
		}
		if got := tc.target.Via(); got != via {
			t.Errorf("Via() = %q, want %q", got, via)
		}
	}
}

// The account is in json as its id and its name; an unknown one is absent.
func TestTargetJSON(t *testing.T) {
	for _, tc := range []struct {
		target Target
		want   string
	}{
		{Target{Platform: Cloudflare, Profile: "a", Account: "acc1", AccountName: "Acme", ShowID: true}, `{"platform":"cloudflare","profile":"a","account":"acc1","account_name":"Acme"}`},
		{Target{Platform: Cloudflare, Profile: "a"}, `{"platform":"cloudflare","profile":"a"}`},
	} {
		b, err := json.Marshal(tc.target)
		if err != nil || string(b) != tc.want {
			t.Errorf("json = %s, %v, want %s", b, err, tc.want)
		}
	}
}
