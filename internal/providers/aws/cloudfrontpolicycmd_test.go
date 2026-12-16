package aws

import (
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestCloudFrontPolicyList(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.ec2.cf.seedPolicies()
	h.prod.cf.seedPolicies()
	h.prod.cf.addCachePolicy(cftypes.CachePolicyTypeCustom, "cp-own", "api-short")
	h.prod.cf.pageSize = 1
	list := func(args ...string) []cfPolicyRow {
		t.Helper()
		if err := h.run(append([]string{"cloudfront", "policy", "list"}, args...)...); err != nil {
			t.Fatal(err)
		}
		var rows []cfPolicyRow
		h.jsonOut(&rows)
		return rows
	}
	// The custom one first, each managed one once.
	rows := list()
	var names []string
	for _, r := range rows {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, ","); got != "api-short,Managed-CachingDisabled,Managed-CachingOptimized,Managed-AllViewer,Managed-AllViewerExceptHostHeader" {
		t.Fatalf("policies = %s", got)
	}
	if r := rows[0]; r.Managed || r.Account != acctProd || r.Profile != "lab" || r.Type != "cache" || awssdk.ToInt64(r.DefaultTTL) != 86400 {
		t.Errorf("custom = %+v", r)
	}
	if r := rows[3]; !r.Managed || r.Account != "" || r.Type != "origin-request" || r.DefaultTTL != nil {
		t.Errorf("managed = %+v", r)
	}
	if rows := list("--type", "origin-request"); len(rows) != 2 || rows[0].Name != "Managed-AllViewer" {
		t.Errorf("--type = %+v", rows)
	}
	if rows := list("--type", "cache", "--account", "default"); len(rows) != 2 {
		t.Errorf("--account = %+v", rows)
	}
	if err := h.run("cloudfront", "policy", "list", "--type", "headers"); !isUsage(err) {
		t.Errorf("unknown type = %v", err)
	}
	h.rt.Flags.Output = "table"
	_ = h.rt.Init()
	if err := h.run("cloudfront", "policy", "list"); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(h.stdout.String(), "\n") {
		if strings.Contains(line, "Managed-") && !strings.HasPrefix(line, "- ") || strings.Contains(line, "api-short") && !strings.HasPrefix(line, "prod ") {
			t.Errorf("account of %q", line)
		}
	}
	h.rt.Flags.Offline = true
	if err := h.run("cloudfront", "policy", "list"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline = %v", err)
	}
}

func TestCloudFrontPolicyListDenied(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.cf().errs = map[string]error{"ListOriginRequestPolicies": &cftypes.AccessDenied{Message: awssdk.String("no")}}
	if err := h.run("cloudfront", "policy", "list"); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "cloudfront:ListOriginRequestPolicies") {
		t.Errorf("denied = %v", err)
	}
	if err := h.run("cloudfront", "policy", "list", "--type", "cache"); err != nil {
		t.Errorf("the other type = %v", err)
	}
}
