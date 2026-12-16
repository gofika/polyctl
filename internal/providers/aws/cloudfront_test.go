package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestCloudFrontErrors(t *testing.T) {
	for _, c := range []struct {
		err  error
		is   error
		text string
	}{
		{&cftypes.NoSuchDistribution{}, platform.ErrNotFound, "cloudfront:X"},
		{&cftypes.NoSuchInvalidation{}, platform.ErrNotFound, "NoSuchInvalidation"},
		{&cftypes.NoSuchOriginAccessControl{}, platform.ErrNotFound, ""},
		{&cftypes.AccessDenied{Message: awssdk.String("no")}, platform.ErrUnauthorized, "IAM action cloudfront:X"},
		{context.Canceled, context.Canceled, ""},
	} {
		got := cfErr("X", c.err)
		if !errors.Is(got, c.is) || !strings.Contains(got.Error(), c.text) {
			t.Errorf("cfErr(%T) = %v", c.err, got)
		}
	}
	got := cfErr("X", &cftypes.PreconditionFailed{Message: awssdk.String("stale")})
	if errors.Is(got, platform.ErrNotFound) || errors.Is(got, platform.ErrUnauthorized) || !platform.HasErrorCode(got, "PreconditionFailed") {
		t.Errorf("precondition = %v", got)
	}
}

// The fake keeps the rules of CloudFront the write commands rely on: the
// ETag of the last read, InProgress until Deployed, disabled before
// deleted.
func TestFakeCloudFrontVersions(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	ctx := context.Background()
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 1
	cf := &fakeCF{shared: h.ec2}
	read := func() *cloudfront.GetDistributionOutput {
		t.Helper()
		out, err := cf.GetDistribution(ctx, &cloudfront.GetDistributionInput{Id: awssdk.String("E1")})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := read()
	cfg := first.Distribution.DistributionConfig
	cfg.Enabled = awssdk.Bool(false)
	if !awssdk.ToBool(h.cf().dists[0].d.DistributionConfig.Enabled) {
		t.Fatal("changing what was read changed the distribution")
	}
	del := func(etag *string) error {
		_, err := cf.DeleteDistribution(ctx, &cloudfront.DeleteDistributionInput{Id: awssdk.String("E1"), IfMatch: etag})
		return err
	}
	if err := del(first.ETag); !platform.HasErrorCode(err, "DistributionNotDisabled") {
		t.Errorf("delete enabled = %v", err)
	}
	if _, err := cf.UpdateDistribution(ctx, &cloudfront.UpdateDistributionInput{Id: awssdk.String("E1"), DistributionConfig: cfg}); !platform.HasErrorCode(err, "InvalidIfMatchVersion") {
		t.Errorf("update without IfMatch = %v", err)
	}
	if _, err := cf.UpdateDistribution(ctx, &cloudfront.UpdateDistributionInput{Id: awssdk.String("E1"), DistributionConfig: cfg, IfMatch: first.ETag}); err != nil {
		t.Fatal(err)
	}
	if err := del(first.ETag); !platform.HasErrorCode(err, "PreconditionFailed") {
		t.Errorf("delete with a stale ETag = %v", err)
	}
	if out := read(); awssdk.ToString(out.Distribution.Status) != "InProgress" {
		t.Errorf("after the update: %s", awssdk.ToString(out.Distribution.Status))
	} else if err := del(out.ETag); !platform.HasErrorCode(err, "DistributionNotDisabled") {
		t.Errorf("delete while InProgress = %v", err)
	}
	out := read()
	if awssdk.ToString(out.Distribution.Status) != "Deployed" {
		t.Errorf("later: %s", awssdk.ToString(out.Distribution.Status))
	}
	if err := del(out.ETag); err != nil {
		t.Errorf("delete = %v", err)
	}
}
