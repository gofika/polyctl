package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/pricingplanmanager"
	pptypes "github.com/aws/aws-sdk-go-v2/service/pricingplanmanager/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// What makes CloudFront refuse to delete a distribution, looked up before
// the distribution is disabled for it.

// pricingPlanAPI is the part of the Pricing Plan Manager API polyctl uses.
type pricingPlanAPI interface {
	ListSubscriptions(ctx context.Context, in *pricingplanmanager.ListSubscriptionsInput, optFns ...func(*pricingplanmanager.Options)) (*pricingplanmanager.ListSubscriptionsOutput, error)
}

// newPricingPlans creates the client of the flat-rate pricing plans; tests
// replace it with a fake. The SDK sends every region to its one endpoint.
var newPricingPlans = func(cfg awssdk.Config) pricingPlanAPI { return pricingplanmanager.NewFromConfig(cfg) }

// pricingPlanOf is the flat-rate pricing plan in force for the resource
// arn, nil when it has none.
func (c *client) pricingPlanOf(ctx context.Context, arn string) (*pptypes.SubscriptionSummary, error) {
	pg := pricingplanmanager.NewListSubscriptionsPaginator(c.plans, &pricingplanmanager.ListSubscriptionsInput{})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			const action = "pricingplanmanager:ListSubscriptions"
			m := mapErr(err)
			if errors.Is(m, platform.ErrUnauthorized) {
				return nil, fmt.Errorf("%s (the credentials need that IAM action): %w", action, m)
			}
			return nil, fmt.Errorf("%s: %w", action, m)
		}
		for _, s := range page.SubscriptionSummaries {
			inForce := s.Status == pptypes.StatusActive || s.Status == pptypes.StatusSyncInProgress
			if inForce && slices.Contains(s.ResourceArns, arn) {
				return &s, nil
			}
		}
	}
	return nil, nil
}

// distributionTenants lists the names of the tenants of a multi-tenant
// distribution.
func (c *client) distributionTenants(ctx context.Context, id string) ([]string, error) {
	var out []string
	pg := cloudfront.NewListDistributionTenantsPaginator(c.cf, &cloudfront.ListDistributionTenantsInput{
		AssociationFilter: &cftypes.DistributionTenantAssociationFilter{DistributionId: awssdk.String(id)}})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, cfErr("ListDistributionTenants", err)
		}
		for _, t := range page.DistributionTenantList {
			out = append(out, awssdk.ToString(t.Name))
		}
	}
	return out, nil
}

// deletable fails when CloudFront would refuse to delete the distribution
// once it is disabled: one with tenants, or one on a flat-rate pricing plan.
// Whether an enabled distribution is on a plan may stay unknown, which a
// note says.
func (l *locatedDist) deletable(ctx context.Context, rt *app.Runtime) error {
	if l.cfg.ConnectionMode == cftypes.ConnectionModeTenantOnly {
		tenants, err := l.c.distributionTenants(ctx, l.d.ID)
		if err != nil {
			return fmt.Errorf("distribution %s is a multi-tenant one, and whether it has tenants is not known; nothing was changed: %w", l.d.ID, err)
		}
		if len(tenants) > 0 {
			return fmt.Errorf("distribution %s still has %s (%s), and CloudFront deletes no distribution that has tenants; nothing was changed. Delete them in the AWS console first", l.d.ID, output.Count(len(tenants), "distribution tenant", "distribution tenants"), strings.Join(tenants, ", "))
		}
	}
	// The plans are sold for the aws partition only.
	if !l.d.Enabled || !strings.HasPrefix(l.d.ARN, "arn:aws:") {
		return nil
	}
	plan, err := l.c.pricingPlanOf(ctx, l.d.ARN)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		rt.Infof("note: whether distribution %s is on a flat-rate pricing plan is not known, and one that is cannot be deleted: %v", l.d.ID, err)
		return nil
	}
	if plan == nil {
		return nil
	}
	todo := "Cancel the plan in the CloudFront console first; a paid one ends with its billing cycle"
	if ch := plan.ScheduledChange; ch != nil && ch.ChangeType == pptypes.ScheduledChangeTypeCancellation {
		todo = "The plan is cancelled already: delete the distribution once its billing cycle has ended"
		if ch.EffectiveDate != nil {
			todo += " (" + timeStr(ch.EffectiveDate) + ")"
		}
	}
	return fmt.Errorf("distribution %s is on the flat-rate pricing plan %s, and CloudFront does not delete it while the plan is in force; nothing was changed. %s", l.d.ID, awssdk.ToString(plan.PlanTier), todo)
}
