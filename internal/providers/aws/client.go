package aws

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53domains"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// route53domainsRegion is the only region that serves the Route 53 Domains API.
const route53domainsRegion = "us-east-1"

// The small API surfaces used by the client, so tests can substitute fakes.
type stsAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type route53API interface {
	ListHostedZones(ctx context.Context, in *route53.ListHostedZonesInput, optFns ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error)
	GetHostedZone(ctx context.Context, in *route53.GetHostedZoneInput, optFns ...func(*route53.Options)) (*route53.GetHostedZoneOutput, error)
	ListResourceRecordSets(ctx context.Context, in *route53.ListResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error)
	ChangeResourceRecordSets(ctx context.Context, in *route53.ChangeResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error)
}

type route53domainsAPI interface {
	ListDomains(ctx context.Context, in *route53domains.ListDomainsInput, optFns ...func(*route53domains.Options)) (*route53domains.ListDomainsOutput, error)
	GetDomainDetail(ctx context.Context, in *route53domains.GetDomainDetailInput, optFns ...func(*route53domains.Options)) (*route53domains.GetDomainDetailOutput, error)
	UpdateDomainNameservers(ctx context.Context, in *route53domains.UpdateDomainNameserversInput, optFns ...func(*route53domains.Options)) (*route53domains.UpdateDomainNameserversOutput, error)
}

type ec2API interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	StartInstances(ctx context.Context, in *ec2.StartInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error)
	StopInstances(ctx context.Context, in *ec2.StopInstancesInput, optFns ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error)
	DescribeKeyPairs(ctx context.Context, in *ec2.DescribeKeyPairsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeKeyPairsOutput, error)
	ImportKeyPair(ctx context.Context, in *ec2.ImportKeyPairInput, optFns ...func(*ec2.Options)) (*ec2.ImportKeyPairOutput, error)
	CreateKeyPair(ctx context.Context, in *ec2.CreateKeyPairInput, optFns ...func(*ec2.Options)) (*ec2.CreateKeyPairOutput, error)
	DeleteKeyPair(ctx context.Context, in *ec2.DeleteKeyPairInput, optFns ...func(*ec2.Options)) (*ec2.DeleteKeyPairOutput, error)
	GetPasswordData(ctx context.Context, in *ec2.GetPasswordDataInput, optFns ...func(*ec2.Options)) (*ec2.GetPasswordDataOutput, error)
	RunInstances(ctx context.Context, in *ec2.RunInstancesInput, optFns ...func(*ec2.Options)) (*ec2.RunInstancesOutput, error)
	TerminateInstances(ctx context.Context, in *ec2.TerminateInstancesInput, optFns ...func(*ec2.Options)) (*ec2.TerminateInstancesOutput, error)
	RebootInstances(ctx context.Context, in *ec2.RebootInstancesInput, optFns ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error)
	ModifyInstanceAttribute(ctx context.Context, in *ec2.ModifyInstanceAttributeInput, optFns ...func(*ec2.Options)) (*ec2.ModifyInstanceAttributeOutput, error)
	DescribeInstanceTypes(ctx context.Context, in *ec2.DescribeInstanceTypesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstanceTypesOutput, error)
	DescribeInstanceTypeOfferings(ctx context.Context, in *ec2.DescribeInstanceTypeOfferingsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstanceTypeOfferingsOutput, error)
	DescribeImages(ctx context.Context, in *ec2.DescribeImagesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error)
	DescribeVolumes(ctx context.Context, in *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
	DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	CreateSecurityGroup(ctx context.Context, in *ec2.CreateSecurityGroupInput, optFns ...func(*ec2.Options)) (*ec2.CreateSecurityGroupOutput, error)
	DeleteSecurityGroup(ctx context.Context, in *ec2.DeleteSecurityGroupInput, optFns ...func(*ec2.Options)) (*ec2.DeleteSecurityGroupOutput, error)
	AuthorizeSecurityGroupIngress(ctx context.Context, in *ec2.AuthorizeSecurityGroupIngressInput, optFns ...func(*ec2.Options)) (*ec2.AuthorizeSecurityGroupIngressOutput, error)
	RevokeSecurityGroupIngress(ctx context.Context, in *ec2.RevokeSecurityGroupIngressInput, optFns ...func(*ec2.Options)) (*ec2.RevokeSecurityGroupIngressOutput, error)
	DescribeRegions(ctx context.Context, in *ec2.DescribeRegionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
	DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
	DescribeNetworkInterfaces(ctx context.Context, in *ec2.DescribeNetworkInterfacesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error)
	DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeVpcs(ctx context.Context, in *ec2.DescribeVpcsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	DescribeAvailabilityZones(ctx context.Context, in *ec2.DescribeAvailabilityZonesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAvailabilityZonesOutput, error)
	DescribeVolumesModifications(ctx context.Context, in *ec2.DescribeVolumesModificationsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesModificationsOutput, error)
	CreateVolume(ctx context.Context, in *ec2.CreateVolumeInput, optFns ...func(*ec2.Options)) (*ec2.CreateVolumeOutput, error)
	ModifyVolume(ctx context.Context, in *ec2.ModifyVolumeInput, optFns ...func(*ec2.Options)) (*ec2.ModifyVolumeOutput, error)
	AttachVolume(ctx context.Context, in *ec2.AttachVolumeInput, optFns ...func(*ec2.Options)) (*ec2.AttachVolumeOutput, error)
	DetachVolume(ctx context.Context, in *ec2.DetachVolumeInput, optFns ...func(*ec2.Options)) (*ec2.DetachVolumeOutput, error)
	DeleteVolume(ctx context.Context, in *ec2.DeleteVolumeInput, optFns ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error)
	DescribeSnapshots(ctx context.Context, in *ec2.DescribeSnapshotsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error)
	CreateSnapshot(ctx context.Context, in *ec2.CreateSnapshotInput, optFns ...func(*ec2.Options)) (*ec2.CreateSnapshotOutput, error)
}

type ssmAPI interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, optFns ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
	GetParametersByPath(ctx context.Context, in *ssm.GetParametersByPathInput, optFns ...func(*ssm.Options)) (*ssm.GetParametersByPathOutput, error)
	DescribeInstanceInformation(ctx context.Context, in *ssm.DescribeInstanceInformationInput, optFns ...func(*ssm.Options)) (*ssm.DescribeInstanceInformationOutput, error)
	SendCommand(ctx context.Context, in *ssm.SendCommandInput, optFns ...func(*ssm.Options)) (*ssm.SendCommandOutput, error)
	GetCommandInvocation(ctx context.Context, in *ssm.GetCommandInvocationInput, optFns ...func(*ssm.Options)) (*ssm.GetCommandInvocationOutput, error)
}

// newEC2 creates the EC2 client of a region; tests replace it with a fake.
var newEC2 = func(cfg awssdk.Config) ec2API { return ec2.NewFromConfig(cfg) }

// newRoute53 and newRoute53Domains create the Route 53 clients; tests
// replace them with fakes.
var (
	newRoute53        = func(cfg awssdk.Config) route53API { return route53.NewFromConfig(cfg) }
	newRoute53Domains = func(cfg awssdk.Config) route53domainsAPI { return route53domains.NewFromConfig(cfg) }
)

// newSSM creates the SSM client of a region; tests replace it with a fake.
var newSSM = func(cfg awssdk.Config) ssmAPI { return ssm.NewFromConfig(cfg) }

// newSTS creates the STS client; tests replace it with a fake.
var newSTS = func(cfg awssdk.Config) stsAPI { return sts.NewFromConfig(cfg) }

// client is an authenticated AWS session.
type client struct {
	region string
	sts    stsAPI
	r53    route53API
	r53d   route53domainsAPI
	ec2For func(region string) ec2API
	ssmFor func(region string) ssmAPI
	elbFor func(region string) elbAPI
	rdsFor func(region string) rdsAPI
	acmFor func(region string) acmAPI
	icFor  func(region string) ec2icAPI
	cf     cloudfrontAPI
	plans  pricingPlanAPI

	// account is the id of the account the client works in: known when
	// the client was made for it (inAccount), else asked once by
	// ownerAccount.
	account string
	// awsProfile is the profile of the shared files the client uses (a
	// profile login).
	awsProfile string
	// cov is what the clients of one login share (nil: a client that
	// knows of no other account, as tests make them).
	cov *coverage
	// pinned binds the lists and lookups of the client to its own
	// account: the client of one account of a login (inAccount), and the
	// client of --account.
	pinned bool
}

var (
	_ platform.Client           = (*client)(nil)
	_ platform.DNSService       = (*client)(nil)
	_ platform.RegistrarService = (*client)(nil)
)

func newClient(cfg awssdk.Config, region string) *client {
	regional := func(r string) awssdk.Config {
		c := cfg
		c.Region = r
		return c
	}
	return &client{
		region: region,
		sts:    newSTS(regional(region)),
		r53:    newRoute53(regional(region)),
		r53d:   newRoute53Domains(regional(route53domainsRegion)),
		ec2For: func(r string) ec2API { return newEC2(regional(r)) },
		ssmFor: func(r string) ssmAPI { return newSSM(regional(r)) },
		elbFor: func(r string) elbAPI { return newELB(regional(r)) },
		rdsFor: func(r string) rdsAPI { return newRDS(regional(r)) },
		acmFor: func(r string) acmAPI { return newACM(regional(r)) },
		icFor:  func(r string) ec2icAPI { return newEC2IC(regional(r)) },
		cf:     newCloudFront(regional(region)),
		plans:  newPricingPlans(regional(cfCertRegion)),
	}
}

// Verify calls sts GetCallerIdentity.
func (c *client) Verify(ctx context.Context) (*platform.Identity, error) {
	out, err := c.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, mapErr(err)
	}
	id := identityFromCaller(awssdk.ToString(out.Account), awssdk.ToString(out.Arn), awssdk.ToString(out.UserId))
	if c.region != "" {
		if id.Extra == nil {
			id.Extra = map[string]string{}
		}
		id.Extra["region"] = c.region
	}
	// A login made with an AWS profile works on more accounts than the
	// one its home profile answers for: whoami says how many, and which
	// ones are disabled.
	if c.multi() {
		if id.Extra == nil {
			id.Extra = map[string]string{}
		}
		if accounts, err := c.enabledAccounts(ctx); err == nil && len(accounts) > 1 {
			id.Extra["accounts"] = fmt.Sprintf("%d enabled (polyctl aws account list)", len(accounts))
		}
		var off []string
		for _, a := range c.cov.disabled {
			if c.cov.isDisabled(a) {
				off = append(off, a)
			}
		}
		if len(off) > 0 {
			id.Extra[metaDisabledAccounts] = strings.Join(off, ",")
		}
	}
	return id, nil
}

// Sync fetches every resource of the given type, of every enabled account
// of the login (eachAccount).
func (c *client) Sync(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	if c.multi() {
		return c.eachAccount(ctx, func(ctx context.Context, ac *client) ([]platform.Resource, error) {
			return ac.syncAccount(ctx, rt)
		})
	}
	return c.syncAccount(ctx, rt)
}

// syncAccount fetches every resource of the type in the client's account,
// as rows of that account: a region that failed is the region of that
// account ("<account>/<region>"), whose stored rows are kept.
func (c *client) syncAccount(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	res, err := c.syncType(ctx, rt)
	account := c.ownerAccount(ctx)
	res = stampRows(account, res)
	if rse := platform.AsRegionSyncError(err); rse != nil && account != "" {
		for i := range rse.Failures {
			if !rse.Failures[i].Tree {
				rse.Failures[i].Region = parentOf(account, rse.Failures[i].Region)
			}
		}
	}
	return res, err
}

// syncType fetches every resource of the type in the client's account.
func (c *client) syncType(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	switch rt {
	case platform.ResZone:
		zones, err := c.listZonesWithNameservers(ctx)
		if err != nil {
			return nil, err
		}
		return zoneResources(zones), nil
	case platform.ResDNSRecord:
		zones, err := c.ListZones(ctx)
		if err != nil {
			return nil, err
		}
		var out []platform.Resource
		for _, z := range zones {
			recs, err := c.ListRecords(ctx, z.ID)
			if err != nil {
				return nil, fmt.Errorf("zone %s: %w", z.Name, err)
			}
			out = append(out, app.RecordResources(z.ID, z.Name, recs)...)
		}
		return out, nil
	case platform.ResDomain:
		domains, err := c.ListDomains(ctx)
		if err != nil {
			if registrarUnavailable(err) {
				// Not an ErrUnauthorized: the sync reports the reason and
				// keeps the cached domains instead of replacing them with
				// an empty set.
				return nil, fmt.Errorf("route 53 domains unavailable (%s); keeping cached domains", apiErrorCode(err))
			}
			return nil, err
		}
		return app.DomainResources(domains), nil
	case platform.ResInstance:
		return c.inEveryRegion(ctx, c.listInstances)
	case platform.ResLoadBalancer:
		return c.inEveryRegion(ctx, c.loadBalancerResources)
	case platform.ResEIP:
		return c.inEveryRegion(ctx, c.addressResources)
	case platform.ResDBInstance:
		return c.inEveryRegion(ctx, c.dbInstanceResources)
	case platform.ResCertificate:
		return c.inEveryRegion(ctx, c.certificateResources)
	case platform.ResVolume:
		return c.inEveryRegion(ctx, c.volumeResources)
	case platform.ResKeyPair:
		return c.keyPairResources(ctx, c.region)
	case platform.ResSecurityGroup:
		return c.securityGroupResources(ctx, c.region)
	case platform.ResDistribution:
		return c.distributionResources(ctx)
	}
	return nil, fmt.Errorf("%s: %w", rt, platform.ErrNotSupported)
}

// zoneResources converts zones to inventory resources. Private zones stay
// in the inventory but are not indexed by domain, so the generic dns
// commands never route a public change to a private zone of the same name.
func zoneResources(zones []platform.Zone) []platform.Resource {
	out := app.ZoneResources(zones)
	for i := range out {
		if z, ok := out[i].Data.(platform.Zone); ok && z.Status == "private" {
			out[i].Domain = ""
		}
	}
	return out
}

// accountMu guards the account ownerAccount learns of a client.
var accountMu sync.Mutex

// ownerAccount is the id of the AWS account the client works in: the one
// it was made for, else the account of the credentials as sts
// GetCallerIdentity says it (a call no policy can deny), asked once. It is
// "" when the call failed: the account is something to show, never a
// reason to fail a sync.
func (c *client) ownerAccount(ctx context.Context) string {
	accountMu.Lock()
	known := c.account
	accountMu.Unlock()
	if known != "" || c.sts == nil {
		return known
	}
	out, err := c.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return ""
	}
	accountMu.Lock()
	defer accountMu.Unlock()
	if c.account == "" {
		c.account = awssdk.ToString(out.Account)
	}
	return c.account
}

// stamp makes the rows read by the client rows of its account (stampRows).
func (c *client) stamp(ctx context.Context, res []platform.Resource) []platform.Resource {
	if len(res) == 0 {
		return res
	}
	return stampRows(c.ownerAccount(ctx), res)
}

// apiError is the subset of smithy.APIError the error mapping needs; using
// a local interface avoids a direct dependency on smithy-go.
type apiError interface {
	error
	ErrorCode() string
	ErrorMessage() string
}

type httpStatusError interface {
	error
	HTTPStatusCode() int
}

var unauthorizedCodes = map[string]bool{
	"AccessDenied":                true,
	"AccessDeniedException":       true,
	"UnauthorizedException":       true,
	"UnauthorizedClientException": true,
	"UnauthorizedOperation":       true,
	"AuthFailure":                 true,
	"InvalidClientTokenId":        true,
	"UnrecognizedClientException": true,
	"InvalidSignatureException":   true,
	"SignatureDoesNotMatch":       true,
	"ExpiredToken":                true,
	"ExpiredTokenException":       true,
	"InvalidGrantException":       true,
	"RequestExpired":              true,
	"InvalidIdentityToken":        true,
}

var notFoundCodes = map[string]bool{
	"NoSuchHostedZone":    true,
	"NoSuchDomain":        true,
	"NoSuchChange":        true,
	"NotFoundException":   true,
	"ResourceNotFound":    true,
	"InvalidZoneIdFormat": true,
}

// mapErr translates AWS errors to the platform sentinels where applicable.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrNotFound) {
		return err
	}
	var ae apiError
	if errors.As(err, &ae) {
		code, msg := ae.ErrorCode(), strings.TrimSpace(ae.ErrorMessage())
		switch {
		case unauthorizedCodes[code]:
			return fmt.Errorf("%w: %s: %s: %w", platform.ErrUnauthorized, code, msg, err)
		case notFoundCodes[code], strings.HasSuffix(code, ".NotFound"),
			code == "InvalidInput" && strings.Contains(strings.ToLower(msg), "not found"):
			return fmt.Errorf("%w: %s: %s: %w", platform.ErrNotFound, code, msg, err)
		}
	}
	var he httpStatusError
	if errors.As(err, &he) {
		switch he.HTTPStatusCode() {
		case 401, 403:
			return fmt.Errorf("%w: %w", platform.ErrUnauthorized, err)
		case 404:
			return fmt.Errorf("%w: %w", platform.ErrNotFound, err)
		}
	}
	return err
}

// apiErrorCode returns the AWS error code of err, or its message when it
// is not an API error.
func apiErrorCode(err error) string {
	var ae apiError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

// registrarUnavailable reports whether err means the account cannot use
// Route 53 Domains at all (not enabled / not permitted).
func registrarUnavailable(err error) bool {
	var ae apiError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.ErrorCode() {
	case "AccessDenied", "AccessDeniedException", "UnsupportedOperation", "OptInRequired", "SubscriptionRequiredException":
		return true
	}
	return false
}
