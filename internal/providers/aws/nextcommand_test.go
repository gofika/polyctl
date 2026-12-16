package aws

import (
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/app"
)

// The commands a message names for the next step: they reach the login and
// the account the message is about, as they are printed.

func wantAll(t *testing.T, what, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s: %q lacks %q", what, text, w)
		}
	}
}

// CloudFront takes the certificates of the account of the distribution
// only: the one to request goes there.
func TestRequestHintNamesTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	useFakeCFClock(t)
	h.cf().seedPolicies()
	h.prod.cf.seedPolicies()
	// The other account has the certificate, which does not help.
	h.addCert(&fakeCert{region: cfCertRegion, domain: "www.example.com", status: acmIssued, keyAlg: "RSA_2048"})
	const request = "`polyctl aws acm certificate request www.example.com --region us-east-1 --wildcard=false --account " + acctProd + "`"
	place := "aws/lab, account prod (" + acctProd + ")"
	err := h.createDist("--origin", "o.example.com", "--alias", "www.example.com", "--account", acctProd)
	if err == nil {
		t.Fatal("no certificate in the account = nil")
	}
	wantAll(t, "found", err.Error(), request, place, "region us-east-1")
	err = h.createDist("--origin", "o.example.com", "--alias", "www.example.com", "--certificate", "www.example.com", "--account", acctProd)
	if err == nil {
		t.Fatal("no certificate of that domain in the account = nil")
	}
	wantAll(t, "named", err.Error(), request, place, "the account of the distribution")

	// One AWS login with one account needs no flags, several need the profile.
	one, _, _ := newDistCreateHarness(t, app.Flags{})
	err = one.createDist("--origin", "o.example.com", "--alias", "www.example.net")
	if err == nil || !strings.Contains(err.Error(), "request www.example.net --region us-east-1 --wildcard=false`") {
		t.Errorf("one login = %v", err)
	}
	one.addProfile(t)
	one.rt.Flags.Profile = "lab"
	err = one.createDist("--origin", "o.example.com", "--alias", "www.example.net")
	if err == nil || !strings.Contains(err.Error(), "request www.example.net --region us-east-1 --wildcard=false --profile lab`") {
		t.Errorf("two logins = %v", err)
	}
}

func TestNextCommandsNameTheProfile(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	h.addProfile(t)
	h.rt.Flags.Profile = "lab"
	if err := h.createDist("--origin", "o.example.com", "--price-class", "100"); err != nil {
		t.Fatal(err)
	}
	id := h.cf().dists[0].id()
	h.cf().dists[0].d.DistributionConfig.PriceClass = cftypes.PriceClassPriceClass200
	err := h.createDist("--origin", "o.example.com", "--price-class", "100")
	if err == nil {
		t.Fatal("other settings = nil")
	}
	wantAll(t, "create", err.Error(), "`polyctl aws cloudfront distribution update "+id+" --profile lab`")

	// A delete that stopped, and the certificate it leaves behind.
	h, _ = newCFHarness(t, app.Flags{Yes: true})
	h.addProfile(t)
	h.rt.Flags.Profile = "lab"
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	cert := h.addCert(&fakeCert{region: cfCertRegion, domain: "example.com", status: acmIssued, inUseBy: []string{awssdk.ToString(d.d.ARN)}})
	d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn = &cert.arn
	err = h.run("acm", "certificate", "delete", cert.arn)
	if err == nil {
		t.Fatal("in use = nil")
	}
	wantAll(t, "certificate delete", err.Error(), "polyctl aws cloudfront distribution update E1 --certificate <domain|arn> --profile lab")
	h.cf().errs = map[string]error{"DeleteDistribution": &fakeAPIError{"AccessDenied", "no"}}
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err == nil {
		t.Fatal("denied = nil")
	}
	wantAll(t, "delete", h.stderr.String(), "`polyctl aws cloudfront distribution delete E1 --profile lab`", "`polyctl aws cloudfront distribution enable E1 --profile lab`")
	h.cf().errs = nil
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "deleted", h.stderr.String(), "polyctl aws acm certificate delete "+cert.arn+" --profile lab (")
}

// Two accounts of one login may have a load balancer of the same name, and
// a disabled account is searched only when it is named.
func TestCertificateCommandsOfSeveralAccounts(t *testing.T) {
	h := newMultiHarness(t, app.Flags{Yes: true})
	arn := "arn:aws:acm:eu-west-1:" + acctProd + ":certificate/11111111-2222-3333-4444-555555555555"
	lb := "arn:aws:elasticloadbalancing:eu-west-1:" + acctProd + ":loadbalancer/app/web/1"
	h.prod.acm.certs = append(h.prod.acm.certs, &fakeCert{arn: arn, region: "eu-west-1", domain: "www.example.com", typ: acmAmazonIssued, status: acmIssued, keyAlg: "RSA_2048", inUseBy: []string{lb}})
	err := h.run("acm", "certificate", "delete", arn)
	if err == nil {
		t.Fatal("in use = nil")
	}
	wantAll(t, "enabled", err.Error(), "polyctl aws elbv2 listener update "+lb+":<port> --cert <arn> (")
	h.setMeta(metaDisabledAccounts, acctProd)
	err = h.run("acm", "certificate", "delete", arn, "--account", acctProd)
	if err == nil {
		t.Fatal("in use = nil")
	}
	wantAll(t, "disabled", err.Error(), "polyctl aws elbv2 listener update "+lb+":<port> --cert <arn> --account "+acctProd)
}

// The place is said before the question, also by a disable.
func TestDistributionDisableNamesTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{Yes: true})
	useFakeCFClock(t)
	h.prod.addDist(acctProd, "E2", "www.example.com")
	if err := h.run("cloudfront", "distribution", "disable", "E2"); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "disable", h.stderr.String(), "distribution E2 via aws/lab, account prod ("+acctProd+")")
}
