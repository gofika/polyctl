package aws

import (
	"context"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

// The accounts of the multi-account tests: the default profile reaches
// acctMain, the profile "prod" acctProd.
const (
	acctMain = "111111111111"
	acctProd = "222222222222"
)

// multiHarness is an AWS harness whose profile "lab" is a profile login
// over shared files with two accounts: main (the default profile,
// "default", region ap-east-1, h.ec2) and prod (profile "prod", region
// eu-west-1, prod).
type multiHarness struct {
	*awsHarness
	prod *fakeEC2s
}

func newMultiHarness(t *testing.T, flags app.Flags, extra ...string) *multiHarness {
	t.Helper()
	h := newInstanceHarness(t, flags)
	prod := &fakeEC2s{regions: map[string][]*fakeKeyPair{}}
	writeSharedFiles(t, append([]string{"default=KEY" + acctMain + "@ap-east-1", "prod=KEY" + acctProd + "@eu-west-1"}, extra...)...)
	fakeAccounts(t)
	routeFakes(t, map[string]*fakeEC2s{"KEY" + acctMain: h.ec2, "KEY" + acctProd: prod}, h.ec2)
	cfg, err := config.Load(h.dir + "/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profiles["lab"].Platforms[platform.AWS].Metadata = map[string]string{metaMethod: methodProfile, metaAWSProfile: "default"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rt.ReloadConfig(); err != nil {
		t.Fatal(err)
	}
	return &multiHarness{awsHarness: h, prod: prod}
}

// setMeta sets metadata of the login of profile lab.
func (h *multiHarness) setMeta(kv ...string) {
	h.t.Helper()
	cfg, err := config.Load(h.dir + "/config.yaml")
	if err != nil {
		h.t.Fatal(err)
	}
	m := cfg.Profiles["lab"].Platforms[platform.AWS].Metadata
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	if err := cfg.Save(); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.rt.ReloadConfig(); err != nil {
		h.t.Fatal(err)
	}
}

// routeFakes makes the fake factories answer with the fake account of the
// static key id of the credentials, fallback for any other.
func routeFakes(t *testing.T, byKey map[string]*fakeEC2s, fallback *fakeEC2s) {
	t.Helper()
	pick := func(cfg awssdk.Config) *fakeEC2s {
		if cfg.Credentials != nil {
			if c, err := cfg.Credentials.Retrieve(context.Background()); err == nil && byKey[c.AccessKeyID] != nil {
				return byKey[c.AccessKeyID]
			}
		}
		return fallback
	}
	oldEC2, oldSSM, oldELB, oldRDS, oldACM, oldCF, oldPlans, oldSTS := newEC2, newSSM, newELB, newRDS, newACM, newCloudFront, newPricingPlans, newSTS
	// The caller of a static key "KEY<account>" is that account.
	newSTS = func(cfg awssdk.Config) stsAPI {
		if cfg.Credentials != nil {
			if c, err := cfg.Credentials.Retrieve(context.Background()); err == nil && strings.HasPrefix(c.AccessKeyID, "KEY") {
				return &fakeSTS{out: &sts.GetCallerIdentityOutput{Account: awssdk.String(strings.TrimPrefix(c.AccessKeyID, "KEY"))}}
			}
		}
		return &fakeSTS{err: &fakeAPIError{"AccessDenied", "x"}}
	}
	newEC2 = func(cfg awssdk.Config) ec2API {
		f := pick(cfg)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.regions == nil {
			f.regions = map[string][]*fakeKeyPair{}
		}
		v := &fakeEC2{region: cfg.Region, regions: f.regions, shared: f}
		f.views = append(f.views, v)
		return v
	}
	newSSM = func(cfg awssdk.Config) ssmAPI { return &fakeSSM{shared: pick(cfg), region: cfg.Region} }
	newELB = func(cfg awssdk.Config) elbAPI { return &fakeELB{shared: pick(cfg), region: cfg.Region} }
	newRDS = func(cfg awssdk.Config) rdsAPI { return &fakeRDS{shared: pick(cfg), region: cfg.Region} }
	newACM = func(cfg awssdk.Config) acmAPI { return &fakeACM{shared: pick(cfg), region: cfg.Region} }
	newCloudFront = func(cfg awssdk.Config) cloudfrontAPI { return &fakeCF{shared: pick(cfg)} }
	newPricingPlans = func(cfg awssdk.Config) pricingPlanAPI { return &fakeCF{shared: pick(cfg)} }
	t.Cleanup(func() {
		newEC2, newSSM, newELB, newRDS, newACM, newCloudFront, newPricingPlans, newSTS = oldEC2, oldSSM, oldELB, oldRDS, oldACM, oldCF, oldPlans, oldSTS
	})
}
