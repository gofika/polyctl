package aws

import (
	"context"
	"errors"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestAccountFlagPinsTheClient(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, "prod-admin=KEY"+acctProd+"@eu-west-1")
	ctx := context.Background()
	for _, tc := range []struct{ ref, account, profile string }{
		{"prod", acctProd, "prod"},
		{acctProd, acctProd, "prod"},
		{"prod-admin", acctProd, "prod-admin"},
		{"default", acctMain, "default"},
	} {
		h.rt.Flags.Account = tc.ref
		c, _, err := openClient(ctx, h.rt)
		if err != nil {
			t.Fatalf("--account %s: %v", tc.ref, err)
		}
		if c.ownerAccount(ctx) != tc.account || c.awsProfile != tc.profile || c.multi() {
			t.Errorf("--account %s = account %s profile %s multi %v", tc.ref, c.ownerAccount(ctx), c.awsProfile, c.multi())
		}
	}
	for _, ref := range []string{"nope", "333333333333"} {
		h.rt.Flags.Account = ref
		if _, _, err := openClient(ctx, h.rt); !errors.Is(err, platform.ErrNotFound) {
			t.Errorf("--account %s = %v, want not found", ref, err)
		}
	}
	h.rt.Flags.Account = ""
}

func TestKeepAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	ctx := context.Background()
	if _, _, err := openClient(ctx, h.rt); err != nil {
		t.Fatal(err)
	}
	c, _, _ := openClient(ctx, h.rt)
	if _, err := c.enabledAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	h.setMeta(metaDisabledAccounts, acctProd)
	if !keepAccount(ctx, h.rt, "lab", acctMain) || keepAccount(ctx, h.rt, "lab", acctProd) || !keepAccount(ctx, h.rt, "lab", "") {
		t.Error("a disabled account is kept, or an enabled one dropped")
	}
	h.rt.Flags.Account = "prod"
	defer func() { h.rt.Flags.Account = "" }()
	if keepAccount(ctx, h.rt, "lab", acctMain) || !keepAccount(ctx, h.rt, "lab", acctProd) {
		t.Error("--account does not keep the pinned account alone")
	}
}

func TestAccountFlagKeepsTheProfileItNames(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, "prod-admin=KEY"+acctProd+"@eu-west-1")
	ctx := context.Background()
	h.rt.Flags.Account = "prod-admin"
	defer func() { h.rt.Flags.Account = "" }()
	c, _, err := openClient(ctx, h.rt)
	if err != nil {
		t.Fatal(err)
	}
	sweep, err := c.sweep(ctx)
	if err != nil || len(sweep) != 1 {
		t.Fatalf("sweep = %+v, %v", sweep, err)
	}
	ac, err := c.inAccount(ctx, sweep[0].id)
	if err != nil || ac.awsProfile != "prod-admin" {
		t.Errorf("inAccount of the pinned account = profile %v, %v; want prod-admin", ac.awsProfile, err)
	}
	scopes, err := awsScopes(ctx, h.rt)
	if err != nil || len(scopes) != 1 || scopes[0].c.awsProfile != "prod-admin" {
		t.Fatalf("awsScopes = %+v, %v", scopes, err)
	}
	got, err := sweepAccounts(ctx, c, func(_ context.Context, ac *client) ([]string, error) { return []string{ac.awsProfile}, nil })
	if err != nil || len(got) != 1 || got[0] != "prod-admin" {
		t.Errorf("sweepAccounts = %v, %v", got, err)
	}
}

// The account of the home profile is disabled like any other: no account
// is a default that would have to stay enabled.
func TestHomeAccountCanBeDisabled(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	ctx := context.Background()
	h.setMeta(metaDisabledAccounts, acctMain)
	if keepAccount(ctx, h.rt, "lab", acctMain) || !accountDisabled(ctx, h.rt, "lab", acctMain) {
		t.Error("the rows of the disabled home account are kept")
	}
	c, _, err := openClient(ctx, h.rt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.enabledAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.cov.isDisabled(acctMain) {
		t.Error("the disabled home account counts as enabled")
	}
}

func TestWhoamiNamesTheDisabledAccounts(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.setMeta(metaDisabledAccounts, acctProd)
	c, _, err := openClient(context.Background(), h.rt)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Verify(context.Background())
	if err != nil || id.Extra[metaDisabledAccounts] != acctProd || id.Extra["accounts"] != "" {
		t.Errorf("Verify = %+v, %v", id, err)
	}
}
