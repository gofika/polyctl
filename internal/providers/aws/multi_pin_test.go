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
