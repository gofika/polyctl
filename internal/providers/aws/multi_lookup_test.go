package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
)

func TestInstanceLookupSearchesEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
	h.addProdInstance("eu-west-1", running("i-0ccccccccccccccc3", "web"))
	ctx := context.Background()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Account = "", "" }()

	l, err := resolveInstance(ctx, h.rt, "api", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if l.account != acctProd || l.region != "eu-west-1" || l.target().Account != acctProd {
		t.Errorf("api = account %s region %s", l.account, l.region)
	}

	// The same name in two accounts is ambiguous, with a hint to --account.
	_, err = resolveInstance(ctx, h.rt, "web", "", false)
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || !strings.Contains(amb.Hint, "--account") {
		t.Fatalf("web in two accounts = %v, want ambiguous (exit code 5) with an --account hint", err)
	}
	h.rt.Flags.Account = "prod"
	if l, err = resolveInstance(ctx, h.rt, "web", "", false); err != nil || l.account != acctProd {
		t.Fatalf("web --account prod = %+v, %v", l, err)
	}
}
