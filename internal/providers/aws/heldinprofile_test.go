package aws

import (
	"context"
	"errors"
	"testing"

	"github.com/gofika/polyctl/internal/app"
)

// The live lookup of a profile finds nothing while one of its accounts
// cannot be asked: the profile is not taken for one that does not hold
// it, the account's error says so.
func TestHeldInProfileReportsAnAccountThatFailed(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	expired := errors.New("credentials expired")
	held := heldInProfile(h.rt, func(ctx context.Context, ac *client) (bool, error) {
		if ac.ownerAccount(ctx) == acctProd {
			return false, expired
		}
		return false, nil
	})
	if ok, err := held(context.Background()); ok || !errors.Is(err, expired) {
		t.Errorf("heldInProfile with prod failing = %v, %v; want prod's error", ok, err)
	}
}
