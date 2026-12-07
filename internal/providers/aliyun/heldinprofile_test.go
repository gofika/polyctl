package aliyun

import (
	"context"
	"errors"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The live lookup of a profile finds nothing while one of its accounts
// cannot be asked: the profile is not taken for one that does not hold
// it, the account's error says so.
func TestHeldInProfileReportsAnAccountThatFailed(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, nil)
	expired := errors.New("credentials expired")
	held := heldInProfile(h.rt, "", func(_ context.Context, s *ecsScope) error {
		if s.c.account == "1002" {
			return expired
		}
		return platform.ErrNotFound
	})
	if ok, err := held(context.Background()); ok || !errors.Is(err, expired) {
		t.Errorf("heldInProfile with 1002 failing = %v, %v; want 1002's error", ok, err)
	}
}
