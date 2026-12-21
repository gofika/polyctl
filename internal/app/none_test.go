package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

func TestIsNone(t *testing.T) {
	gone := fmt.Errorf("%w: zone example.com", platform.ErrNotFound)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"not found", gone, true},
		{"not in the index", fmt.Errorf("%w: example.com", app.ErrDomainUnknown), true},
		{"both lookups", fmt.Errorf("example.com: %w", errors.Join(gone, app.ErrDomainUnknown)), true},
		{"nil", nil, false},
		{"another failure", errors.New("dial tcp: connection refused"), false},
		{"a flag names what is not there", fmt.Errorf("lookup: %w", platform.Unanswered(gone)), false},
		{"never synced", fmt.Errorf("%w: %w", inventory.ErrNeverSynced, platform.ErrNotFound), false},
		{"one account refused", errors.Join(gone, platform.ErrUnauthorized), false},
		{"one account forbade", errors.Join(gone, platform.ErrForbidden), false},
		{"interrupted", errors.Join(gone, context.Canceled), false},
		{"timed out", errors.Join(gone, context.DeadlineExceeded), false},
		{"ambiguous", errors.Join(gone, &app.AmbiguousError{}), false},
	} {
		if got := app.IsNone(tc.err); got != tc.want {
			t.Errorf("%s: IsNone(%v) = %v", tc.name, tc.err, got)
		}
	}
	// The mark changes neither the message nor what the error is.
	err := platform.Unanswered(gone)
	if err.Error() != gone.Error() || !errors.Is(err, platform.ErrNotFound) || platform.Unanswered(nil) != nil {
		t.Errorf("Unanswered = %v", err)
	}
}
