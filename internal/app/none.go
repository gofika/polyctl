package app

import (
	"context"
	"errors"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// IsNone reports whether err says that what a query asked about is not
// there, after every place it can be in was looked at. An error that names a
// profile, an account or a project that is not there, or an account that
// could not be read (platform.Unanswered), an inventory that was never
// synced, or that there was no account to look into, does not say that.
func IsNone(err error) bool {
	if !errors.Is(err, platform.ErrNotFound) && !errors.Is(err, ErrDomainUnknown) {
		return false
	}
	var amb *AmbiguousError
	var partial *platform.PartialError
	if errors.As(err, &amb) || errors.As(err, &partial) {
		return false
	}
	for _, other := range []error{platform.ErrUnanswered, inventory.ErrNeverSynced, platform.ErrUnauthorized, platform.ErrForbidden,
		platform.ErrAmbiguous, platform.ErrNotSupported, ErrNoAccount, ErrOffline, ErrUsage, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, other) {
			return false
		}
	}
	return true
}
