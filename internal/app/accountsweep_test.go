package app_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestEnsureAccountDoesNotCreateWhenAnAccountCannotTell(t *testing.T) {
	t.Setenv(app.EnvNonInteractive, "1")
	rt := app.New(app.Flags{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	expired := errors.New("sso session expired")
	scope := func(ids ...string) app.AccountScope[string] {
		s := app.AccountScope[string]{
			Label: "aws/p",
			Flag:  "--account <aws-profile|account-id>",
			Open:  func(_ context.Context, id string) (string, error) { return id, nil },
			Who:   func(c string) (string, string) { return "p-" + c, c },
		}
		for _, id := range ids {
			s.Accounts = append(s.Accounts, platform.ReachAccount{ID: id, Profile: "p-" + id})
		}
		return s
	}
	empty := errors.New("no account")
	// Account 111 cannot be asked, 222 does not hold k1: whether k1 exists
	// is not known, so nothing asks where to create it.
	exists := func(_ context.Context, c string) (bool, error) {
		if c == "111" {
			return false, expired
		}
		return false, nil
	}
	_, err := app.EnsureAccount(context.Background(), rt, scope("111", "222"), "key pair", "k1", empty, exists)
	var amb *app.AmbiguousError
	if !errors.Is(err, expired) || errors.As(err, &amb) || !strings.Contains(err.Error(), "cannot tell") {
		t.Errorf("ensure with an account that failed = %v", err)
	}
	// Every account answers and none holds it: the create's choice.
	_, err = app.EnsureAccount(context.Background(), rt, scope("111", "222"), "key pair", "k1", empty, func(context.Context, string) (bool, error) { return false, nil })
	if !errors.As(err, &amb) {
		t.Errorf("ensure of something new = %v, want the choice of an account", err)
	}
	// No account is the error the caller gives.
	if _, err := app.EnsureAccount(context.Background(), rt, scope(), "key pair", "k1", empty, exists); !errors.Is(err, empty) {
		t.Errorf("ensure without an account = %v", err)
	}
}
