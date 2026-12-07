package app_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

type fakeBook struct {
	saved    bool
	disabled []string
}

func (*fakeBook) Target() platform.Target {
	return platform.Target{Platform: platform.AWS, Profile: "p"}
}
func (*fakeBook) Noun() string    { return "account" }
func (*fakeBook) Label() string   { return "aws/p" }
func (*fakeBook) KeepOne() string { return "drop the login instead" }
func (b *fakeBook) Save(_ context.Context, disabled []string) error {
	b.saved, b.disabled = true, disabled
	return nil
}
func (*fakeBook) Render(context.Context) error { return nil }
func (*fakeBook) Option(_ context.Context, id, detail, mark string) prompt.Option {
	return app.PlaceOption(id, detail, mark)
}

func TestCoverageDiff(t *testing.T) {
	off, on := app.CoverageDiff(app.Coverage{Disabled: []string{"b", "c"}}, []string{"b", "d"})
	if !slices.Equal(off, []string{"d"}) || !slices.Equal(on, []string{"c"}) {
		t.Fatalf("CoverageDiff = %v, %v", off, on)
	}
}

func TestFinishCoverage(t *testing.T) {
	ctx := context.Background()
	newRT := func(dry bool) *app.Runtime {
		rt := app.New(app.Flags{ConfigDir: t.TempDir(), DryRun: dry}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		t.Cleanup(func() { _ = rt.Close() })
		return rt
	}
	cur := app.Coverage{Disabled: []string{"b"}}
	b := &fakeBook{}
	if err := app.FinishCoverage(ctx, newRT(false), b, cur, []string{"b"}); !errors.Is(err, platform.ErrNothingToDo) {
		t.Fatalf("unchanged = %v", err)
	}
	if err := app.FinishCoverage(ctx, newRT(true), b, cur, nil); err != nil || b.saved {
		t.Fatalf("dry run = %v, saved %v", err, b.saved)
	}
	if err := app.FinishCoverage(ctx, newRT(false), b, cur, []string{"c"}); err != nil || !b.saved || !slices.Equal(b.disabled, []string{"c"}) {
		t.Fatalf("apply = %v, %+v", err, b)
	}
}

func TestKeepOneEnabled(t *testing.T) {
	b := &fakeBook{}
	if err := app.KeepOneEnabled(b, nil, true); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "every account") {
		t.Errorf("every disabled = %v", err)
	}
	// Disabling every place is refused only when the list is complete.
	if err := app.KeepOneEnabled(b, nil, false); err != nil {
		t.Errorf("incomplete list = %v", err)
	}
	if err := app.KeepOneEnabled(b, []string{"a"}, true); err != nil {
		t.Errorf("one left = %v", err)
	}
}
