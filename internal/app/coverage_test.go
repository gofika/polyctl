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
	def      string
	disabled []string
}

func (*fakeBook) Target() platform.Target {
	return platform.Target{Platform: platform.AWS, Profile: "p"}
}
func (*fakeBook) Noun() string    { return "account" }
func (*fakeBook) Label() string   { return "aws/p" }
func (*fakeBook) KeepOne() string { return "drop the login instead" }
func (b *fakeBook) Save(_ context.Context, def string, disabled []string) error {
	b.saved, b.def, b.disabled = true, def, disabled
	return nil
}
func (*fakeBook) Render(context.Context) error { return nil }
func (*fakeBook) Resolve(_ context.Context, ref string) (string, error) {
	if ref == "prod" {
		return "c", nil
	}
	return ref, nil
}
func (*fakeBook) Option(_ context.Context, id, detail, mark string) prompt.Option {
	return app.PlaceOption(id, detail, mark)
}

func TestCoverageDiff(t *testing.T) {
	off, on := app.CoverageDiff(app.Coverage{Default: "a", Disabled: []string{"b", "c"}}, "c", []string{"b", "d"})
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
	cur := app.Coverage{Default: "a", Disabled: []string{"b"}}
	b := &fakeBook{}
	if err := app.FinishCoverage(ctx, newRT(false), b, cur, "a", []string{"b"}); !errors.Is(err, platform.ErrNothingToDo) {
		t.Fatalf("unchanged = %v", err)
	}
	if err := app.FinishCoverage(ctx, newRT(true), b, cur, "a", nil); err != nil || b.saved {
		t.Fatalf("dry run = %v, saved %v", err, b.saved)
	}
	if err := app.FinishCoverage(ctx, newRT(false), b, cur, "a", []string{"c"}); err != nil || !b.saved || !slices.Equal(b.disabled, []string{"c"}) {
		t.Fatalf("apply = %v, %+v", err, b)
	}
}

func TestNewCoverageDefault(t *testing.T) {
	rt := app.New(app.Flags{ConfigDir: t.TempDir(), NonInteractive: true, NonInteractiveSet: true}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	t.Cleanup(func() { _ = rt.Close() })
	ctx := context.Background()
	b := &fakeBook{}
	cur := app.Coverage{Default: "a"}
	if _, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"a"}, nil, true, ""); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "every account") {
		t.Errorf("every disabled = %v", err)
	}
	if _, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"a"}, []string{"b", "c"}, true, ""); !errors.Is(err, app.ErrUsage) {
		t.Errorf("no --default = %v", err)
	}
	if def, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"a"}, []string{"b", "c"}, true, "c"); err != nil || def != "c" {
		t.Errorf("--default c = %q, %v", def, err)
	}
	// --default takes a name the platform resolves.
	if def, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"a"}, []string{"b", "c"}, true, "prod"); err != nil || def != "c" {
		t.Errorf("--default prod = %q, %v", def, err)
	}
	// Disabling every place is refused only when the list is complete.
	if def, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"a"}, nil, false, "x"); err != nil || def != "x" {
		t.Errorf("incomplete list with --default x = %q, %v", def, err)
	}
	if def, err := app.NewCoverageDefault(ctx, rt, b, cur, []string{"b"}, []string{"a"}, true, ""); err != nil || def != "a" {
		t.Errorf("default kept = %q, %v", def, err)
	}
}
