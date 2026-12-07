package app_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"

	"github.com/gofika/polyctl/internal/platform"
)

func TestRuntimeMemoIsPerAccount(t *testing.T) {
	rt := app.New(app.Flags{ConfigDir: t.TempDir()}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	t.Cleanup(func() { _ = rt.Close() })
	ctx := context.Background()
	m := rt.Memo(platform.AWS, "a")
	if err := m.Put(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, _, ok, err := m.Get(ctx, "k"); err != nil || !ok || v != "v" {
		t.Fatalf("Get = %q %v %v", v, ok, err)
	}
	if _, _, ok, _ := rt.Memo(platform.AWS, "b").Get(ctx, "k"); ok {
		t.Error("the memo of profile a is read for profile b")
	}
}
