package platform_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func TestRunEachKeepsTheOrder(t *testing.T) {
	got := platform.RunEach(context.Background(), []string{"a", "b", "c"}, 2, func(_ context.Context, s string) ([]string, error) {
		return []string{s + "1"}, nil
	})
	if len(got) != 3 || got[0].Scope != "a" || got[2].Res[0] != "c1" {
		t.Fatalf("RunEach = %+v", got)
	}
}

func TestSyncTrees(t *testing.T) {
	ctx := context.Background()
	ts := platform.TreeSync{What: "account", Noun: "account or region", Concurrency: 2,
		Hint: func(s string, err error) error { return fmt.Errorf("%w (disable %s)", err, s) }}
	res := func(s string) []platform.Resource { return []platform.Resource{{ID: s, ParentID: s + "/r1"}} }
	boom := errors.New("boom")

	t.Run("partial", func(t *testing.T) {
		out, err := platform.SyncTrees(ctx, []string{"a", "b", "c"}, ts, func(_ context.Context, s string) ([]platform.Resource, error) {
			switch s {
			case "b":
				return nil, boom
			case "c":
				return res(s), &platform.RegionSyncError{Failures: []platform.RegionError{{Region: "c/r2", Err: boom}}}
			}
			return res(s), nil
		})
		rse := platform.AsRegionSyncError(err)
		if rse == nil || len(out) != 2 || len(rse.Failures) != 2 {
			t.Fatalf("SyncTrees = %v, %v", out, err)
		}
		if f := rse.Failures[0]; f.Region != "b" || !f.Tree || !strings.Contains(f.Err.Error(), "disable b") {
			t.Errorf("tree failure = %+v", f)
		}
		if f := rse.Failures[1]; f.Region != "c/r2" || f.Tree {
			t.Errorf("region failure = %+v", f)
		}
	})
	t.Run("all fail", func(t *testing.T) {
		_, err := platform.SyncTrees(ctx, []string{"a", "b"}, ts, func(context.Context, string) ([]platform.Resource, error) {
			return nil, fmt.Errorf("%w: expired", platform.ErrUnauthorized)
		})
		if err == nil || platform.AsRegionSyncError(err) != nil || !errors.Is(err, platform.ErrUnauthorized) ||
			!strings.Contains(err.Error(), "every enabled account failed") {
			t.Fatalf("SyncTrees = %v", err)
		}
	})
	t.Run("one scope", func(t *testing.T) {
		_, err := platform.SyncTrees(ctx, []string{"a"}, ts, func(context.Context, string) ([]platform.Resource, error) { return nil, boom })
		if err != boom {
			t.Fatalf("SyncTrees = %v, want fn's error as it is", err)
		}
	})
}
