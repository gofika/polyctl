package platform

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

// EachResult is what one scope (a Google Cloud project, an AWS account)
// answered in a walk over several (RunEach).
type EachResult[T any] struct {
	Scope string
	Res   []T
	Err   error
}

// RunEach runs fn for each scope, at most concurrency at a time, and
// returns their answers in the order of scopes. One scope is asked on the
// caller's goroutine. A scope not started when ctx ends answers ctx.Err().
func RunEach[T any](ctx context.Context, scopes []string, concurrency int, fn func(ctx context.Context, scope string) ([]T, error)) []EachResult[T] {
	results := make([]EachResult[T], len(scopes))
	if len(scopes) == 1 {
		res, err := fn(ctx, scopes[0])
		results[0] = EachResult[T]{Scope: scopes[0], Res: res, Err: err}
		return results
	}
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, s := range scopes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := ctx.Err(); err != nil {
				results[i] = EachResult[T]{Scope: s, Err: err}
				return
			}
			res, err := fn(ctx, s)
			results[i] = EachResult[T]{Scope: s, Res: res, Err: err}
		}()
	}
	wg.Wait()
	return results
}

// TreeSync describes a sync over the scopes of one login, each the root
// of a tree of inventory parents (SyncTrees).
type TreeSync struct {
	// What names one scope in the message of a total failure: "project",
	// "account".
	What string
	// Noun names what failed in a RegionSyncError: "project or zone".
	Noun string
	// Hint wraps the error of a scope that failed as a whole, to say how
	// to stop asking it (nil: the error as it is).
	Hint func(scope string, err error) error
	// Concurrency bounds the scopes read at the same time.
	Concurrency int
}

// SyncTrees runs fn for every scope and returns the rows of all of them,
// for the inventory:
//
//   - a scope that fails is a failure of its whole tree (RegionError.Tree):
//     the rows stored for it are kept and the rows of the other scopes
//     replace theirs;
//   - a part of a scope that fails (a *RegionSyncError of fn, whose
//     failures name their parents in full) keeps the rows of that part
//     only;
//   - when every scope fails the result is a plain error wrapping the
//     first one, so that nothing is replaced and the exit code is kept.
//
// With one scope it is fn's answer as it is.
func SyncTrees(ctx context.Context, scopes []string, ts TreeSync, fn func(ctx context.Context, scope string) ([]Resource, error)) ([]Resource, error) {
	if len(scopes) == 1 {
		return fn(ctx, scopes[0])
	}
	results := RunEach(ctx, scopes, ts.Concurrency, fn)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []Resource
	var failures []RegionError
	failed := 0
	var first error
	for _, r := range results {
		switch rse := AsRegionSyncError(r.Err); {
		case r.Err == nil:
			out = append(out, r.Res...)
		case rse != nil:
			out = append(out, r.Res...)
			failures = append(failures, rse.Failures...)
		default:
			failed++
			if first == nil {
				first = r.Err
			}
			err := r.Err
			if ts.Hint != nil {
				err = ts.Hint(r.Scope, err)
			}
			failures = append(failures, RegionError{Region: r.Scope, Tree: true, Err: err})
		}
	}
	if len(failures) == 0 {
		return out, nil
	}
	sort.SliceStable(failures, func(i, j int) bool { return failures[i].Region < failures[j].Region })
	e := &RegionSyncError{Failures: failures, Noun: ts.Noun}
	if failed == len(scopes) {
		return nil, fmt.Errorf("every enabled %s failed (%s): %w", ts.What, e.Error(), first)
	}
	return out, e
}
