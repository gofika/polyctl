package app

import (
	"context"
	"sync"
	"time"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// servedAge is when the rows the local inventory answered with were synced:
// the oldest of the sets of the type read last. A command that looks up the
// zone and then lists its records tells the age of the records. Sets can be
// read by several goroutines.
type servedAge struct {
	mu  sync.Mutex
	typ platform.ResourceType
	at  time.Time
}

func (a *servedAge) note(s inventory.Set, st *inventory.State) {
	if a == nil || st == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.typ != s.Type || a.at.IsZero() || st.SyncedAt.Before(a.at) {
		a.typ, a.at = s.Type, st.SyncedAt
	}
}

// CacheNote marks the status line of an answer of the local inventory
// (cached) and says how old it is: " (local inventory, synced 4m ago)".
func (rt *Runtime) CacheNote(cached bool) string {
	if !cached {
		return ""
	}
	if rt.served == nil {
		return cacheNote(time.Time{})
	}
	rt.served.mu.Lock()
	defer rt.served.mu.Unlock()
	return cacheNote(rt.served.at)
}

// NoteServed has CacheNote tell the age of s: for a command that reads the
// local inventory without asking NeedsRefresh.
func (rt *Runtime) NoteServed(ctx context.Context, s inventory.Set) {
	if db, err := rt.DB(); err == nil {
		if st, err := db.GetState(ctx, s); err == nil {
			rt.served.note(s, st)
		}
	}
}

// CacheNoteOf is CacheNote for an answer found in the rows of s, which the
// command read without asking NeedsRefresh.
func (rt *Runtime) CacheNoteOf(ctx context.Context, s inventory.Set) string {
	if db, err := rt.DB(); err == nil {
		if st, err := db.GetState(ctx, s); err == nil && st != nil {
			return cacheNote(st.SyncedAt)
		}
	}
	return cacheNote(time.Time{})
}

func cacheNote(synced time.Time) string {
	if synced.IsZero() {
		return " (local inventory)"
	}
	return " (local inventory, synced " + Ago(synced, time.Now()) + ")"
}
