package platform

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// reachMem is a Memo in memory.
type reachMem struct {
	mu sync.Mutex
	v  map[string]string
}

func (m *reachMem) Get(_ context.Context, key string) (string, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.v[key]
	return v, time.Now(), ok, nil
}

func (m *reachMem) Put(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v == nil {
		m.v = map[string]string{}
	}
	m.v[key] = value
	return nil
}

func TestAFailedReachIsAskedAgainAtTheNextCommand(t *testing.T) {
	m := &reachMem{}
	asked := 0
	fail := true
	check := func(_ context.Context, name string) (ReachState, error) {
		asked++
		if fail {
			return ReachState{}, errors.New("sso session expired")
		}
		return ReachState{Account: "111111111111", Region: "us-east-1"}, nil
	}
	out := ResolveReaches(context.Background(), []string{"new"}, m, false, true, check)
	if out[0].Account != "" || out[0].Error == "" {
		t.Fatalf("first check = %+v", out[0])
	}
	fail = false
	out = ResolveReaches(context.Background(), []string{"new"}, m, false, true, check)
	if asked != 2 || out[0].Account != "111111111111" || out[0].Error != "" {
		t.Errorf("after the profile works: asked %d times, %+v", asked, out[0])
	}
	// A profile whose check worked is taken from the memo.
	ResolveReaches(context.Background(), []string{"new"}, m, false, true, check)
	if asked != 2 {
		t.Errorf("a profile checked fine is asked again: %d", asked)
	}
}
