package aliyun

import (
	"errors"
	"maps"
	"net/url"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// perAccount gives each account of newMultiHarness (keys LTAIa and LTAIb)
// its own fake made by newFake: every request goes to the fake of its key.
func perAccount[T any](t *testing.T, h *harness, newFake func(api *fakeAPI) T) map[string]T {
	t.Helper()
	fakes := map[string]T{}
	byKey := map[string]map[string]func(q url.Values) (int, any){}
	for _, key := range []string{"LTAIa", "LTAIb"} {
		fakes[key] = newFake(h.api)
		h.api.mu.Lock()
		byKey[key] = maps.Clone(h.api.handlers)
		h.api.mu.Unlock()
	}
	for action := range byKey["LTAIa"] {
		h.api.on(action, func(q url.Values) (int, any) {
			hs, ok := byKey[q.Get("AccessKeyId")]
			if !ok {
				hs = byKey["LTAIa"]
			}
			return hs[action](q)
		})
	}
	return fakes
}

// A security group no inventory holds is found in the account that has
// it: get, by name or id, asks for no account (exit code 5 before).
func TestMultiAccountSecurityGroupLookupFindsTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: true}, nil)
	ecs := perAccount(t, h, func(api *fakeAPI) *fakeECS { return newFakeECS(t, api) })
	ecs["LTAIb"].addVPC("vpc-b", "main")
	ecs["LTAIb"].addGroup("sg-b1", "web", "vpc-b")
	for _, ref := range []string{"web", "sg-b1"} {
		if err := h.run("ecs", "security-group", "get", ref); err != nil {
			t.Fatalf("get %s: %v", ref, err)
		}
		var got struct {
			ID      string `json:"id"`
			Account string `json:"account"`
		}
		h.jsonOut(&got)
		if got.ID != "sg-b1" {
			t.Errorf("get %s: %+v", ref, got)
		}
	}
	if err := h.run("ecs", "security-group", "get", "nowhere"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("a group no account has: %v", err)
	}
}
