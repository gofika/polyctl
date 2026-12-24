package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gofika/polyctl/internal/output"
)

// A login can reach several accounts through the named profiles of a
// local file that another tool keeps (the shared AWS files, the aliyun CLI
// config): every profile reaches one account, which only an identity call
// with its credentials tells. The helpers below find the account of every
// profile, remember it for a day in the memo of the login (so that a
// command does not ask every profile each time, and the commands that read
// the inventory alone know the accounts too), and group the profiles by
// account: several profiles that reach one account cover it once.

const (
	// ReachMemoKey is the key of the memo that holds what each profile
	// reaches.
	ReachMemoKey = "accounts"
	// ReachTTL is how long the account a profile reaches is taken from the
	// memo without asking again.
	ReachTTL = 24 * time.Hour
	// ReachConcurrency bounds the profiles asked at the same time, and
	// ReachTimeout the time one may take (a credential process that hangs,
	// an endpoint that does not answer).
	ReachConcurrency = 8
	ReachTimeout     = 15 * time.Second
)

// ReachState is what the memo holds of one profile: the account it reached
// and its region at the last check, and the error of the last check that
// failed (the account then is the last one known).
type ReachState struct {
	Name      string    `json:"name"`
	Account   string    `json:"account,omitempty"`
	Region    string    `json:"region,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

// ReachCheck asks which account profile name reaches: the answer carries
// Account and Region. On an error the answer may still carry the region.
type ReachCheck func(ctx context.Context, name string) (ReachState, error)

type reachMemo struct {
	Profiles []ReachState `json:"profiles"`
}

// ReadReachMemo decodes the memo of the profiles; nothing stored, or
// something that does not decode, is an empty memo.
func ReadReachMemo(ctx context.Context, m Memo) map[string]ReachState {
	out := map[string]ReachState{}
	if m == nil {
		return out
	}
	v, _, ok, err := m.Get(ctx, ReachMemoKey)
	if err != nil || !ok {
		return out
	}
	var rm reachMemo
	if json.Unmarshal([]byte(v), &rm) != nil {
		return out
	}
	for _, p := range rm.Profiles {
		out[p.Name] = p
	}
	return out
}

// WriteReachMemo stores the profiles, sorted by name. It is best effort: a
// memo that cannot be written is asked again next time.
func WriteReachMemo(ctx context.Context, m Memo, profiles map[string]ReachState) {
	if m == nil {
		return
	}
	rm := reachMemo{Profiles: make([]ReachState, 0, len(profiles))}
	for _, p := range profiles {
		rm.Profiles = append(rm.Profiles, p)
	}
	sort.Slice(rm.Profiles, func(i, j int) bool { return rm.Profiles[i].Name < rm.Profiles[j].Name })
	b, err := json.Marshal(rm)
	if err != nil {
		return
	}
	_ = m.Put(ctx, ReachMemoKey, string(b))
}

// checkWithin runs check for name within ReachTimeout.
func checkWithin(ctx context.Context, name string, check ReachCheck) (ReachState, error) {
	ctx, cancel := context.WithTimeout(ctx, ReachTimeout)
	defer cancel()
	st, err := check(ctx, name)
	if err != nil && errors.Is(err, context.DeadlineExceeded) {
		err = fmt.Errorf("no answer within %s", ReachTimeout)
	}
	return st, err
}

// ResolveReaches tells, for every profile named, the account it reaches.
// The memo answers for a profile checked within ReachTTL whose check
// worked; the others, a profile whose last check failed among them, are
// asked live with check (all of them with refresh), unless live is false
// (--offline), several at a time: a profile that failed is taken in again
// at the first command after it works. A profile whose check fails keeps
// the account last known, with the error. The memo is written back when
// something was asked, without the profiles that are gone.
func ResolveReaches(ctx context.Context, names []string, m Memo, refresh, live bool, check ReachCheck) []ReachState {
	memo := ReadReachMemo(ctx, m)
	now := time.Now()
	var ask []int
	out := make([]ReachState, len(names))
	for i, name := range names {
		p, ok := memo[name]
		p.Name = name
		out[i] = p
		if live && (refresh || !ok || p.Error != "" || now.Sub(p.CheckedAt) > ReachTTL) {
			ask = append(ask, i)
		}
	}
	changed := len(memo) != len(names)
	if len(ask) > 0 {
		asked := make([]string, len(ask))
		for k, i := range ask {
			asked[k] = names[i]
		}
		results := RunEach(ctx, asked, ReachConcurrency, func(ctx context.Context, name string) ([]ReachState, error) {
			st, err := checkWithin(ctx, name, check)
			return []ReachState{st}, err
		})
		for k, i := range ask {
			res := results[k]
			p := out[i]
			p.CheckedAt = time.Now().UTC()
			switch {
			case res.Err != nil:
				p.Error = res.Err.Error()
				if len(res.Res) == 1 && res.Res[0].Region != "" {
					p.Region = res.Res[0].Region
				}
			default:
				got := res.Res[0]
				p.Account, p.Region, p.Error = got.Account, got.Region, ""
			}
			out[i] = p
		}
		changed = true
	}
	if changed && ctx.Err() == nil {
		keep := make(map[string]ReachState, len(out))
		for _, p := range out {
			keep[p.Name] = p
		}
		WriteReachMemo(ctx, m, keep)
	}
	return out
}

// ReachAccount is one account a login covers.
type ReachAccount struct {
	ID string
	// Profile is the profile used for the account; Profiles are every
	// profile that reaches it, Profile first and the others by name.
	Profile  string
	Profiles []string
	Region   string
}

// GroupReaches groups the profiles by the account they reach. The profile
// used for an account is the first by name whose last check succeeded,
// else the first by name. The accounts come by id. Profiles whose account
// is not known are returned apart.
func GroupReaches(profiles []ReachState) (accounts []ReachAccount, unknown []ReachState) {
	byID := map[string][]ReachState{}
	for _, p := range profiles {
		if p.Account == "" {
			unknown = append(unknown, p)
			continue
		}
		byID[p.Account] = append(byID[p.Account], p)
	}
	for id, ps := range byID {
		sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
		chosen := slices.IndexFunc(ps, func(p ReachState) bool { return p.Error == "" })
		if chosen < 0 {
			chosen = 0
		}
		a := ReachAccount{ID: id, Profile: ps[chosen].Name, Region: ps[chosen].Region, Profiles: []string{ps[chosen].Name}}
		for i, p := range ps {
			if i != chosen {
				a.Profiles = append(a.Profiles, p.Name)
			}
		}
		accounts = append(accounts, a)
	}
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].ID < accounts[j].ID })
	return accounts, unknown
}

// SplitIDs splits a comma-separated list of ids, dropping blanks and
// repeats.
func SplitIDs(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// UnknownReachNote is the note about profiles whose account is not known:
// their names and why, and that they are left out. word names one profile
// ("AWS profile").
func UnknownReachNote(label, word string, unknown []ReachState) string {
	parts := make([]string, 0, len(unknown))
	for _, p := range unknown {
		why := p.Error
		if why == "" {
			why = "not checked"
		}
		parts = append(parts, p.Name+" ("+why+")")
	}
	return fmt.Sprintf("note: %s: %s left out, account not known: %s", label, output.Count(len(unknown), word, word+"s"), strings.Join(parts, "; "))
}
