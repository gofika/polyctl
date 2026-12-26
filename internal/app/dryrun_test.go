package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func TestWouldWrite(t *testing.T) {
	var out, errb bytes.Buffer
	rt := New(Flags{}, strings.NewReader(""), &out, &errb)
	target := platform.Target{Platform: platform.AWS, Profile: "p"}
	ch := platform.Change{Resource: "instance/i-1", Action: platform.Updated, Detail: "stop"}
	if done, err := rt.WouldWrite(target, ch); done || err != nil || out.Len() != 0 {
		t.Fatalf("without --dry-run: %v %v %q", done, err, out.String())
	}
	rt.Flags.DryRun = true
	done, err := rt.WouldWrite(target, ch)
	if !done || err != nil {
		t.Fatalf("with --dry-run: %v %v", done, err)
	}
	if !strings.Contains(out.String(), "instance/i-1  would update  stop") || !strings.Contains(errb.String(), "dry run: would update 1 via ") {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
	out.Reset()
	rt.format = output.JSON
	if _, err := rt.WouldWrite(target); err != nil || !strings.Contains(out.String(), `"changes": []`) || !strings.Contains(out.String(), `"dry_run": true`) {
		t.Errorf("empty report = %q, %v", out.String(), err)
	}
}

func TestEnsurePrintsReportOnFailure(t *testing.T) {
	var out bytes.Buffer
	rt := New(Flags{}, strings.NewReader(""), &out, &bytes.Buffer{})
	boom := errors.New("boom")
	plan := &platform.Plan{Steps: []platform.Step{
		{Resource: "a", Action: platform.Created, Apply: func(context.Context) (platform.Change, error) { return platform.Change{ID: "id-a"}, nil }},
		{Resource: "b", Action: platform.Created, Apply: func(context.Context) (platform.Change, error) { return platform.Change{}, boom }},
	}}
	err := rt.Ensure(t.Context(), "test ensure", platform.Target{Platform: platform.AWS, Profile: "p"}, plan)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if s := out.String(); !strings.Contains(s, "a         created  id-a") || !strings.Contains(s, "b         failed   boom") {
		t.Errorf("report = %q", s)
	}
}

func TestWaitFlags(t *testing.T) {
	parse := func(def bool, args ...string) (bool, time.Duration, error) {
		var w WaitFlags
		cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
		AddWaitFlags(cmd, &w, def, 0)
		if err := cmd.ParseFlags(args); err != nil {
			return false, 0, err
		}
		return w.Resolve(cmd)
	}
	if wait, to, err := parse(false); err != nil || wait || to != DefaultWaitTimeout {
		t.Errorf("default (no wait) = %v %v %v", wait, to, err)
	}
	if wait, to, err := parse(false, "--wait", "--timeout", "90s"); err != nil || !wait || to != 90*time.Second {
		t.Errorf("--wait = %v %v %v", wait, to, err)
	}
	if wait, _, err := parse(true); err != nil || !wait {
		t.Errorf("ensure default = %v %v", wait, err)
	}
	if wait, _, err := parse(true, "--no-wait"); err != nil || wait {
		t.Errorf("--no-wait = %v %v", wait, err)
	}
	if _, _, err := parse(true, "--no-wait", "--wait"); !errors.Is(err, ErrUsage) {
		t.Errorf("contradiction = %v", err)
	}
	if _, _, err := parse(false, "--timeout", "0s"); !errors.Is(err, ErrUsage) {
		t.Errorf("zero timeout = %v", err)
	}
	// --no-wait is accepted where not waiting is the default: it changes
	// nothing, and it contradicts --wait as it does elsewhere.
	if wait, _, err := parse(false, "--no-wait"); err != nil || wait {
		t.Errorf("--no-wait without a waiting default = %v %v", wait, err)
	}
	if _, _, err := parse(false, "--no-wait", "--wait"); !errors.Is(err, ErrUsage) {
		t.Errorf("contradiction without a waiting default = %v", err)
	}
}

// A change report and a dry run name the login with the account, once.
func TestChangesNameThePlaceOnce(t *testing.T) {
	var out, errb bytes.Buffer
	rt := New(Flags{}, strings.NewReader(""), &out, &errb)
	target := platform.Target{Platform: platform.Cloudflare, Profile: "default", Account: "acc1", AccountName: "Acme"}
	ch := func(r string, a platform.Action) platform.Change { return platform.Change{Resource: r, Action: a} }
	stderr := func(f func()) string {
		errb.Reset()
		rt.said = &saidLines{}
		f()
		return errb.String()
	}
	for _, tc := range []struct {
		name string
		run  func()
		want string
	}{
		{"one dry run change", func() {
			_, _ = rt.WouldWrite(target, ch("record/a/A", platform.Created))
		}, "dry run: would create 1 via cf/default, account Acme\n"},
		{"several dry run changes", func() {
			_, _ = rt.WouldWrite(target, ch("a", platform.Created), ch("b", platform.Deleted))
		}, "dry run: would create 1, would delete 1 via cf/default, account Acme\n"},
		{"nothing to change", func() { _, _ = rt.WouldWrite(target) }, "dry run: nothing would change via cf/default, account Acme\n"},
		{"an account that is not known", func() {
			_, _ = rt.WouldWrite(platform.Target{Platform: platform.Cloudflare, Profile: "default"}, ch("a", platform.Created))
		}, "dry run: would create 1 via cf/default\n"},
		{"a report", func() {
			_ = rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch("a", platform.Created), ch("b", platform.Unchanged), ch("c", platform.Unchanged)}})
		}, "created 1, unchanged 2 via cf/default, account Acme\n"},
		{"a report after a message that names the place", func() {
			rt.Infof("created a%s", rt.Via(target))
			rt.Infof("created b%s", rt.Via(target))
			_ = rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch("a", platform.Created)}})
		}, "created a via cf/default, account Acme\ncreated b\n"},
		{"a report after a message about another account", func() {
			rt.Infof("read x via cf/default, account Acme Two")
			_ = rt.RenderReport(platform.Report{Target: target})
		}, "read x via cf/default, account Acme Two\nno change via cf/default, account Acme\n"},
		{"a report without a target", func() { _ = rt.RenderReport(platform.Report{}) }, ""},
	} {
		rt.Flags.DryRun = strings.Contains(tc.want, "dry run")
		if got := stderr(tc.run); got != tc.want {
			t.Errorf("%s: stderr = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A write that was not waited for is not reported as done: the table, the
// heading and the json say that it is requested, and name what goes on.
func TestReportOfARequestedChange(t *testing.T) {
	var out, errb bytes.Buffer
	rt := New(Flags{}, strings.NewReader(""), &out, &errb)
	op := map[string]string{platform.AttrOperation: "op-1"}
	sent := func(context.Context) (platform.Change, error) {
		return platform.Change{Action: platform.Requested, Attrs: op}, nil
	}
	plan := &platform.Plan{Steps: []platform.Step{
		{Resource: "db/a", Action: platform.Updated, Desc: "1 -> 2", Attrs: map[string]string{"to": "2"}, Apply: sent},
		{Resource: "db/b", Action: platform.Deleted, Apply: func(context.Context) (platform.Change, error) {
			return platform.Change{Action: platform.Requested}, nil
		}},
		{Resource: "db/c", Action: platform.Created, ID: "c", Apply: sent},
		{Resource: "db/d", Action: platform.Unchanged, Attrs: op},
		{Resource: "db/e", Apply: func(context.Context) (platform.Change, error) { return platform.Change{Attrs: op}, nil }},
	}}
	target := platform.Target{Platform: platform.GCP, Profile: "p"}
	if err := rt.Ensure(t.Context(), "test", target, plan); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"db/a      update requested  1 -> 2; operation op-1", "db/b      delete requested  \n", "db/c      create requested  c; operation op-1",
		"db/d      unchanged         \n", "db/e      updated           \n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, out.String())
		}
	}
	if want := "update requested 1, delete requested 1, create requested 1, unchanged 1, updated 1 via "; !strings.HasPrefix(errb.String(), want) {
		t.Errorf("heading = %q, want %q", errb.String(), want)
	}
	// A dry run sends nothing, and so requests nothing.
	rt.Flags.DryRun = true
	out.Reset()
	if err := rt.Ensure(t.Context(), "test", target, plan); err != nil || !strings.Contains(out.String(), "db/a      would update") || strings.Contains(out.String(), "requested") {
		t.Errorf("dry run = %v\n%s", err, out.String())
	}
	for a, want := range map[platform.Action]platform.Action{platform.Created: platform.CreateRequested, platform.Updated: platform.UpdateRequested,
		platform.Deleted: platform.DeleteRequested, platform.Unchanged: platform.Unchanged} {
		if got := a.Requested(); got != want || got.Writes() != a.Writes() {
			t.Errorf("%s requested = %s", a, got)
		}
	}
}

// The refusal of a script names the deed, not the question a terminal gets.
func TestCanConfirmNamesTheDeed(t *testing.T) {
	var out, errb bytes.Buffer
	rt := New(Flags{NonInteractive: true}, strings.NewReader(""), &out, &errb)
	for action, want := range map[string]string{
		"Delete instance web-1?":                "(would delete instance web-1)",
		"Stop instance web-1? It is down then.": "(would stop instance web-1)",
		"delete 2 records in zone example.com":  "(would delete 2 records in zone example.com)",
	} {
		if err := rt.CanConfirm(action); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("CanConfirm(%q) = %v, want it to end in %q", action, err, want)
		}
	}
}
