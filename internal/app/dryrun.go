package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// DryRun reports whether --dry-run was given: write commands report what
// they would change and write nothing. Read-only commands ignore it.
func (rt *Runtime) DryRun() bool { return rt.Flags.DryRun }

// ChangeGrid is the table of a change report: RESOURCE, ACTION, DETAIL. The
// detail column falls back to the resource id.
func ChangeGrid(changes []platform.Change) output.Grid {
	g := output.Grid{Headers: []string{"RESOURCE", "ACTION", "DETAIL"}, Optional: []string{"DETAIL"}}
	for _, c := range changes {
		detail := c.Detail
		if detail == "" {
			detail = c.ID
		}
		g.Rows = append(g.Rows, []string{c.Resource, c.Action.Label(), detail})
	}
	return g
}

// RenderReport prints a change report: the table of ChangeGrid, or the
// report itself ({target, dry_run, changes[]}) in json and yaml. An empty
// report still prints its header, or "changes": []. The account of the
// target is filled in (Locate), and a heading on stderr says what was done
// and where, "created 1, unchanged 2 via cloudflare/default, account Acme",
// unless a status line of the command named the place already.
func (rt *Runtime) RenderReport(rep platform.Report) error {
	if rep.Changes == nil {
		rep.Changes = []platform.Change{}
	}
	rep.Target = rt.Locate(context.Background(), rep.Target)
	return rt.RenderReportAs(rep, rep)
}

// RenderReportAs is RenderReport for a command whose json is more than the
// report: shape is what json and yaml print, rep (its target located) gives
// the table and the heading.
func (rt *Runtime) RenderReportAs(rep platform.Report, shape any) error {
	return rt.RenderTitled(rt.ReportTitle(rep), shape, func() output.Grid { return ChangeGrid(rep.Changes) })
}

// ReportTitle is the heading of RenderReport; "" when a status line named the place already.
func (rt *Runtime) ReportTitle(rep platform.Report) string {
	via := rep.Target.Via()
	if via == "" || rt.saidPlace(rep.Target) {
		return ""
	}
	return changeCounts(rep) + " " + via
}

// changeCounts says what a report did: "created 1, unchanged 2", after
// "dry run: " for one that did nothing.
func changeCounts(rep platform.Report) string {
	var labels []string
	counts := map[string]int{}
	for _, c := range rep.Changes {
		l := c.Action.Label()
		if counts[l] == 0 {
			labels = append(labels, l)
		}
		counts[l]++
	}
	for i, l := range labels {
		labels[i] = fmt.Sprintf("%s %d", l, counts[l])
	}
	s := strings.Join(labels, ", ")
	if s == "" {
		s = "no change"
	}
	if rep.DryRun {
		s = "dry run: " + s
	}
	return s
}

// WouldWrite is the --dry-run gate of a write command that does not build a
// Plan (single-record writes, power actions). Without --dry-run it returns
// false and the command goes on to write. With --dry-run it prints the
// report of the changes in their dry-run form ("would create ...") and a
// note on stderr that names the place (Locate fills in the account), and
// returns true: the command must then return the error
// (nil) without writing anything and without asking for a confirmation.
// Call it after the read-only work that tells what would change, and
// before any confirmation.
func (rt *Runtime) WouldWrite(target platform.Target, changes ...platform.Change) (bool, error) {
	if !rt.Flags.DryRun {
		return false, nil
	}
	target = rt.Locate(context.Background(), target)
	// The place is named once: by a line before this one, in the line of a
	// single change, else in a line above the changes.
	via := rt.Via(target)
	switch {
	case len(changes) == 0:
		rt.Infof("dry run: nothing would change%s", via)
	case len(changes) > 1 && via != "":
		rt.Infof("dry run: %d changes%s:", len(changes), via)
		via = ""
	}
	rep := platform.Report{Target: target, DryRun: true, Changes: make([]platform.Change, 0, len(changes))}
	for _, c := range changes {
		c.Action = c.Action.DryRun()
		rep.Changes = append(rep.Changes, c)
		rt.Infof("dry run: %s %s%s%s", c.Action.Label(), c.Resource, detailNote(c), via)
	}
	return true, rt.RenderReport(rep)
}

func detailNote(c platform.Change) string {
	if c.Detail != "" {
		return " (" + c.Detail + ")"
	}
	if c.ID != "" {
		return " (" + c.ID + ")"
	}
	return ""
}

// RunPlan runs plan in the flow of the command (a dry run with --dry-run)
// and returns the report. The report is filled also when the plan fails, so
// that what was done before the failure can still be shown.
func (rt *Runtime) RunPlan(ctx context.Context, target platform.Target, plan *platform.Plan) (platform.Report, error) {
	changes, err := plan.Run(ctx, rt.Flags.DryRun)
	return platform.Report{Target: rt.Locate(ctx, target), DryRun: rt.Flags.DryRun, Changes: changes}, err
}

// Ensure runs plan and prints its report: the common tail of every ensure
// command. The report is printed when the plan failed too, before the
// error is returned. A failure (not in a dry run, not a usage error) is
// also sent to hooks.on_failure as the event "<event>.failed"; event names
// the command, dot-separated ("aws.rds.instance.ensure").
func (rt *Runtime) Ensure(ctx context.Context, event string, target platform.Target, plan *platform.Plan) error {
	rep, err := rt.RunPlan(ctx, target, plan)
	if rerr := rt.RenderReport(rep); rerr != nil && err == nil {
		err = rerr
	}
	rt.EnsureFailed(ctx, event, rep, err)
	return err
}

// EnsureFailed sends a failure of a command that runs a plan to
// hooks.on_failure, as Ensure does: the command calls it when it prints a
// report of its own shape. It does nothing without a failure, in a dry run
// and for a usage error.
func (rt *Runtime) EnsureFailed(ctx context.Context, event string, rep platform.Report, err error) {
	if err == nil || rep.DryRun || errors.Is(err, ErrUsage) {
		return
	}
	f := FailureAt(event+".failed", rep.Target, err)
	f.Changes = rep.Changes
	rt.NotifyFailure(ctx, f)
}

// WaitFlags are the --wait / --no-wait / --timeout flags of a command that
// starts an asynchronous change.
type WaitFlags struct {
	Wait    bool
	Timeout time.Duration
	noWait  bool
}

// DefaultWaitTimeout is the default --timeout of a wait.
const DefaultWaitTimeout = 10 * time.Minute

// AddWaitFlags registers --wait, --no-wait and --timeout on cmd. ensure and
// create commands wait by default (defaultWait true); every other command
// waits only with --wait. Both flags are accepted everywhere, so a script
// can pass either to any command that waits; the help shows the one that
// changes something: --no-wait where waiting is the default, --wait where
// it is not.
func AddWaitFlags(cmd *cobra.Command, w *WaitFlags, defaultWait bool, defaultTimeout time.Duration) {
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultWaitTimeout
	}
	cmd.Flags().BoolVar(&w.Wait, "wait", defaultWait, "wait until the change has completed")
	cmd.Flags().BoolVar(&w.noWait, "no-wait", false, "return once the change is requested, without waiting for it")
	hidden := "no-wait"
	if defaultWait {
		hidden = "wait"
	}
	_ = cmd.Flags().MarkHidden(hidden)
	cmd.Flags().DurationVar(&w.Timeout, "timeout", defaultTimeout, "upper bound of the wait, as a duration such as 90s or 10m")
}

// Resolve validates the flags and returns whether to wait and for how long.
func (w *WaitFlags) Resolve(cmd *cobra.Command) (bool, time.Duration, error) {
	if w.noWait && cmd.Flags().Changed("wait") && w.Wait {
		return false, 0, UsageErrf("--wait and --no-wait contradict each other")
	}
	if w.Timeout <= 0 {
		return false, 0, UsageErrf("--timeout must be a positive duration, got %s", w.Timeout)
	}
	return w.Wait && !w.noWait, w.Timeout, nil
}

// RecordResource names a DNS record in a change report: record/<fqdn>/<TYPE>.
func RecordResource(fqdn, typ string) string {
	return "record/" + platform.NormalizeDomain(fqdn) + "/" + strings.ToUpper(typ)
}

// NameserverChange is the change of a nameserver update at a registrar.
func NameserverChange(domain string, ns []string) platform.Change {
	return platform.Change{Resource: "domain/" + platform.NormalizeDomain(domain) + "/nameservers", Action: platform.Updated, Detail: strings.Join(ns, ",")}
}

// ResourceChange is the change of a write to one resource of a platform
// tree: kind/name with action and detail. A shortcut for the single-resource
// write commands' dry runs.
func ResourceChange(kind, name string, action platform.Action, detail string) platform.Change {
	return platform.Change{Resource: kind + "/" + name, Action: action, Detail: detail}
}
