package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// dbSkipStatus reports the statuses ensure does not act on: the instance
// is being created or deleted, or is broken. They count as failures.
func dbSkipStatus(status string) bool {
	return status == dbCreating || dbFatal(status) || status == ""
}

// dbSkipError is the failure of an instance ensure leaves alone.
type dbSkipError struct{ id, status string }

func (e *dbSkipError) Error() string {
	return fmt.Sprintf("RDS instance %s is %s: left alone", e.id, e.status)
}

// dbEnsure is the observed state of one instance of `rds instance ensure`.
type dbEnsure struct {
	ref string
	l   *locatedDB
	err error
}

func (e *dbEnsure) resource() string {
	if e.l != nil {
		return e.l.resource()
	}
	return "db-instance/" + e.ref
}

// ensureEnv is what the steps of ensure share.
type ensureEnv struct {
	rt      *app.Runtime
	running bool
	wait    bool
	timeout time.Duration
}

func (env ensureEnv) want() string {
	if env.running {
		return dbAvailable
	}
	return dbStopped
}

// waitStatus waits until the instance is in status want, or in one of
// also.
func (env ensureEnv) waitStatus(ctx context.Context, l *locatedDB, want string, interval time.Duration, also ...string) error {
	fatal := dbFatal
	if want == dbAvailable {
		fatal = func(s string) bool { return dbFatal(s) || s == dbStopped && !env.running }
	}
	done := func(db rdstypes.DBInstance) bool {
		st := awssdk.ToString(db.DBInstanceStatus)
		return st == want || slices.Contains(also, st)
	}
	db, err := l.c.waitDB(ctx, dbWait{region: l.region, id: l.id(), want: want, interval: interval, timeout: env.timeout,
		done: done, goneFails: true, fatal: fatal})
	if awssdk.ToString(db.DBInstanceIdentifier) != "" {
		l.db = db
		l.store(ctx, env.rt)
	}
	return err
}

// power sends the start or stop of the target state and, with --wait,
// waits for it.
func (env ensureEnv) power(ctx context.Context, l *locatedDB, was string) (platform.Change, error) {
	var got string
	var err error
	if env.running {
		got, err = l.c.startDB(ctx, l.region, l.id())
	} else {
		got, err = l.c.stopDB(ctx, l.region, l.id())
	}
	if err != nil {
		return platform.Change{}, err
	}
	l.db.DBInstanceStatus = awssdk.String(got)
	l.store(ctx, env.rt)
	ch := platform.Change{Action: platform.Updated, Detail: got + " (was " + was + ")"}
	if env.wait {
		if err := env.waitStatus(ctx, l, env.want(), dbPowerPoll); err != nil {
			return ch, err
		}
		ch.Detail = env.want() + " (was " + was + ")"
	}
	return ch, nil
}

// step plans one instance: the table of the design, for stopped and the
// mirror image for running.
func (env ensureEnv) step(e *dbEnsure) platform.Step {
	s := platform.Step{Resource: e.resource()}
	if e.err != nil {
		err := e.err
		s.Check = func(context.Context) (platform.Change, bool, error) { return platform.Change{}, false, err }
		return s
	}
	l := e.l
	s.ID = l.id()
	st := l.status()
	want, going, opposite, opposing := dbStopped, dbStopping, dbAvailable, dbStarting
	verb := "stop"
	if env.running {
		want, going, opposite, opposing = dbAvailable, dbStarting, dbStopped, dbStopping
		verb = "start"
	}
	switch {
	case l.aurora() != nil:
		err := l.aurora()
		s.Check = func(context.Context) (platform.Change, bool, error) { return platform.Change{}, false, err }
	case st == want:
		s.Action, s.Desc = platform.Unchanged, "already "+st
	case st == going:
		s.Check = func(ctx context.Context) (platform.Change, bool, error) {
			ch := platform.Change{Action: platform.Unchanged, Detail: "already " + going}
			if env.wait && !env.rt.DryRun() {
				if err := env.waitStatus(ctx, l, want, dbPowerPoll); err != nil {
					return ch, false, err
				}
				ch.Detail += "; now " + want
			}
			return ch, true, nil
		}
	case st == opposite:
		s.Action, s.Desc = platform.Updated, verb+" (was "+st+")"
		s.Apply = func(ctx context.Context) (platform.Change, error) { return env.power(ctx, l, st) }
	case dbSkipStatus(st):
		err := &dbSkipError{id: l.id(), status: st}
		e.err = err
		s.Check = func(context.Context) (platform.Change, bool, error) { return platform.Change{}, false, err }
	case env.running && st != opposing:
		// A transitional status of a running instance (modifying,
		// backing-up, ...): it is running; wait until it settles.
		s.Check = func(ctx context.Context) (platform.Change, bool, error) {
			ch := platform.Change{Action: platform.Unchanged, Detail: st + " (running)"}
			if env.wait && !env.rt.DryRun() {
				if err := env.waitStatus(ctx, l, dbAvailable, dbSettlePoll); err != nil {
					return ch, false, err
				}
				ch.Detail = "available (was " + st + ")"
			}
			return ch, true, nil
		}
	default:
		// Starting, modifying, backing-up, ... on the way to stopped, or
		// stopping on the way to running: wait until the instance settles
		// in the status the action needs, then act. This is how an
		// instance AWS started again after 7 days (starting for a few
		// minutes) is stopped on the same run.
		settle := opposite
		s.Action, s.Desc = platform.Updated, fmt.Sprintf("wait for %s, then %s (now %s)", settle, verb, st)
		s.Apply = func(ctx context.Context) (platform.Change, error) {
			env.rt.Infof("RDS instance %s is %s; waiting until it is %s...", l.id(), st, settle)
			// Someone else may bring the instance to the target state
			// meanwhile (a stop sent by hand): that is success too.
			if err := env.waitStatus(ctx, l, settle, dbSettlePoll, want); err != nil {
				return platform.Change{}, err
			}
			if l.status() == want {
				return platform.Change{Action: platform.Unchanged, Detail: want + " (was " + st + ")"}, nil
			}
			return env.power(ctx, l, st)
		}
	}
	return s
}

func rdsEnsureCmd(rt *app.Runtime) *cobra.Command {
	var state, region string
	var continueOnError bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "ensure <id|endpoint-dns>... --state <state>",
		Short: "Keep RDS instances stopped, or running",
		Long: help(docRDS,
			`Bring RDS instances to a state, stopped or running. An instance that is
there already is left alone, so you can run the command as often as you
like.`,
			`AWS starts a stopped instance again after 7 days. To keep instances
stopped, run this command every day, from cron.`,
			`An instance that is busy (starting, modifying, backing up) is waited
for, then stopped or started. One that is being created or deleted, or
has failed, is skipped and counts as a failure.`,
			`On a terminal:
  A missing --state and missing instances are chosen from lists.

In scripts:
  --state and an instance are required (exit code 2 without them).`,
			`Exit codes:
  0  every instance is as asked
  4  every failure is an instance that does not exist
  1  any other failure`,
			`After a failure the other instances are still handled, unless you pass
--continue-on-error=false.`),
		Example: `  # stop two instances, if they run
  polyctl aws rds instance ensure db-test-01 db-test-02 --state stopped

  # from cron, every day at 03:00
  0 3 * * * polyctl aws rds instance ensure db-test-01 --state stopped

  # show what would change, as JSON
  polyctl aws rds instance ensure db-test-01 --state stopped --dry-run -o json`,
		Args: app.MinArgsOrInteractive(rt, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if strings.TrimSpace(state) == "" && rt.Interactive() {
				// The interactive flow: the state, then the instances.
				var err error
				if state, err = chooseOne(rt, "State to bring the instances to", "--state", []string{"stopped", "running"}, "stopped"); err != nil {
					return err
				}
			}
			if len(args) == 0 {
				ids, err := rt.PickResources(ctx, app.ResourcePick{Platform: platform.AWS, Kind: platform.ResDBInstance,
					Title: "RDS instances to bring to " + state, Arg: "<id|endpoint-dns>...", What: "AWS RDS instance (Aurora instances are managed by their cluster)",
					Filter: func(r inventory.Resource) bool {
						var d dbInstance
						return r.Decode(&d) == nil && d.ID != "" && (region == "" || d.Region == region) && !strings.HasPrefix(d.Engine, "aurora") && !dbSkipStatus(d.Status)
					},
					Label: func(r inventory.Resource) string {
						var d dbInstance
						_ = r.Decode(&d)
						return dbOptionLabel(rowAt(ctx, rt, r.Profile, d.Account, d.Region), d)
					},
					Value: func(r inventory.Resource) string {
						var d dbInstance
						_ = r.Decode(&d)
						return d.ID
					}})
				if err != nil {
					return err
				}
				args = ids
			}
			var running bool
			switch strings.ToLower(strings.TrimSpace(state)) {
			case "stopped":
			case "running", dbAvailable:
				running = true
			case "":
				return app.UsageErrf("ensure needs --state stopped or --state running")
			default:
				return app.UsageErrf("--state %q: expected stopped or running", state)
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			env := ensureEnv{rt: rt, running: running, wait: wait, timeout: timeout}
			// Observe every instance first (read-only), then run the plan.
			var observed []*dbEnsure
			seen := map[string]bool{}
			for _, ref := range args {
				e := &dbEnsure{ref: strings.TrimSpace(ref)}
				e.l, e.err = resolveDB(ctx, rt, ref, region)
				if e.err != nil && (errors.Is(e.err, app.ErrUsage) || errors.Is(e.err, app.ErrOffline) || errors.Is(e.err, context.Canceled)) {
					return e.err
				}
				if e.l != nil {
					key := e.l.profile + "|" + dbKey(e.l.c.ownerAccount(ctx), e.l.region, e.l.id())
					if seen[key] {
						continue
					}
					seen[key] = true
					e.l.store(ctx, rt)
				}
				observed = append(observed, e)
			}
			plan := &platform.Plan{ContinueOnError: continueOnError}
			for _, e := range observed {
				plan.Add(env.step(e))
			}
			target := ensureTarget(observed)
			rep, err := rt.RunPlan(ctx, target, plan)
			// A skipped instance is reported as skipped, with its status.
			var failed []string
			allMissing := true
			for i, c := range rep.Changes {
				if c.Action != platform.Failed {
					continue
				}
				name := strings.TrimPrefix(c.Resource, "db-instance/")
				failed = append(failed, name)
				for _, e := range observed {
					var skipErr *dbSkipError
					if e.resource() == c.Resource && errors.As(e.err, &skipErr) {
						rep.Changes[i].Action, rep.Changes[i].Detail = platform.Skipped, skipErr.status
					}
				}
				if !isMissing(observed, c.Resource) {
					allMissing = false
				}
			}
			if rerr := rt.RenderReport(rep); rerr != nil && err == nil {
				err = rerr
			}
			if err == nil {
				return nil
			}
			if errors.Is(err, context.Canceled) {
				return err
			}
			summary := fmt.Sprintf("%s failed: %s", output.Count(len(failed), "instance", "instances"), strings.Join(failed, ", "))
			var final error
			switch {
			case len(failed) == 0:
				final = err
			case allMissing:
				final = fmt.Errorf("%w: %s", platform.ErrNotFound, summary)
			default:
				final = fmt.Errorf("%s (first error: %s)", summary, firstErrText(err))
			}
			rt.EnsureFailed(ctx, "aws.rds.instance.ensure", rep, final)
			return final
		},
	}
	cmd.Flags().StringVar(&state, "state", "", "state to bring the instances to: stopped|running")
	cmd.Flags().BoolVar(&continueOnError, "continue-on-error", true, "go on with the other instances after a failure")
	cmd.Flags().StringVar(&region, "region", "", "look for the instances in this region only, in the account of the profile")
	app.AddWaitFlags(cmd, &wf, true, rdsEnsureTimeout)
	return cmd
}

// isMissing reports whether the instance of resource failed as not found.
func isMissing(observed []*dbEnsure, resource string) bool {
	for _, e := range observed {
		if e.resource() == resource && errors.Is(e.err, platform.ErrNotFound) {
			return true
		}
	}
	return false
}

func firstErrText(err error) string {
	var pe *platform.PartialError
	if errors.As(err, &pe) && pe.First != nil {
		return pe.First.Error()
	}
	return err.Error()
}

// ensureTarget is the target of the report: the login, account and region
// of the instances when they share them.
func ensureTarget(observed []*dbEnsure) platform.Target {
	t := platform.Target{Platform: platform.AWS}
	first := true
	for _, e := range observed {
		if e.l == nil {
			continue
		}
		at := e.l.target()
		if first {
			t, first = at, false
			continue
		}
		if t.Profile != at.Profile {
			t.Profile = ""
		}
		if t.Account != at.Account {
			t.Account, t.AccountName, t.ShowID = "", "", false
		}
		if t.Region != e.l.region {
			t.Region = ""
		}
	}
	return t
}
