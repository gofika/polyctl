package gcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// Stopping and starting a Cloud SQL instance: its activation policy. The
// state the API gives stays RUNNABLE either way.

// sqlPower is one of the two commands.
type sqlPower struct {
	verb, event string
	// policy is the activation policy it sets, done what it makes of the
	// instance.
	policy, done string
	short        string
	long         []string
	example      string
}

func sqlInstanceStopCmd(rt *app.Runtime) *cobra.Command {
	return sqlPowerCmd(rt, sqlPower{verb: "stop", event: "gcp.sql.instance.stop", policy: sqlStopped, done: "stopped",
		short: "Stop a Cloud SQL instance and keep its data",
		long: []string{`Stop a Cloud SQL instance: its connections are closed and nothing can
connect until "sql instance start". The data, the addresses, the settings
and the backups stay. An instance that is stopped already is reported
unchanged.`,
			`While it is stopped, Google Cloud charges for the disk, the backups and
the addresses, not for the CPUs and the memory.`,
			`Most settings can be changed only while the instance runs. Before you
stop one that you will delete later, say with "sql instance update" what
is kept of its backups. Deletion protection can stay on until the day
you delete it.`,
			`A read replica cannot be stopped.`},
		example: `  polyctl gcp sql instance stop db-1

  # in a script: without the question
  polyctl gcp sql instance stop db-1 --yes`})
}

func sqlInstanceStartCmd(rt *app.Runtime) *cobra.Command {
	return sqlPowerCmd(rt, sqlPower{verb: "start", event: "gcp.sql.instance.start", policy: sqlRunning, done: "started",
		short: "Start a stopped Cloud SQL instance",
		long: []string{`Start a Cloud SQL instance that was stopped. It keeps its addresses, and
Google Cloud charges for its CPUs and its memory again. An instance that
runs already is reported unchanged.`},
		example: `  polyctl gcp sql instance start db-1

  # in a script: without the question
  polyctl gcp sql instance start db-1 --yes`})
}

func sqlPowerCmd(rt *app.Runtime, p sqlPower) *cobra.Command {
	var wf app.WaitFlags
	stop := p.policy == sqlStopped
	cmd := &cobra.Command{
		Use:     p.verb + " <instance>",
		Short:   p.short,
		Long:    help(docSQLPower, append(p.long, sqlArgHelp, confirmHelp("  You confirm it."))...),
		Example: p.example,
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			what := "stopped Cloud SQL instance"
			if stop {
				what = "running Cloud SQL instance that can be stopped"
			}
			l, err := sqlArg(ctx, rt, args, what, func(in *sqladmin.DatabaseInstance) bool {
				v := sqlInstanceFromAPI(in)
				return v.Stopped != stop && !v.Replica
			})
			if err != nil {
				return err
			}
			name, v := l.name(), l.view()
			var plan platform.Plan
			if v.Stopped == stop {
				plan.Add(platform.Step{Resource: l.resource(), Action: platform.Unchanged, ID: name, Desc: p.done})
				return rt.Ensure(ctx, p.event, l.target(), &plan)
			}
			if stop && v.Replica {
				return fmt.Errorf("Cloud SQL instance %s is a read replica of %s: Cloud SQL stops primaries only", l.label(), orNone(v.Primary))
			}
			plan.Add(platform.Step{Resource: l.resource(), Action: platform.Updated, ID: name, Desc: p.done, Apply: func(ctx context.Context) (platform.Change, error) {
				return l.c.patchSQLInstance(ctx, name, &sqladmin.Settings{ActivationPolicy: p.policy}, wait, timeout)
			}})
			if stop {
				rt.Infof("Cloud SQL instance %s: %s, %s, %dGB, private ip %s", l.label(), v.DatabaseVersion, v.Tier, v.DiskSizeGB, orNone(strings.Join(v.PrivateIPs, ", ")))
				if v.Backup.onDelete() == "delete" {
					rt.Infof("note: a stop deletes nothing. Should the instance be deleted later, its backups go with it: to keep them then, run `polyctl gcp sql instance update %s --keep-backups-on-delete` before the stop, as most settings change only while it runs", l.ref())
				}
			}
			if err := askAndEnsure(ctx, rt, p.event, l.target(), &plan, fmt.Sprintf("%s Cloud SQL instance %s?", upperFirst(p.verb), l.label()),
				fmt.Sprintf("Cloud SQL instance %s was not %s", name, p.done)); err != nil || rt.DryRun() {
				return err
			}
			if !wait {
				rt.Infof("the %s of Cloud SQL instance %s is requested; `polyctl gcp sql instance get %s` shows its state", p.verb, name, l.ref())
			}
			return nil
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}
