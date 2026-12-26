package gcp

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The writes of the Cloud SQL commands. Every one is an operation of the
// project, which polyctl waits for.

const (
	sqlOpDone         = "DONE"
	sqlEnterprisePlus = "ENTERPRISE_PLUS"
	// sqlWaitTimeout bounds the wait for a change of settings (a restart
	// takes a few minutes) and for a backup.
	sqlWaitTimeout = 30 * time.Minute
)

// sqlOpErr is the failure of a finished Cloud SQL operation, nil when it
// succeeded.
func sqlOpErr(op *sqladmin.Operation) error {
	if op == nil || op.Error == nil || len(op.Error.Errors) == 0 {
		return nil
	}
	var parts []string
	for _, e := range op.Error.Errors {
		if e != nil {
			parts = append(parts, strings.TrimSpace(e.Code+" "+e.Message))
		}
	}
	return fmt.Errorf("operation %s of Cloud SQL failed: %s", op.Name, strings.Join(parts, "; "))
}

// waitSQLOp waits until an operation of the project is done and returns it
// as it ended; an operation that failed is an error.
func (c *client) waitSQLOp(ctx context.Context, op *sqladmin.Operation, resource, want string, timeout time.Duration) (*sqladmin.Operation, error) {
	last := op
	err := platform.WaitUntil(ctx, platform.WaitOptions{
		Resource: resource, Want: want, Timeout: timeout, Interval: instancePollInterval, Clock: instanceClock,
	}, func(ctx context.Context) (platform.WaitState, string, error) {
		if last.Status != sqlOpDone {
			call := c.sql.Operations.Get(c.project, op.Name)
			c.asProject(call)
			cur, err := call.Context(ctx).Do()
			if err != nil {
				return platform.KeepWaiting, "", c.sqlErr(err)
			}
			last = cur
		}
		if last.Status != sqlOpDone {
			return platform.KeepWaiting, last.Status, nil
		}
		if err := sqlOpErr(last); err != nil {
			return platform.KeepWaiting, last.Status, err
		}
		return platform.WaitDone, last.Status, nil
	})
	return last, err
}

// patchSQLInstance changes the settings of an instance: what settings holds
// and nothing else. With wait it waits until the change is applied.
func (c *client) patchSQLInstance(ctx context.Context, name string, settings *sqladmin.Settings, wait bool, timeout time.Duration) error {
	call := c.sql.Instances.Patch(c.project, name, &sqladmin.DatabaseInstance{Settings: settings})
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return c.sqlErr(err)
	}
	if !wait {
		return nil
	}
	_, err = c.waitSQLOp(ctx, op, "sql-instance/"+name, "updated", timeout)
	return err
}

// takeSQLBackup takes an on-demand backup of an instance. It returns the
// backup run when Cloud SQL names it (nil otherwise): with wait as it
// ended, a FAILED one being an error.
func (c *client) takeSQLBackup(ctx context.Context, instance, description string, wait bool, timeout time.Duration) (*sqladmin.BackupRun, error) {
	call := c.sql.BackupRuns.Insert(c.project, instance, &sqladmin.BackupRun{Description: description})
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return nil, c.sqlErr(err)
	}
	if wait {
		if op, err = c.waitSQLOp(ctx, op, "sql-backup/"+instance, "taken", timeout); err != nil {
			return nil, err
		}
	}
	var run *sqladmin.BackupRun
	if op.BackupContext != nil && op.BackupContext.BackupId != 0 {
		get := c.sql.BackupRuns.Get(c.project, instance, op.BackupContext.BackupId)
		c.asProject(get)
		if run, err = get.Context(ctx).Do(); err != nil {
			// The backup was requested; its run only cannot be read.
			return &sqladmin.BackupRun{Id: op.BackupContext.BackupId, Instance: instance}, nil
		}
	} else if run = c.sqlBackupSince(ctx, instance, description, op.InsertTime); run == nil {
		return nil, nil
	}
	if wait && run.Status == sqlBackupFailed {
		return run, fmt.Errorf("backup %d of Cloud SQL instance %s ended FAILED: %s", run.Id, instance, sqlBackupFromRun(run).Error)
	}
	return run, nil
}

// sqlBackupSince finds the on-demand backup of an instance requested at
// since (the time of its operation) with that description, for an operation
// that does not name its backup. nil when there is none, and when there are
// several: someone else took one too, and nothing says which is which.
func (c *client) sqlBackupSince(ctx context.Context, instance, description, since string) *sqladmin.BackupRun {
	at := parseAPITime(since)
	if at.IsZero() {
		return nil
	}
	runs, err := c.listSQLBackupRuns(ctx, instance)
	if err != nil {
		return nil
	}
	var found *sqladmin.BackupRun
	for _, r := range runs {
		t := parseAPITime(r.EnqueuedTime)
		if t.IsZero() {
			t = parseAPITime(r.StartTime)
		}
		if r.Type != sqlBackupOnDemand || r.Description != description || t.Before(at.Add(-time.Minute)) {
			continue
		}
		if found != nil {
			return nil
		}
		found = r
	}
	return found
}

// ------------------------------------------------------------ update

// The flags of sql instance update that change a setting.
const (
	sqlOptBackup   = "backup"
	sqlOptStart    = "backup-start-time"
	sqlOptRetained = "retained-backups"
	sqlOptPITR     = "point-in-time-recovery"
	sqlOptLogDays  = "log-retention-days"
	sqlOptProtect  = "deletion-protection"
)

// sqlOptions are the option flags of sql instance update, in the order
// they are reported.
var sqlOptions = []string{sqlOptBackup, sqlOptStart, sqlOptRetained, sqlOptPITR, sqlOptLogDays, sqlOptProtect}

// sqlProtection is what sql instance update changes of an instance.
type sqlProtection struct {
	backup   bool
	start    string
	retained int64
	pitr     bool
	logDays  int64
	protect  bool
}

func sqlProtectionOf(v sqlInstanceView) sqlProtection {
	b := v.Backup
	return sqlProtection{backup: b.Enabled, start: b.StartTime, retained: b.RetainedBackups, pitr: b.PointInTimeRecovery, logDays: b.LogRetentionDays,
		protect: v.DeletionProtection}
}

// value writes one setting for a report: "on", "18:00 UTC", "7".
func (p sqlProtection) value(opt string) string {
	num := func(n int64) string {
		if n == 0 {
			return "the default"
		}
		return strconv.FormatInt(n, 10)
	}
	switch opt {
	case sqlOptBackup:
		return switchWord(p.backup)
	case sqlOptStart:
		if p.start == "" {
			return "the default"
		}
		return p.start + " UTC"
	case sqlOptRetained:
		return num(p.retained)
	case sqlOptPITR:
		return switchWord(p.pitr)
	case sqlOptLogDays:
		return num(p.logDays)
	}
	return switchWord(p.protect)
}

// differs reports whether the setting of opt differs between p and q.
func (p sqlProtection) differs(q sqlProtection, opt string) bool { return p.value(opt) != q.value(opt) }

// sqlOptionTitle names the setting of an option flag in sentences.
var sqlOptionTitle = map[string]string{
	sqlOptBackup: "automated backups", sqlOptStart: "start of the daily backup", sqlOptRetained: "automated backups kept",
	sqlOptPITR: "point-in-time recovery", sqlOptLogDays: "days of logs kept", sqlOptProtect: "deletion protection",
}

// sqlUpdateOptions are the flags of sql instance update; set holds the
// options given, by flag name.
type sqlUpdateOptions struct {
	backup, pitr, protect bool
	start                 string
	retained, logDays     int
	set                   map[string]bool
}

var sqlStartTimeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// check validates the values of the flags, and refuses the ones that
// contradict each other.
func (o *sqlUpdateOptions) check() error {
	if o.set[sqlOptStart] && !sqlStartTimeRE.MatchString(o.start) {
		return app.UsageErrf("--backup-start-time %q is not a time of day: write it as HH:MM in UTC, such as 18:00", o.start)
	}
	if o.set[sqlOptRetained] && (o.retained < 1 || o.retained > 365) {
		return app.UsageErrf("--retained-backups must be 1 to 365, got %d", o.retained)
	}
	if o.set[sqlOptLogDays] && (o.logDays < 1 || o.logDays > 35) {
		return app.UsageErrf("--log-retention-days must be 1 to 7 (1 to 35 on the Enterprise Plus edition), got %d", o.logDays)
	}
	if o.set[sqlOptBackup] && !o.backup {
		for _, opt := range []string{sqlOptStart, sqlOptRetained} {
			if o.set[opt] {
				return app.UsageErrf("--%s sets the automated backups, which --backup=false switches off", opt)
			}
		}
		if o.set[sqlOptPITR] && o.pitr {
			return app.UsageErrf("--point-in-time-recovery needs the automated backups, which --backup=false switches off")
		}
	}
	if o.set[sqlOptPITR] && !o.pitr && o.set[sqlOptLogDays] {
		return app.UsageErrf("--log-retention-days sets the logs of point-in-time recovery, which --point-in-time-recovery=false switches off")
	}
	return nil
}

// apply gives the settings of the instance after the update: from with
// the options of o. notes are what it changes that no flag named.
func (o *sqlUpdateOptions) apply(l *locatedSQL, from sqlProtection) (to sqlProtection, notes []string, err error) {
	to = from
	name := l.name()
	if o.set[sqlOptBackup] {
		to.backup = o.backup
	}
	if o.set[sqlOptStart] {
		to.start = o.start
	}
	if o.set[sqlOptRetained] {
		to.retained = int64(o.retained)
	}
	if o.set[sqlOptPITR] {
		to.pitr = o.pitr
	}
	if o.set[sqlOptLogDays] {
		to.logDays = int64(o.logDays)
	}
	if o.set[sqlOptProtect] {
		to.protect = o.protect
	}
	if !to.backup {
		for _, opt := range []string{sqlOptStart, sqlOptRetained} {
			if o.set[opt] {
				return to, nil, app.UsageErrf("--%s sets the automated backups, which Cloud SQL instance %s has off: pass --backup too", opt, name)
			}
		}
		if to.pitr {
			if o.set[sqlOptPITR] {
				return to, nil, app.UsageErrf("--point-in-time-recovery needs the automated backups, which Cloud SQL instance %s has off: pass --backup too", name)
			}
			// It recovers from a backup and the logs written since.
			to.pitr = false
			notes = append(notes, fmt.Sprintf("point-in-time recovery of Cloud SQL instance %s goes off with the automated backups: it recovers from a backup and the logs since", name))
		}
	}
	if o.set[sqlOptLogDays] && !to.pitr {
		return to, nil, app.UsageErrf("--log-retention-days sets the logs of point-in-time recovery, which Cloud SQL instance %s has off: pass --point-in-time-recovery too", name)
	}
	plus := l.inst.Settings != nil && l.inst.Settings.Edition == sqlEnterprisePlus
	if o.set[sqlOptLogDays] && !plus && to.logDays > 7 {
		return to, nil, app.UsageErrf("--log-retention-days must be 1 to 7 for Cloud SQL instance %s: more needs the Enterprise Plus edition", name)
	}
	// Point-in-time recovery needs a backup older than its oldest log.
	if to.pitr && to.retained > 0 && to.logDays > 0 && (o.set[sqlOptRetained] || o.set[sqlOptLogDays] || o.set[sqlOptPITR]) {
		switch {
		case plus && to.retained <= to.logDays:
			return to, nil, app.UsageErrf("Cloud SQL instance %s would keep %d backups and %d days of logs: point-in-time recovery needs more backups than days of logs on the Enterprise Plus edition",
				name, to.retained, to.logDays)
		case !plus && to.retained < to.logDays:
			return to, nil, app.UsageErrf("Cloud SQL instance %s would keep %d backups and %d days of logs: point-in-time recovery needs at least as many backups as days of logs",
				name, to.retained, to.logDays)
		}
	}
	return to, notes, nil
}

// ask chooses the setting to change, and its value, on a terminal.
func (o *sqlUpdateOptions) ask(rt *app.Runtime, l *locatedSQL, cur sqlProtection) error {
	const restarts = " (a change restarts the instance)"
	var opts []prompt.Option
	for _, opt := range sqlOptions {
		label := sqlOptionTitle[opt] + ": " + cur.value(opt)
		label = strings.ToUpper(label[:1]) + label[1:]
		if opt == sqlOptPITR {
			label += restarts
		}
		opts = append(opts, prompt.Option{Label: label, Value: opt})
	}
	opt, err := rt.Choose(app.Choice{Title: "What to change on " + l.name(), Arg: "an option flag", Options: opts})
	if err != nil {
		return err
	}
	o.set[opt] = true
	title := strings.ToUpper(sqlOptionTitle[opt][:1]) + sqlOptionTitle[opt][1:] + " of " + l.name()
	number := func(arg string, into *int, max int) error {
		v, err := rt.AskInput(arg, title, "", func(s string) error {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err != nil || n < 1 || n > max {
				return fmt.Errorf("a number from 1 to %d", max)
			}
			return nil
		})
		if err != nil {
			return err
		}
		*into, _ = strconv.Atoi(strings.TrimSpace(v))
		return nil
	}
	onOff := func(cur bool, into *bool) error {
		v, err := rt.PickOnOff(title, &cur)
		if err != nil {
			return err
		}
		*into = v == "on"
		return nil
	}
	switch opt {
	case sqlOptBackup:
		return onOff(cur.backup, &o.backup)
	case sqlOptPITR:
		return onOff(cur.pitr, &o.pitr)
	case sqlOptProtect:
		return onOff(cur.protect, &o.protect)
	case sqlOptRetained:
		return number("--retained-backups", &o.retained, 365)
	case sqlOptLogDays:
		return number("--log-retention-days", &o.logDays, 35)
	}
	v, err := rt.AskInput("--backup-start-time", title+", HH:MM in UTC", cur.start, func(s string) error {
		if !sqlStartTimeRE.MatchString(strings.TrimSpace(s)) {
			return fmt.Errorf("a time of day as HH:MM, such as 18:00")
		}
		return nil
	})
	if err != nil {
		return err
	}
	o.start = strings.TrimSpace(v)
	return nil
}

// sqlSettingsPatch is the patch that brings the settings from from to to:
// only what differs. MySQL recovers to a point in time from its binary
// log; the other engines name the setting.
func sqlSettingsPatch(databaseVersion string, from, to sqlProtection) *sqladmin.Settings {
	s := &sqladmin.Settings{}
	bc := &sqladmin.BackupConfiguration{}
	if from.differs(to, sqlOptBackup) {
		bc.Enabled = to.backup
		bc.ForceSendFields = append(bc.ForceSendFields, "Enabled")
	}
	if from.differs(to, sqlOptStart) {
		bc.StartTime = to.start
	}
	if from.differs(to, sqlOptRetained) {
		bc.BackupRetentionSettings = &sqladmin.BackupRetentionSettings{RetainedBackups: to.retained, RetentionUnit: "COUNT"}
	}
	if from.differs(to, sqlOptPITR) {
		if strings.HasPrefix(databaseVersion, "MYSQL") {
			bc.BinaryLogEnabled = to.pitr
			bc.ForceSendFields = append(bc.ForceSendFields, "BinaryLogEnabled")
		} else {
			bc.PointInTimeRecoveryEnabled = to.pitr
			bc.ForceSendFields = append(bc.ForceSendFields, "PointInTimeRecoveryEnabled")
		}
	}
	if from.differs(to, sqlOptLogDays) {
		bc.TransactionLogRetentionDays = to.logDays
	}
	if len(bc.ForceSendFields) > 0 || bc.StartTime != "" || bc.BackupRetentionSettings != nil || bc.TransactionLogRetentionDays != 0 {
		s.BackupConfiguration = bc
	}
	if from.differs(to, sqlOptProtect) {
		s.DeletionProtectionEnabled = to.protect
		s.ForceSendFields = append(s.ForceSendFields, "DeletionProtectionEnabled")
	}
	return s
}

func sqlInstanceUpdateCmd(rt *app.Runtime) *cobra.Command {
	o := &sqlUpdateOptions{}
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "update <instance>",
		Short: "Change the backups and the deletion protection of a Cloud SQL instance",
		Long: help(docSQLUpdate,
			`Change how a Cloud SQL instance is protected: the daily automated
backup, point-in-time recovery and deletion protection. Only what the
flags name changes.`,
			`A restart:
  Switching point-in-time recovery on or off, or the automated backups
  off, restarts the instance: its connections are closed. Switching
  point-in-time recovery off also deletes the logs kept so far.`,
			`What belongs together:
  - Point-in-time recovery needs the automated backups: it goes off
    with them.
  - It needs at least as many backups kept as days of logs (more, on
    Enterprise Plus).`,
			sqlArgHelp,
			`On a terminal:
  Without a flag, you choose the setting, then its value. You confirm
  the change.`,
			`In scripts:
  A flag that changes a setting is required (exit code 2), and --yes.`),
		Example: `  # back up every day from 18:00 UTC and keep 14 backups
  polyctl gcp sql instance update db-1 --backup --backup-start-time 18:00 \
    --retained-backups 14

  # recover to any moment of the logs; this restarts the instance
  polyctl gcp sql instance update db-1 --point-in-time-recovery --yes

  polyctl gcp sql instance update db-1 --deletion-protection --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			o.set = map[string]bool{}
			for _, n := range sqlOptions {
				if cmd.Flags().Changed(n) {
					o.set[n] = true
				}
			}
			if len(o.set) == 0 && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --backup, --backup-start-time, --retained-backups, --point-in-time-recovery, --log-retention-days or --deletion-protection (=false switches one off)")
			}
			if err := o.check(); err != nil {
				return err
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			from := sqlProtectionOf(l.view())
			if len(o.set) == 0 {
				if err := o.ask(rt, l, from); err != nil {
					return err
				}
				if err := o.check(); err != nil {
					return err
				}
			}
			to, notes, err := o.apply(l, from)
			if err != nil {
				return err
			}
			return runSQLUpdate(ctx, rt, l, o, from, to, notes, wait, timeout)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.backup, sqlOptBackup, false, "back the instance up every day; --backup=false switches the automated backups off")
	f.StringVar(&o.start, sqlOptStart, "", "start of the 4-hour window the daily backup begins in, in UTC, such as 18:00")
	f.IntVar(&o.retained, sqlOptRetained, 0, "how many automated backups to keep, 1 to 365")
	f.BoolVar(&o.pitr, sqlOptPITR, false, "recover to any moment of the logs kept; a change restarts the instance")
	f.IntVar(&o.logDays, sqlOptLogDays, 0, "days of logs kept for point-in-time recovery, 1 to 7 (35 on Enterprise Plus)")
	f.BoolVar(&o.protect, sqlOptProtect, false, "refuse to delete the instance; --deletion-protection=false switches it off")
	app.FlagValue(f, sqlOptStart, "HH:MM")
	app.FlagValue(f, sqlOptRetained, "count")
	app.FlagValue(f, sqlOptLogDays, "days")
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// runSQLUpdate reports what changes between from and to, confirms and
// applies it.
func runSQLUpdate(ctx context.Context, rt *app.Runtime, l *locatedSQL, o *sqlUpdateOptions, from, to sqlProtection, notes []string, wait bool, timeout time.Duration) error {
	name := l.name()
	var plan platform.Plan
	var changed []string
	for _, opt := range sqlOptions {
		res := l.resource() + "/" + opt
		switch {
		case from.differs(to, opt):
			changed = append(changed, fmt.Sprintf("%s %s -> %s", sqlOptionTitle[opt], from.value(opt), to.value(opt)))
			plan.Add(platform.Step{Resource: res, Action: platform.Updated, Desc: from.value(opt) + " -> " + to.value(opt)})
		case o.set[opt]:
			plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, Desc: from.value(opt)})
		}
	}
	if len(changed) == 0 {
		return rt.Ensure(ctx, "gcp.sql.instance.update", l.target(), &plan)
	}
	// One request changes them all: the first step that changes sends it.
	patch := sqlSettingsPatch(l.inst.DatabaseVersion, from, to)
	sent := false
	for i := range plan.Steps {
		if plan.Steps[i].Action != platform.Updated {
			continue
		}
		plan.Steps[i].Apply = func(ctx context.Context) (platform.Change, error) {
			if sent {
				return platform.Change{}, nil
			}
			sent = true
			return platform.Change{}, l.c.patchSQLInstance(ctx, name, patch, wait, timeout)
		}
	}
	restart := from.pitr != to.pitr || from.backup && !to.backup
	for _, n := range notes {
		rt.Infof("note: %s", n)
	}
	if restart {
		rt.Infof("warning: this restarts Cloud SQL instance %s: its connections are closed and must be opened again", name)
	}
	if from.pitr && !to.pitr {
		rt.Infof("warning: the logs kept so far are deleted: Cloud SQL instance %s cannot be restored to an earlier moment any more, only from its backups", name)
	}
	if !rt.DryRun() {
		question := fmt.Sprintf("Change Cloud SQL instance %s (%s)?", l.label(), strings.Join(changed, "; "))
		if restart {
			question = fmt.Sprintf("Restart Cloud SQL instance %s to change it (%s)?", l.label(), strings.Join(changed, "; "))
		}
		ok, err := rt.Confirm(ctx, question, false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("Cloud SQL instance %s was not changed", name)
		}
	}
	if err := rt.Ensure(ctx, "gcp.sql.instance.update", l.target(), &plan); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the change of Cloud SQL instance %s is requested; `polyctl gcp sql instance get %s` shows it once applied", name, name)
	}
	return nil
}

// ------------------------------------------------------------ backup

func sqlBackupCreateCmd(rt *app.Runtime) *cobra.Command {
	var description string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <instance>",
		Short: "Take a backup of a Cloud SQL instance now",
		Long: help(docSQLBackups,
			`Take an on-demand backup of a Cloud SQL instance now, before a release
that changes the schema for one. It does not count among the automated
backups kept: it stays until you delete it, or until the instance is
deleted, unless the instance keeps its backups after that.`,
			`The command waits until the backup has ended and fails when it ended
FAILED (exit code 1); --no-wait returns once it is requested.`,
			sqlArgHelp,
			confirmHelp(`  You confirm the backup.`)),
		Example: `  polyctl gcp sql backup create db-1

  # before a release, in a script: say what it is for
  polyctl gcp sql backup create db-1 --description "before release 2.4" \
    --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			name := l.name()
			detail := "on-demand backup of Cloud SQL instance " + name
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "sql-backup/" + name, Action: platform.Created, Desc: detail, Apply: func(ctx context.Context) (platform.Change, error) {
				run, err := l.c.takeSQLBackup(ctx, name, description, wait, timeout)
				ch := platform.Change{}
				if run != nil {
					ch.ID = strconv.FormatInt(run.Id, 10)
					if run.Status != "" {
						ch.Detail = detail + "; " + run.Status
					}
				}
				if err == nil && !wait {
					rt.Infof("the backup of Cloud SQL instance %s is being taken; `polyctl gcp sql backup list %s` shows its status", name, name)
				}
				return ch, err
			}})
			if !rt.DryRun() {
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Take a backup of Cloud SQL instance %s now?", l.label()), false)
				if err != nil {
					return err
				}
				if !ok {
					return platform.Declinedf("no backup was taken")
				}
			}
			return rt.Ensure(ctx, "gcp.sql.backup.create", l.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&description, "description", "", "what the backup is for, shown in the list of backups")
	app.FlagValue(cmd.Flags(), "description", "text")
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}
