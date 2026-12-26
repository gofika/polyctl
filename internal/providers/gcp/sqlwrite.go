package gcp

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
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

// sqlOpErrors is why a finished Cloud SQL operation failed, "" when it
// succeeded.
func sqlOpErrors(op *sqladmin.Operation) string {
	if op == nil || op.Error == nil {
		return ""
	}
	var parts []string
	for _, e := range op.Error.Errors {
		if e != nil {
			parts = append(parts, strings.TrimSpace(e.Code+" "+e.Message))
		}
	}
	return strings.Join(parts, "; ")
}

// waitSQLOp waits until an operation of the project is done and returns it
// as it ended; an operation that failed is an error. On a terminal a line
// shows for how long it has been going on. A wait that ends before the
// operation does says that it goes on.
func (c *client) waitSQLOp(ctx context.Context, op *sqladmin.Operation, resource, want string, timeout time.Duration) (*sqladmin.Operation, error) {
	last, start := op, instanceClock.Now()
	defer c.progress.Clear()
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
			c.progress.Set(fmt.Sprintf("%s: %s %s, %s so far", resource, last.OperationType, last.Status, instanceClock.Now().Sub(start).Round(time.Second)))
			return platform.KeepWaiting, last.Status, nil
		}
		if why := sqlOpErrors(last); why != "" {
			return platform.KeepWaiting, last.Status, fmt.Errorf("operation %s of Cloud SQL failed: %s", last.Name, why)
		}
		return platform.WaitDone, last.Status, nil
	})
	if err != nil && last.Status != sqlOpDone {
		goesOn := "operation " + op.Name + " goes on in Google Cloud"
		if op.TargetId != "" {
			goesOn += fmt.Sprintf(": `polyctl gcp sql operation list %s` shows how it ends", op.TargetId)
		}
		err = fmt.Errorf("%w; %s", err, goesOn)
	}
	return last, err
}

// finishSQLOp ends a write of the Cloud SQL Admin API: op and err are what
// its request returned. With wait it waits until the operation is done.
// Without, the change it returns says that the write is only requested, and
// names the operation that goes on.
func (c *client) finishSQLOp(ctx context.Context, op *sqladmin.Operation, err error, resource, want string, wait bool, timeout time.Duration) (platform.Change, error) {
	if err != nil {
		return platform.Change{}, c.sqlErr(err)
	}
	if !wait {
		ch := platform.Change{Action: platform.Requested}
		if op != nil && op.Name != "" {
			ch.Attrs = map[string]string{platform.AttrOperation: op.Name}
		}
		return ch, nil
	}
	_, err = c.waitSQLOp(ctx, op, resource, want, timeout)
	return platform.Change{}, err
}

// withAttrs adds attrs to those of a change that has some: the ones of a
// write that was not waited for. A change without any gets those of its
// step.
func withAttrs(ch platform.Change, attrs map[string]string) platform.Change {
	if ch.Attrs == nil || len(attrs) == 0 {
		return ch
	}
	all := maps.Clone(attrs)
	maps.Copy(all, ch.Attrs)
	ch.Attrs = all
	return ch
}

// askAndEnsure asks question, runs plan and prints its report. A no is
// "cancelled; <declined>" (exit code 0); a dry run asks nothing.
func askAndEnsure(ctx context.Context, rt *app.Runtime, event string, target platform.Target, plan *platform.Plan, question, declined string) error {
	if !rt.DryRun() {
		ok, err := rt.Confirm(ctx, question, false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("%s", declined)
		}
	}
	return rt.Ensure(ctx, event, target, plan)
}

// patchSQLInstance changes the settings of an instance: what settings holds
// and nothing else. With wait it waits until the change is applied.
func (c *client) patchSQLInstance(ctx context.Context, name string, settings *sqladmin.Settings, wait bool, timeout time.Duration) (platform.Change, error) {
	call := c.sql.Instances.Patch(c.project, name, &sqladmin.DatabaseInstance{Settings: settings})
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	return c.finishSQLOp(ctx, op, err, "sql-instance/"+name, "updated", wait, timeout)
}

// takeSQLBackup takes an on-demand backup of an instance. It returns the
// backup run when Cloud SQL names it (nil otherwise): with wait as it
// ended, a FAILED one being an error. operation is the one that takes it.
func (c *client) takeSQLBackup(ctx context.Context, instance, description string, wait bool, timeout time.Duration) (run *sqladmin.BackupRun, operation string, err error) {
	call := c.sql.BackupRuns.Insert(c.project, instance, &sqladmin.BackupRun{Description: description})
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return nil, "", c.sqlErr(err)
	}
	operation = op.Name
	if wait {
		if op, err = c.waitSQLOp(ctx, op, "sql-backup/"+instance, "taken", timeout); err != nil {
			return nil, operation, err
		}
	}
	if op.BackupContext != nil && op.BackupContext.BackupId != 0 {
		get := c.sql.BackupRuns.Get(c.project, instance, op.BackupContext.BackupId)
		c.asProject(get)
		if run, err = get.Context(ctx).Do(); err != nil {
			// The backup was requested; its run only cannot be read.
			return &sqladmin.BackupRun{Id: op.BackupContext.BackupId, Instance: instance}, operation, nil
		}
	} else if run = c.sqlBackupSince(ctx, instance, description, op.InsertTime); run == nil {
		return nil, operation, nil
	}
	if wait && run.Status == sqlBackupFailed {
		return run, operation, fmt.Errorf("backup %d of Cloud SQL instance %s ended FAILED: %s", run.Id, instance, sqlBackupFromRun(run).Error)
	}
	return run, operation, nil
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

// The flags that change a setting of an instance: those of sql instance
// update, which sql instance create takes too.
const (
	sqlOptGrow      = "disk-auto-resize"
	sqlOptGrowLimit = "disk-auto-resize-limit"
	sqlOptBackup    = "backup"
	sqlOptStart     = "backup-start-time"
	sqlOptRetained  = "retained-backups"
	sqlOptPITR      = "point-in-time-recovery"
	sqlOptLogDays   = "log-retention-days"
	sqlOptKeep      = "keep-backups-on-delete"
	sqlOptFinal     = "final-backup"
	sqlOptFinalDays = "final-backup-retention-days"
	sqlOptProtect   = "deletion-protection"
)

// sqlOptions are the option flags, in the order they are reported.
var sqlOptions = []string{sqlOptGrow, sqlOptGrowLimit, sqlOptBackup, sqlOptStart, sqlOptRetained, sqlOptPITR, sqlOptLogDays,
	sqlOptKeep, sqlOptFinal, sqlOptFinalDays, sqlOptProtect}

// sqlConfig are the settings of an instance the option flags change.
type sqlConfig struct {
	grow bool
	// growLimit is in GB, 0 for no limit.
	growLimit int64
	backup    bool
	start     string
	retained  int64
	pitr      bool
	logDays   int64
	keep      bool
	final     bool
	finalDays int64
	protect   bool
}

func sqlConfigOf(v sqlInstanceView) sqlConfig {
	b := v.Backup
	return sqlConfig{grow: v.DiskAutoResize, growLimit: v.DiskAutoResizeLimitGB, backup: b.Enabled, start: b.StartTime, retained: b.RetainedBackups,
		pitr: b.PointInTimeRecovery, logDays: b.LogRetentionDays, keep: b.RetainedAfterDelete, final: b.FinalBackup, finalDays: b.FinalBackupRetentionDays,
		protect: v.DeletionProtection}
}

// value writes one setting for a report: "on", "18:00 UTC", "7".
func (p sqlConfig) value(opt string) string {
	num := func(n int64) string {
		if n == 0 {
			return "the default"
		}
		return strconv.FormatInt(n, 10)
	}
	switch opt {
	case sqlOptGrow:
		return switchWord(p.grow)
	case sqlOptGrowLimit:
		if p.growLimit == 0 {
			return "no limit"
		}
		return strconv.FormatInt(p.growLimit, 10) + "GB"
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
	case sqlOptKeep:
		return switchWord(p.keep)
	case sqlOptFinal:
		return switchWord(p.final)
	case sqlOptFinalDays:
		return num(p.finalDays)
	}
	return switchWord(p.protect)
}

// differs reports whether the setting of opt differs between p and q.
func (p sqlConfig) differs(q sqlConfig, opt string) bool { return p.value(opt) != q.value(opt) }

// sqlRestarting are the settings Cloud SQL restarts an instance for when
// they are switched either way, as its documentation says. Switching the
// automated backups off restarts it as well.
var sqlRestarting = []string{sqlOptPITR, sqlOptKeep, sqlOptFinal}

// restarts reports whether a change of the settings from p to q restarts
// the instance.
func (p sqlConfig) restarts(q sqlConfig) bool {
	return p.backup && !q.backup || slices.ContainsFunc(sqlRestarting, func(opt string) bool { return p.differs(q, opt) })
}

// sqlOptionTitle names the setting of an option flag in sentences.
var sqlOptionTitle = map[string]string{
	sqlOptGrow: "disk auto-resize", sqlOptGrowLimit: "disk auto-resize limit",
	sqlOptBackup: "automated backups", sqlOptStart: "start of the daily backup", sqlOptRetained: "automated backups kept",
	sqlOptPITR: "point-in-time recovery", sqlOptLogDays: "days of logs kept", sqlOptKeep: "backups kept after deletion",
	sqlOptFinal: "final backup", sqlOptFinalDays: "days the final backup is kept", sqlOptProtect: "deletion protection",
}

// sqlSwitchOf names the switch an option goes with, which has to be on
// for it, and what the option sets.
var sqlSwitchOf = map[string]struct{ opt, sets string }{
	sqlOptGrowLimit: {sqlOptGrow, "the growth of the disk"},
	sqlOptStart:     {sqlOptBackup, "the automated backups"},
	sqlOptRetained:  {sqlOptBackup, "the automated backups"},
	sqlOptLogDays:   {sqlOptPITR, "the logs of point-in-time recovery"},
	sqlOptFinalDays: {sqlOptFinal, "the final backup"},
}

// on reports the switch of opt.
func (p sqlConfig) on(opt string) bool {
	switch opt {
	case sqlOptGrow:
		return p.grow
	case sqlOptBackup:
		return p.backup
	case sqlOptPITR:
		return p.pitr
	}
	return p.final
}

// sqlSettingOptions are the option flags; set holds the options given, by
// flag name.
type sqlSettingOptions struct {
	sqlConfig
	set map[string]bool
}

// addFlags registers the option flags.
func (o *sqlSettingOptions) addFlags(f *pflag.FlagSet) {
	f.BoolVar(&o.grow, sqlOptGrow, o.grow, "let the disk grow as it fills up; --disk-auto-resize=false keeps its size")
	f.Int64Var(&o.growLimit, sqlOptGrowLimit, 0, "GB the disk grows to at most; 0 is no limit, the default of Cloud SQL")
	f.BoolVar(&o.backup, sqlOptBackup, o.backup, "back the instance up every day; --backup=false switches the automated backups off")
	f.StringVar(&o.start, sqlOptStart, "", "start of the 4-hour window the daily backup begins in, in UTC, such as 18:00")
	f.Int64Var(&o.retained, sqlOptRetained, 0, "how many automated backups to keep, 1 to 365")
	f.BoolVar(&o.pitr, sqlOptPITR, o.pitr, "recover to any moment of the logs kept; a later change restarts the instance")
	f.Int64Var(&o.logDays, sqlOptLogDays, 0, "days of logs kept for point-in-time recovery, 1 to 7 (35 on Enterprise Plus)")
	f.BoolVar(&o.keep, sqlOptKeep, o.keep, "keep the backups once the instance is deleted, instead of deleting them with it")
	f.BoolVar(&o.final, sqlOptFinal, o.final, "take a last backup when the instance is deleted")
	f.Int64Var(&o.finalDays, sqlOptFinalDays, 0, "days the final backup is kept, 1 to 365 (default of Cloud SQL: 30)")
	f.BoolVar(&o.protect, sqlOptProtect, o.protect, "refuse to delete the instance; --deletion-protection=false switches it off")
	app.FlagValue(f, sqlOptGrowLimit, "GB")
	app.FlagValue(f, sqlOptStart, "HH:MM")
	app.FlagValue(f, sqlOptRetained, "count")
	app.FlagValue(f, sqlOptLogDays, "days")
	app.FlagValue(f, sqlOptFinalDays, "days")
}

// given notes which option flags the command line holds.
func (o *sqlSettingOptions) given(f *pflag.FlagSet) {
	o.set = map[string]bool{}
	for _, n := range sqlOptions {
		if f.Changed(n) {
			o.set[n] = true
		}
	}
}

var sqlStartTimeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// sqlMinDiskGB is the smallest disk of a Cloud SQL instance.
const sqlMinDiskGB = 10

// check validates the values of the flags, and refuses the ones that
// contradict each other.
func (o *sqlSettingOptions) check() error {
	if o.set[sqlOptGrowLimit] && o.growLimit != 0 && o.growLimit < sqlMinDiskGB {
		return app.UsageErrf("--disk-auto-resize-limit must be a size in GB of %d or more, or 0 for no limit, got %d", sqlMinDiskGB, o.growLimit)
	}
	if o.set[sqlOptStart] && !sqlStartTimeRE.MatchString(o.start) {
		return app.UsageErrf("--backup-start-time %q is not a time of day: write it as HH:MM in UTC, such as 18:00", o.start)
	}
	if o.set[sqlOptRetained] && (o.retained < 1 || o.retained > 365) {
		return app.UsageErrf("--retained-backups must be 1 to 365, got %d", o.retained)
	}
	if o.set[sqlOptLogDays] && (o.logDays < 1 || o.logDays > 35) {
		return app.UsageErrf("--log-retention-days must be 1 to 7 (1 to 35 on the Enterprise Plus edition), got %d", o.logDays)
	}
	if o.set[sqlOptFinalDays] && (o.finalDays < 1 || o.finalDays > 365) {
		return app.UsageErrf("--final-backup-retention-days must be 1 to 365, got %d", o.finalDays)
	}
	for _, opt := range sqlOptions {
		if sw, ok := sqlSwitchOf[opt]; ok && o.set[opt] && o.set[sw.opt] && !o.on(sw.opt) {
			return app.UsageErrf("--%s sets %s, which --%s=false switches off", opt, sw.sets, sw.opt)
		}
	}
	if o.set[sqlOptBackup] && !o.backup && o.set[sqlOptPITR] && o.pitr {
		return app.UsageErrf("--point-in-time-recovery needs the automated backups, which --backup=false switches off")
	}
	return nil
}

// sqlSubject is the instance whose settings the option flags change, as
// far as they depend on it.
type sqlSubject struct {
	name string
	// plus says it has the Enterprise Plus edition.
	plus   bool
	diskGB int64
	// primary is the instance a read replica follows, "" for a primary.
	primary string
	// enhanced says a backup plan takes its backups.
	enhanced bool
}

func (l *locatedSQL) subject() sqlSubject {
	v := l.view()
	s := sqlSubject{name: v.Name, plus: v.Edition == sqlEnterprisePlus, diskGB: v.DiskSizeGB, enhanced: v.Backup.Enhanced}
	if v.Replica {
		s.primary = orNone(v.Primary)
	}
	return s
}

// apply gives the settings of the instance after the change: from with the
// options of o. notes are what it changes that no flag named.
func (o *sqlSettingOptions) apply(in sqlSubject, from sqlConfig) (to sqlConfig, notes []string, err error) {
	to = from
	for _, f := range []struct {
		opt string
		set func()
	}{
		{sqlOptGrow, func() { to.grow = o.grow }},
		{sqlOptGrowLimit, func() { to.growLimit = o.growLimit }},
		{sqlOptBackup, func() { to.backup = o.backup }},
		{sqlOptStart, func() { to.start = o.start }},
		{sqlOptRetained, func() { to.retained = o.retained }},
		{sqlOptPITR, func() { to.pitr = o.pitr }},
		{sqlOptLogDays, func() { to.logDays = o.logDays }},
		{sqlOptKeep, func() { to.keep = o.keep }},
		{sqlOptFinal, func() { to.final = o.final }},
		{sqlOptFinalDays, func() { to.finalDays = o.finalDays }},
		{sqlOptProtect, func() { to.protect = o.protect }},
	} {
		if o.set[f.opt] {
			f.set()
		}
	}
	for _, opt := range []string{sqlOptGrow, sqlOptGrowLimit, sqlOptKeep, sqlOptFinal, sqlOptFinalDays} {
		switch {
		case !o.set[opt]:
		case in.primary != "":
			return to, nil, app.UsageErrf("Cloud SQL instance %s is a read replica: --%s is a setting of its primary, %s", in.name, opt, in.primary)
		case in.enhanced && opt != sqlOptGrow && opt != sqlOptGrowLimit:
			return to, nil, app.UsageErrf("Cloud SQL instance %s has enhanced backups: its backup plan says what is kept after a deletion, not --%s", in.name, opt)
		}
	}
	if !to.backup && to.pitr {
		if o.set[sqlOptPITR] {
			return to, nil, app.UsageErrf("--point-in-time-recovery needs the automated backups, which Cloud SQL instance %s has off: pass --backup too", in.name)
		}
		// It recovers from a backup and the logs written since.
		to.pitr = false
		notes = append(notes, fmt.Sprintf("point-in-time recovery of Cloud SQL instance %s goes off with the automated backups: it recovers from a backup and the logs since", in.name))
	}
	for _, opt := range sqlOptions {
		if sw, ok := sqlSwitchOf[opt]; ok && o.set[opt] && !to.on(sw.opt) {
			return to, nil, app.UsageErrf("--%s sets %s, which Cloud SQL instance %s has off: pass --%s too", opt, sw.sets, in.name, sw.opt)
		}
	}
	if o.set[sqlOptGrowLimit] && to.growLimit != 0 && to.growLimit < in.diskGB {
		return to, nil, app.UsageErrf("--disk-auto-resize-limit %d is less than the %dGB the disk of Cloud SQL instance %s has: the limit is that size or more", to.growLimit, in.diskGB, in.name)
	}
	if o.set[sqlOptLogDays] && !in.plus && to.logDays > 7 {
		return to, nil, app.UsageErrf("--log-retention-days must be 1 to 7 for Cloud SQL instance %s: more needs the Enterprise Plus edition", in.name)
	}
	// Point-in-time recovery needs a backup older than its oldest log.
	if to.pitr && to.retained > 0 && to.logDays > 0 && (o.set[sqlOptRetained] || o.set[sqlOptLogDays] || o.set[sqlOptPITR]) {
		switch {
		case in.plus && to.retained <= to.logDays:
			return to, nil, app.UsageErrf("Cloud SQL instance %s would keep %d backups and %d days of logs: point-in-time recovery needs more backups than days of logs on the Enterprise Plus edition",
				in.name, to.retained, to.logDays)
		case !in.plus && to.retained < to.logDays:
			return to, nil, app.UsageErrf("Cloud SQL instance %s would keep %d backups and %d days of logs: point-in-time recovery needs at least as many backups as days of logs",
				in.name, to.retained, to.logDays)
		}
	}
	return to, notes, nil
}

// ask chooses the setting to change, and its value, on a terminal.
func (o *sqlSettingOptions) ask(rt *app.Runtime, l *locatedSQL, cur sqlConfig) error {
	const restarts = " (a change restarts the instance)"
	var opts []prompt.Option
	for _, opt := range sqlOptions {
		label := upperFirst(sqlOptionTitle[opt]) + ": " + cur.value(opt)
		if slices.Contains(sqlRestarting, opt) || opt == sqlOptBackup && cur.backup {
			label += restarts
		}
		opts = append(opts, prompt.Option{Label: label, Value: opt})
	}
	opt, err := rt.Choose(app.Choice{Title: "What to change on " + l.titled(), Arg: "an option flag", Options: opts})
	if err != nil {
		return err
	}
	o.set[opt] = true
	title := upperFirst(sqlOptionTitle[opt]) + " of " + l.name()
	number := func(title string, into *int64, min, max int64) error {
		v, err := rt.AskInput("--"+opt, title, "", func(s string) error {
			n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			switch {
			case max > 0 && (err != nil || n < min || n > max):
				return fmt.Errorf("a number from %d to %d", min, max)
			case max == 0 && (err != nil || n != 0 && n < min):
				return fmt.Errorf("a number of GB of %d or more, or 0 for no limit", min)
			}
			return nil
		})
		if err != nil {
			return err
		}
		*into, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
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
	case sqlOptGrow:
		return onOff(cur.grow, &o.grow)
	case sqlOptGrowLimit:
		return number(title+", in GB (0 is no limit)", &o.growLimit, max(sqlMinDiskGB, l.view().DiskSizeGB), 0)
	case sqlOptBackup:
		return onOff(cur.backup, &o.backup)
	case sqlOptPITR:
		return onOff(cur.pitr, &o.pitr)
	case sqlOptKeep:
		return onOff(cur.keep, &o.keep)
	case sqlOptFinal:
		return onOff(cur.final, &o.final)
	case sqlOptProtect:
		return onOff(cur.protect, &o.protect)
	case sqlOptRetained:
		return number(title, &o.retained, 1, 365)
	case sqlOptLogDays:
		return number(title, &o.logDays, 1, 35)
	case sqlOptFinalDays:
		return number(title, &o.finalDays, 1, 365)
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

// upperFirst writes a sentence or a title: its first letter upper case.
func upperFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// sqlSettingsPatch is the patch that brings the settings from from to to:
// only what differs. MySQL recovers to a point in time from its binary
// log; the other engines name the setting.
func sqlSettingsPatch(databaseVersion string, from, to sqlConfig) *sqladmin.Settings {
	s := &sqladmin.Settings{}
	if from.differs(to, sqlOptGrow) {
		s.StorageAutoResize = &to.grow
	}
	if from.differs(to, sqlOptGrowLimit) {
		s.StorageAutoResizeLimit = to.growLimit
		s.ForceSendFields = append(s.ForceSendFields, "StorageAutoResizeLimit")
	}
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
	if from.differs(to, sqlOptKeep) {
		s.RetainBackupsOnDelete = to.keep
		s.ForceSendFields = append(s.ForceSendFields, "RetainBackupsOnDelete")
	}
	if from.differs(to, sqlOptFinal) || from.differs(to, sqlOptFinalDays) {
		s.FinalBackupConfig = &sqladmin.FinalBackupConfig{Enabled: to.final, ForceSendFields: []string{"Enabled"}}
		if to.final {
			s.FinalBackupConfig.RetentionDays = to.finalDays
		}
	}
	if from.differs(to, sqlOptProtect) {
		s.DeletionProtectionEnabled = to.protect
		s.ForceSendFields = append(s.ForceSendFields, "DeletionProtectionEnabled")
	}
	return s
}

func sqlInstanceUpdateCmd(rt *app.Runtime) *cobra.Command {
	o := &sqlSettingOptions{}
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "update <instance>",
		Short: "Change the backups, disk growth and protection of an instance",
		Long: help(docSQLUpdate,
			`Change how a Cloud SQL instance is protected: its backups, what is left
of them once it is deleted, how large its disk may grow, and deletion
protection. Only what the flags name changes. Its vCPUs and memory are
changed by "sql instance resize".`,
			`A restart:
  Cloud SQL restarts the instance, which closes its connections, when
  point-in-time recovery, the backups kept after a deletion or the final
  backup are switched on or off, and when the automated backups are
  switched off. Point-in-time recovery off also deletes the logs kept.`,
			`What belongs together:
  - Point-in-time recovery needs the automated backups, and at least as
    many of them as days of logs (more, on Enterprise Plus).
  - A disk that reached its limit grows no further.`,
			sqlArgHelp,
			`On a terminal, without a flag, you choose the setting, then its value.
You confirm the change. In scripts a flag that changes a setting is
required (exit code 2 without one), and --yes.`),
		Example: `  # back up every day from 18:00 UTC and keep 14 backups
  polyctl gcp sql instance update db-1 --backup --backup-start-time 18:00 \
    --retained-backups 14

  # recover to any moment of the logs; this restarts the instance
  polyctl gcp sql instance update db-1 --point-in-time-recovery --yes

  # let the disk grow to 500GB and no further
  polyctl gcp sql instance update db-1 --disk-auto-resize-limit 500

  # keep the backups after a deletion, and take a last one, for 90 days
  polyctl gcp sql instance update db-1 --keep-backups-on-delete \
    --final-backup --final-backup-retention-days 90`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			o.given(cmd.Flags())
			if len(o.set) == 0 && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass a flag that changes a setting (--%s); =false switches one off", strings.Join(sqlOptions, ", --"))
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
			from := sqlConfigOf(l.view())
			if len(o.set) == 0 {
				if err := o.ask(rt, l, from); err != nil {
					return err
				}
				if err := o.check(); err != nil {
					return err
				}
			}
			to, notes, err := o.apply(l.subject(), from)
			if err != nil {
				return err
			}
			return runSQLUpdate(ctx, rt, l, o, from, to, notes, wait, timeout)
		},
	}
	o.addFlags(cmd.Flags())
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// runSQLUpdate reports what changes between from and to, confirms and
// applies it.
func runSQLUpdate(ctx context.Context, rt *app.Runtime, l *locatedSQL, o *sqlSettingOptions, from, to sqlConfig, notes []string, wait bool, timeout time.Duration) error {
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
	sent, as := false, platform.Change{}
	for i := range plan.Steps {
		if plan.Steps[i].Action != platform.Updated {
			continue
		}
		plan.Steps[i].Apply = func(ctx context.Context) (platform.Change, error) {
			if sent {
				return as, nil
			}
			sent = true
			var err error
			as, err = l.c.patchSQLInstance(ctx, name, patch, wait, timeout)
			return as, l.startFirst(err)
		}
	}
	restart := from.restarts(to)
	for _, n := range notes {
		rt.Infof("note: %s", n)
	}
	if restart {
		rt.Infof("warning: this restarts Cloud SQL instance %s: its connections are closed and must be opened again", name)
	}
	if from.pitr && !to.pitr {
		rt.Infof("warning: the logs kept so far are deleted: Cloud SQL instance %s cannot be restored to an earlier moment any more, only from its backups", name)
	}
	question := fmt.Sprintf("Change Cloud SQL instance %s (%s)?", l.label(), strings.Join(changed, "; "))
	if restart {
		question = fmt.Sprintf("Restart Cloud SQL instance %s to change it (%s)?", l.label(), strings.Join(changed, "; "))
	}
	if err := askAndEnsure(ctx, rt, "gcp.sql.instance.update", l.target(), &plan, question, "Cloud SQL instance "+name+" was not changed"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the change of Cloud SQL instance %s is requested; `polyctl gcp sql instance get %s` shows it once applied", name, l.ref())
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
				run, operation, err := l.c.takeSQLBackup(ctx, name, description, wait, timeout)
				ch := platform.Change{}
				if run != nil {
					ch.ID = strconv.FormatInt(run.Id, 10)
					if run.Status != "" {
						ch.Detail = detail + "; " + run.Status
					}
				}
				if err == nil && !wait {
					// Requested, not taken: the report says so.
					ch.Action, ch.Attrs = platform.Requested, map[string]string{platform.AttrOperation: operation}
					rt.Infof("the backup of Cloud SQL instance %s is being taken; `polyctl gcp sql backup list %s` shows its status", name, l.ref())
				}
				return ch, err
			}})
			return askAndEnsure(ctx, rt, "gcp.sql.backup.create", l.target(), &plan, fmt.Sprintf("Take a backup of Cloud SQL instance %s now?", l.label()), "no backup was taken")
		},
	}
	cmd.Flags().StringVar(&description, "description", "", "what the backup is for, shown in the list of backups")
	app.FlagValue(cmd.Flags(), "description", "text")
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}
