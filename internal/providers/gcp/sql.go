package gcp

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Cloud SQL instances and their backups. What polyctl prints of an
// instance is its configuration and its state: never a password, a user
// of the database or a connection string.

// The states of a Cloud SQL instance and of a backup, and the kinds of an
// instance and of an address, as the Cloud SQL Admin API writes them.
const (
	sqlRunnable         = "RUNNABLE"
	sqlBackupSuccessful = "SUCCESSFUL"
	sqlBackupFailed     = "FAILED"
	sqlBackupAutomated  = "AUTOMATED"
	sqlBackupOnDemand   = "ON_DEMAND"
	sqlRegional         = "REGIONAL"
	sqlReplica          = "READ_REPLICA_INSTANCE"
	sqlReadPool         = "READ_POOL_INSTANCE"
	sqlPrivateIP        = "PRIVATE"
	sqlPrimaryIP        = "PRIMARY"

	// The activation policies of an instance: it runs, or its owner
	// stopped it.
	sqlRunning = "ALWAYS"
	sqlStopped = "NEVER"

	// The warning of a list that leaves out the instances of a region.
	sqlRegionUnreachable = "REGION_UNREACHABLE"
)

// sqlBackupSettings are the backup settings of a Cloud SQL instance.
type sqlBackupSettings struct {
	// Enhanced says the Backup and DR Service takes the backups, by a backup
	// plan, and keeps them in a backup vault: the other settings of the
	// automated backups are then those of the plan, which polyctl does not
	// read.
	Enhanced bool `json:"enhanced" yaml:"enhanced"`
	// Enabled says the instance is backed up every day, at StartTime
	// (UTC, HH:MM, the start of a four-hour window); RetainedBackups is
	// how many automated backups are kept.
	Enabled         bool   `json:"enabled" yaml:"enabled"`
	StartTime       string `json:"start_time" yaml:"start_time"`
	RetainedBackups int64  `json:"retained_backups" yaml:"retained_backups"`
	// Location is where the backups are stored, "" for the default (the
	// multi-region closest to the instance).
	Location string `json:"location" yaml:"location"`
	// PointInTimeRecovery says the instance can be restored to any moment
	// of the last LogRetentionDays days.
	PointInTimeRecovery bool  `json:"point_in_time_recovery" yaml:"point_in_time_recovery"`
	LogRetentionDays    int64 `json:"log_retention_days" yaml:"log_retention_days"`
	// RetainedAfterDelete says the backups outlive the instance;
	// FinalBackup that a last backup is taken when it is deleted, kept
	// FinalBackupRetentionDays days.
	RetainedAfterDelete      bool  `json:"retained_after_delete" yaml:"retained_after_delete"`
	FinalBackup              bool  `json:"final_backup" yaml:"final_backup"`
	FinalBackupRetentionDays int64 `json:"final_backup_retention_days" yaml:"final_backup_retention_days"`
}

// sqlInstanceView is the output shape of a Cloud SQL instance.
type sqlInstanceView struct {
	Name            string `json:"name" yaml:"name"`
	Profile         string `json:"profile" yaml:"profile"`
	Project         string `json:"project" yaml:"project"`
	Region          string `json:"region" yaml:"region"`
	Zone            string `json:"zone" yaml:"zone"`
	SecondaryZone   string `json:"secondary_zone,omitempty" yaml:"secondary_zone,omitempty"`
	DatabaseVersion string `json:"database_version" yaml:"database_version"`
	Tier            string `json:"tier" yaml:"tier"`
	Edition         string `json:"edition" yaml:"edition"`
	// State is RUNNABLE for an instance that runs and for one its owner
	// stopped: Stopped tells them apart.
	State   string `json:"state" yaml:"state"`
	Stopped bool   `json:"stopped" yaml:"stopped"`
	// Replica marks a read replica, Primary names the instance it follows.
	Replica  bool     `json:"replica" yaml:"replica"`
	Primary  string   `json:"primary,omitempty" yaml:"primary,omitempty"`
	Replicas []string `json:"replicas" yaml:"replicas"`
	// PrivateIPs are its addresses in the networks of the project,
	// PublicIPs the ones on the internet.
	PrivateIPs []string `json:"private_ips" yaml:"private_ips"`
	PublicIPs  []string `json:"public_ips" yaml:"public_ips"`
	// HighAvailability says a standby in another zone takes over when the
	// zone of the instance fails.
	HighAvailability bool   `json:"high_availability" yaml:"high_availability"`
	DiskSizeGB       int64  `json:"disk_size_gb" yaml:"disk_size_gb"`
	DiskType         string `json:"disk_type" yaml:"disk_type"`
	// DiskAutoResize says the disk grows as it fills up, to
	// DiskAutoResizeLimitGB at most: 0 is no limit.
	DiskAutoResize        bool  `json:"disk_auto_resize" yaml:"disk_auto_resize"`
	DiskAutoResizeLimitGB int64 `json:"disk_auto_resize_limit_gb" yaml:"disk_auto_resize_limit_gb"`

	DeletionProtection bool              `json:"deletion_protection" yaml:"deletion_protection"`
	Backup             sqlBackupSettings `json:"backup" yaml:"backup"`
	// DatabaseFlags are the flags set on the database server; a value that
	// is a secret is "(hidden)".
	DatabaseFlags map[string]string `json:"database_flags" yaml:"database_flags"`
	Labels        map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	CreateTime    string            `json:"create_time,omitempty" yaml:"create_time,omitempty"`
}

// sqlInstanceFromAPI flattens a Cloud SQL instance; Profile is the
// caller's.
func sqlInstanceFromAPI(in *sqladmin.DatabaseInstance) sqlInstanceView {
	v := sqlInstanceView{Name: in.Name, Project: in.Project, Region: in.Region, Zone: in.GceZone, SecondaryZone: in.SecondaryGceZone,
		DatabaseVersion: in.DatabaseVersion, State: in.State, Replica: in.InstanceType == sqlReplica, Primary: sqlNameOf(in.MasterInstanceName),
		Replicas: []string{}, PrivateIPs: []string{}, PublicIPs: []string{}, CreateTime: in.CreateTime, DatabaseFlags: sqlFlagsSet(in)}
	for name, value := range v.DatabaseFlags {
		v.DatabaseFlags[name] = openFlag(name, value)
	}
	v.Replicas = append(v.Replicas, in.ReplicaNames...)
	for _, ip := range in.IpAddresses {
		if ip == nil || ip.IpAddress == "" {
			continue
		}
		switch ip.Type {
		case sqlPrivateIP:
			v.PrivateIPs = append(v.PrivateIPs, ip.IpAddress)
		case sqlPrimaryIP:
			v.PublicIPs = append(v.PublicIPs, ip.IpAddress)
		}
	}
	s := in.Settings
	if s == nil {
		return v
	}
	v.Tier, v.HighAvailability, v.DiskSizeGB, v.DiskType = s.Tier, s.AvailabilityType == sqlRegional, s.DataDiskSizeGb, s.DataDiskType
	v.Edition, v.Stopped = s.Edition, s.ActivationPolicy == sqlStopped
	// Cloud SQL lets a disk grow unless it is told not to.
	v.DiskAutoResize, v.DiskAutoResizeLimitGB = s.StorageAutoResize == nil || *s.StorageAutoResize, s.StorageAutoResizeLimit
	v.DeletionProtection, v.Labels = s.DeletionProtectionEnabled, s.UserLabels
	v.Backup.RetainedAfterDelete = s.RetainBackupsOnDelete
	if f := s.FinalBackupConfig; f != nil {
		v.Backup.FinalBackup, v.Backup.FinalBackupRetentionDays = f.Enabled, f.RetentionDays
	}
	if b := s.BackupConfiguration; b != nil {
		v.Backup.Enhanced = byBackupDR(in)
		v.Backup.Enabled, v.Backup.StartTime, v.Backup.Location = b.Enabled, b.StartTime, b.Location
		// MySQL recovers to a point in time from its binary log; the other
		// engines say it by name.
		v.Backup.PointInTimeRecovery = b.PointInTimeRecoveryEnabled || b.BinaryLogEnabled
		v.Backup.LogRetentionDays = b.TransactionLogRetentionDays
		if r := b.BackupRetentionSettings; r != nil {
			v.Backup.RetainedBackups = r.RetainedBackups
		}
	}
	return v
}

// status is the state of an instance for people: STOPPED for one its owner
// stopped, which the API calls RUNNABLE.
func (v sqlInstanceView) status() string {
	if v.Stopped && v.State == sqlRunnable {
		return "STOPPED"
	}
	return v.State
}

// grows says in a cell how large the disk may grow by itself: "no limit",
// "to 500GB", "no".
func (v sqlInstanceView) grows() string {
	switch {
	case !v.DiskAutoResize:
		return "no"
	case v.DiskAutoResizeLimitGB == 0:
		return "no limit"
	}
	return fmt.Sprintf("to %dGB", v.DiskAutoResizeLimitGB)
}

// sqlNameOf is the name of an instance the API names with its project
// ("acme-prod:db-1").
func sqlNameOf(s string) string { return s[strings.LastIndex(s, ":")+1:] }

// sqlBackupView is the output shape of a backup of a Cloud SQL instance.
type sqlBackupView struct {
	// ID is the id of the backup run, which the commands take.
	ID       string `json:"id" yaml:"id"`
	Instance string `json:"instance" yaml:"instance"`
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	// Type is AUTOMATED or ON_DEMAND; Status ends as SUCCESSFUL or FAILED,
	// with Error saying why.
	Type      string `json:"type" yaml:"type"`
	Status    string `json:"status" yaml:"status"`
	Error     string `json:"error,omitempty" yaml:"error,omitempty"`
	StartTime string `json:"start_time,omitempty" yaml:"start_time,omitempty"`
	EndTime   string `json:"end_time,omitempty" yaml:"end_time,omitempty"`
	// SizeBytes is the most the backup is billed for.
	SizeBytes int64  `json:"size_bytes" yaml:"size_bytes"`
	Location  string `json:"location" yaml:"location"`
	// ExpiryTime is when Cloud SQL deletes the backup, "" when no day is
	// set: an automated backup goes when newer ones take its place, an
	// on-demand one stays until it is deleted.
	ExpiryTime  string `json:"expiry_time,omitempty" yaml:"expiry_time,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// Name is the backup as a resource of the project,
	// projects/<p>/backups/<id>: what a restore into a new instance takes.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// InstanceDeletedAt is when the instance was deleted that left the
	// backup, "" for one of an instance that exists.
	InstanceDeletedAt string `json:"instance_deleted_at,omitempty" yaml:"instance_deleted_at,omitempty"`

	// run is the id of its backup run, of the instance it was taken of as
	// it was then, when the project's list of backups has them.
	run string
	of  *sqladmin.DatabaseInstance
}

// sqlBackupFromRun flattens a backup run; Profile and Project are the
// caller's.
func sqlBackupFromRun(r *sqladmin.BackupRun) sqlBackupView {
	v := sqlBackupView{ID: strconv.FormatInt(r.Id, 10), Instance: r.Instance, Type: r.Type, Status: r.Status, StartTime: r.StartTime,
		EndTime: r.EndTime, SizeBytes: r.MaxChargeableBytes, Location: r.Location, Description: r.Description}
	if v.StartTime == "" {
		v.StartTime = r.EnqueuedTime
	}
	if r.Error != nil {
		v.Error = strings.TrimSpace(r.Error.Code + " " + r.Error.Message)
	}
	return v
}

// sqlNameRE is the name of a Cloud SQL instance.
var sqlNameRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,96}[a-z0-9])?$`)

// checkSQLName validates the name of a Cloud SQL instance (arg names it
// in the message).
func checkSQLName(name, arg string) error {
	if sqlNameRE.MatchString(name) {
		return nil
	}
	return app.UsageErrf("%s %q is not the name of a Cloud SQL instance: a lower-case letter first, then lower-case letters, digits and hyphens, not ending with a hyphen", arg, name)
}

// sqlErr maps an error of the Cloud SQL Admin API.
func (c *client) sqlErr(err error) error { return c.managedErr(apiCloudSQL, err) }

// listSQLInstances lists the Cloud SQL instances of the project.
func (c *client) listSQLInstances(ctx context.Context) (out []*sqladmin.DatabaseInstance, unreachable []string, err error) {
	call := c.sql.Instances.List(c.project)
	c.asProject(call)
	err = call.Pages(ctx, func(l *sqladmin.InstancesListResponse) error {
		out = append(out, l.Items...)
		unreachable = addUnreachable(unreachable, l.Warnings)
		return nil
	})
	if err != nil {
		return nil, nil, c.sqlErr(err)
	}
	return out, unreachable, nil
}

// addUnreachable adds the regions the warnings of a list say it leaves out.
func addUnreachable(regions []string, warnings []*sqladmin.ApiWarning) []string {
	for _, w := range warnings {
		if w != nil && w.Code == sqlRegionUnreachable && !slices.Contains(regions, w.Region) {
			regions = append(regions, w.Region)
		}
	}
	return regions
}

// sqlInstance reads a Cloud SQL instance of the project.
func (c *client) sqlInstance(ctx context.Context, name string) (*sqladmin.DatabaseInstance, error) {
	call := c.sql.Instances.Get(c.project, name)
	c.asProject(call)
	in, err := call.Context(ctx).Do()
	if err != nil {
		return nil, c.sqlErr(err)
	}
	return in, nil
}

// listSQLBackupRuns lists the backup runs of an instance of the project,
// newest first as the API gives them.
func (c *client) listSQLBackupRuns(ctx context.Context, instance string) ([]*sqladmin.BackupRun, error) {
	var out []*sqladmin.BackupRun
	call := c.sql.BackupRuns.List(c.project, instance)
	c.asProject(call)
	err := call.Pages(ctx, func(l *sqladmin.BackupRunsListResponse) error {
		out = append(out, l.Items...)
		return nil
	})
	if err != nil {
		return nil, c.sqlErr(err)
	}
	return out, nil
}

// sqlBackups reads the backups of an instance of the project, newest
// first. The names and expiry days come from the project's list of
// backups: when it cannot be read they are left out, with a note.
func (c *client) sqlBackups(ctx context.Context, rt *app.Runtime, profile, instance string) ([]sqlBackupView, error) {
	runs, err := c.listSQLBackupRuns(ctx, instance)
	if err != nil {
		return nil, err
	}
	list, unread, err := c.projectSQLBackups(ctx, instance)
	switch {
	case err != nil:
		rt.Verbosef("note: the names and expiry days of the backups of %s could not be read: %v", instance, err)
	case len(unread) > 0:
		rt.Verbosef("note: the names and expiry days of the backups of %s in %s could not be read", instance, strings.Join(unread, ", "))
	}
	named := map[string]*sqladmin.Backup{}
	for _, b := range list {
		// Those of a deleted instance that had the name are not its own.
		if b.InstanceDeletionTime == "" {
			named[lastSegment(b.BackupRun)] = b
		}
	}
	out := make([]sqlBackupView, 0, len(runs))
	for _, r := range runs {
		v := sqlBackupFromRun(r)
		v.Profile, v.Project = profile, c.project
		if b := named[v.ID]; b != nil {
			v.Name, v.ExpiryTime = b.Name, b.ExpiryTime
		}
		out = append(out, v)
	}
	newestFirst(out)
	return out, nil
}

// newestFirst sorts backups by when they started.
func newestFirst(backups []sqlBackupView) {
	sort.SliceStable(backups, func(i, j int) bool {
		return parseAPITime(backups[i].StartTime).After(parseAPITime(backups[j].StartTime))
	})
}

// newestBackup is the newest backup of that status ("" for any), nil when
// there is none. backups are newest first.
func newestBackup(backups []sqlBackupView, status string) *sqlBackupView {
	for i := range backups {
		if status == "" || backups[i].Status == status {
			return &backups[i]
		}
	}
	return nil
}

// ------------------------------------------------------------ lookup

// locatedSQL is a Cloud SQL instance found for a command, with the client
// of the project that holds it. inst is read live.
type locatedSQL struct {
	c       *client
	profile string
	inst    *sqladmin.DatabaseInstance
	// byProject says that the name alone may not find the instance:
	// --project chose its project, or it is one of several of that name.
	byProject bool
}

// ref is the instance as a command takes it: its name, with --project
// when the name alone may not find it.
func (l *locatedSQL) ref() string { return l.refOf(l.inst.Name) }

// replicaNames are the names of the read replicas of the instance.
func (l *locatedSQL) replicaNames() (names []string) {
	for _, r := range l.view().Replicas {
		names = append(names, sqlNameOf(r))
	}
	return names
}

// refOf is ref for another instance of the project: a read replica, a
// primary, a new instance.
func (l *locatedSQL) refOf(name string) string {
	if l.byProject {
		return name + " --project " + l.c.project
	}
	return name
}

// titled is the instance in the title of a list to choose from: its name,
// with its project when the name alone may not find it.
func (l *locatedSQL) titled() string {
	if l.byProject {
		return l.inst.Name + " in project " + l.c.project
	}
	return l.inst.Name
}

func (l *locatedSQL) name() string            { return l.inst.Name }
func (l *locatedSQL) resource() string        { return "sql-instance/" + l.inst.Name }
func (l *locatedSQL) target() platform.Target { return l.c.at(l.inst.Region) }
func (l *locatedSQL) label() string           { return fmt.Sprintf("%s (%s)", l.inst.Name, l.target()) }
func (l *locatedSQL) view() sqlInstanceView {
	v := sqlInstanceFromAPI(l.inst)
	v.Profile, v.Project = l.profile, l.c.project
	return v
}

// noteVault says that the enhanced backups of an instance are not among the
// ones Cloud SQL lists.
func (l *locatedSQL) noteVault(rt *app.Runtime) {
	if l.view().Backup.Enhanced {
		rt.Infof("note: Cloud SQL instance %s has enhanced backups, which the Backup and DR Service keeps in a backup vault: polyctl does not read those", l.name())
	}
}

// unchanged reads the instance again, right before it is changed: one that
// was stopped or started since it was shown is an error, as what was said
// about its restart no longer holds.
func (l *locatedSQL) unchanged(ctx context.Context) (*sqladmin.DatabaseInstance, error) {
	in, err := l.c.sqlInstance(ctx, l.name())
	if err != nil {
		return nil, err
	}
	if is := sqlInstanceFromAPI(in).Stopped; is != l.view().Stopped {
		return nil, l.meanwhile(map[bool]string{true: "was stopped", false: "was started"}[is], "")
	}
	return in, nil
}

// noteStaysStopped says that a change leaves a stopped instance stopped.
func (l *locatedSQL) noteStaysStopped(rt *app.Runtime) {
	rt.Infof("note: Cloud SQL instance %s is stopped and stays so; `polyctl gcp sql instance start %s` starts it", l.name(), l.ref())
}

// sqlMoved is the error about an instance, or one it was held against, that
// is not as it was shown: someone else has changed it since, or it cannot
// be read again. What the instance was when it was shown, stopped for one,
// is not said of it any more.
type sqlMoved struct{ error }

func (e sqlMoved) Unwrap() error { return e.error }

// meanwhile is the error about an instance someone else has changed since
// it was shown; now says what there is by then, ", which is 600 now", when
// that is a value.
func (l *locatedSQL) meanwhile(what, now string) error {
	return sqlMoved{fmt.Errorf("Cloud SQL instance %s %s meanwhile%s: nothing was changed; run the command again", l.name(), what, now)}
}

// sizeNow says which size an instance read again has, for meanwhile.
func sizeNow(in *sqladmin.DatabaseInstance) string {
	if in.Settings == nil || in.Settings.Tier == "" {
		return ""
	}
	t, _ := sqlTierOf(in.Settings.Tier)
	return ", which is " + t.String() + " now"
}

// flagNow says what a flag is set to among the flags now of an instance
// read again, for meanwhile: the value as the lists have it.
func flagNow(version, name string, now map[string]string) string {
	switch value, set := now[name]; {
	case !set:
		return ", which is not set now"
	case value == "":
		return ", which is set now"
	default:
		return ", which is " + shownFlag(version, name, value) + " now"
	}
}

// sqlLabel is the label of a Cloud SQL instance in a list to choose from:
// "db-1  MYSQL_8_4  RUNNABLE  us-central1  10.0.0.5  project p1  gcp/lab".
func sqlLabel(l locatedSQL) string {
	v := sqlInstanceFromAPI(l.inst)
	return prompt.Cells(v.Name, v.DatabaseVersion, v.status(), v.Region, dash(strings.Join(v.PrivateIPs, ",")), "project "+l.c.project, "gcp/"+l.profile)
}

// sqlInstancesNamed finds the Cloud SQL instances called name (every one
// for "") in every enabled project of every selected GCP account, that
// keep accepts (nil: all). searched names the scopes read. With several
// scopes, one that cannot be read is a warning; when none of the others
// holds the instance, the lookup cannot tell where it is (misses).
func sqlInstancesNamed(ctx context.Context, rt *app.Runtime, name string, keep func(*sqladmin.DatabaseInstance) bool) ([]locatedSQL, []string, error) {
	hits, searched, missed, err := walkScopes(ctx, rt, "Cloud SQL instances", func(ctx context.Context, c *client, sc scope) ([]locatedSQL, error) {
		var found []*sqladmin.DatabaseInstance
		if name != "" {
			in, err := c.sqlInstance(ctx, name)
			if absent(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			found = []*sqladmin.DatabaseInstance{in}
		} else {
			var unreachable []string
			var err error
			if found, unreachable, err = c.listSQLInstances(ctx); err != nil {
				return nil, err
			}
			warnUnread(rt, sc, unreachable)
		}
		var out []locatedSQL
		for _, in := range found {
			if keep == nil || keep(in) {
				out = append(out, locatedSQL{c: c, profile: sc.profile, inst: in})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.profile != b.profile {
			return a.profile < b.profile
		}
		if a.c.project != b.c.project {
			return a.c.project < b.c.project
		}
		return a.inst.Name < b.inst.Name
	})
	if len(hits) == 0 && missed != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every Cloud SQL instance: %w", missed)
		}
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where Cloud SQL instance %q is: %w", name, missed))
	}
	return hits, searched, nil
}

// locateSQL finds the Cloud SQL instance called name: one is the answer,
// several are a pick on a terminal and exit code 5 in scripts, none is
// exit code 4.
func locateSQL(ctx context.Context, rt *app.Runtime, name string) (*locatedSQL, error) {
	if err := checkSQLName(name, "<instance>"); err != nil {
		return nil, err
	}
	hits, searched, err := sqlInstancesNamed(ctx, rt, name, nil)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("%w: Cloud SQL instance %q in %s", platform.ErrNotFound, name, strings.Join(searched, "; "))
	case 1:
		hits[0].byProject = pinnedProject(rt) != ""
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, detail: h.inst.DatabaseVersion + ", " + h.inst.Region})
	}
	h, err := app.OneOf(rt, ambiguous("Cloud SQL instance", name, cands, "", ""), hits, sqlLabel)
	if err != nil {
		return nil, err
	}
	h.byProject = true
	return &h, nil
}

// sqlArg finds the Cloud SQL instance of a command: <instance> through
// locateSQL, or, without it on a terminal, a pick of the instances keep
// accepts (what names them when there is none).
func sqlArg(ctx context.Context, rt *app.Runtime, args []string, what string, keep func(*sqladmin.DatabaseInstance) bool) (*locatedSQL, error) {
	if len(args) > 0 {
		return locateSQL(ctx, rt, strings.TrimSpace(args[0]))
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<instance> is required")
	}
	hits, _, err := sqlInstancesNamed(ctx, rt, "", keep)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: "Cloud SQL instance", Arg: "<instance>", What: what}, hits, sqlLabel)
	if err != nil {
		return nil, err
	}
	h.byProject = pinnedProject(rt) != "" || slices.ContainsFunc(hits, func(o locatedSQL) bool { return o.inst.Name == h.inst.Name && o.c.project != h.c.project })
	return &h, nil
}
