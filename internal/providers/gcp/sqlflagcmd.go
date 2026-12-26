package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// sqlFlagView is the output shape of a flag of the database server of an
// instance.
type sqlFlagView struct {
	Name     string `json:"name" yaml:"name"`
	Instance string `json:"instance" yaml:"instance"`
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	// Value is what the flag is set to, nil when it is not set and the
	// server has its default, which the API does not say.
	Value *string `json:"value" yaml:"value"`
	// Type is BOOLEAN, INTEGER, FLOAT, STRING, REPEATED_STRING, ... , "" for
	// a flag that is set and that the version does not list.
	Type string `json:"type" yaml:"type"`
	// Unit is that of a time (s, ms) or a size (B, KB, 8KB, MB), when polyctl
	// knows it.
	Unit string `json:"unit,omitempty" yaml:"unit,omitempty"`
	// Minimum and Maximum bound an INTEGER.
	Minimum         *int64   `json:"minimum,omitempty" yaml:"minimum,omitempty"`
	Maximum         *int64   `json:"maximum,omitempty" yaml:"maximum,omitempty"`
	AllowedValues   []string `json:"allowed_values,omitempty" yaml:"allowed_values,omitempty"`
	RequiresRestart bool     `json:"requires_restart" yaml:"requires_restart"`
}

// flagView is one flag of the instance; set are the flags set on it.
func (l *locatedSQL) flagView(defs *sqlFlagDefs, name string, set map[string]string) sqlFlagView {
	v := sqlFlagView{Name: name, Instance: l.name(), Profile: l.profile, Project: l.c.project, RequiresRestart: defs.restarts(name)}
	if value, ok := set[name]; ok {
		value = openFlag(name, value)
		v.Value = &value
	}
	f := defs.find(name)
	if f == nil {
		return v
	}
	if v.Type = f.Type; f.Type == sqlFlagInt {
		v.Minimum = &f.MinValue
		if f.MaxValue != 0 && f.MaxValue != math.MaxInt64 {
			v.Maximum = &f.MaxValue
		}
	}
	v.Unit = sqlFlagUnit(defs.version, name).word
	v.AllowedValues = f.AllowedStringValues
	return v
}

func newSQLFlagCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "flag",
		Short: "Show and change the database flags of an instance",
		Long: help(docSQLFlag,
			`Show and change the database flags of a Cloud SQL instance: the settings
of its MySQL, PostgreSQL or SQL Server, such as how many connections it
takes and when it closes an idle one.`,
			`Start here:
  polyctl gcp sql flag list <instance>                what is set
  polyctl gcp sql flag list <instance> timeout        find a flag
  polyctl gcp sql flag set <instance> <name>=<value>  change one`),
	}
	cmd.AddCommand(sqlFlagListCmd(rt), sqlFlagSetCmd(rt), sqlFlagRemoveCmd(rt))
	return cmd
}

func sqlFlagListCmd(rt *app.Runtime) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list <instance> [<text>]",
		Short: "List the database flags set on an instance, or find one",
		Long: help(docSQLFlag,
			`List the database flags set on a Cloud SQL instance. With <text>, list
every flag of its version whose name contains it, set or not; with --all
every flag there is.`,
			`VALUE is "default" for a flag that is not set. Cloud SQL does not say
what the default is: a SQL client does, with SHOW GLOBAL VARIABLES of
MySQL or SHOW of PostgreSQL. TAKES says what the flag can be set to, and
RESTART whether a change restarts the instance.`,
			sqlArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql flag list db-1

  # the flags about connections, set or not
  polyctl gcp sql flag list db-1 connections

  # what is set, as JSON
  polyctl gcp sql flag list db-1 -o json`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			text := sqlFlagKey(app.Arg(args, 1))
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			defs, err := l.flags(ctx)
			if err != nil {
				return err
			}
			set := sqlFlagsSet(l.inst)
			rows := []sqlFlagView{}
			for _, name := range flagNames(defs, set) {
				_, isSet := set[name]
				if (isSet || all || text != "") && strings.Contains(sqlFlagKey(name), text) {
					rows = append(rows, l.flagView(defs, name, set))
				}
			}
			what := output.CountOrNo(len(rows), "database flag", "database flags", "database flags")
			switch {
			case text != "":
				what += fmt.Sprintf(" of %s with %q in the name", l.inst.DatabaseVersion, strings.TrimSpace(args[1]))
			case all:
				what += " of " + l.inst.DatabaseVersion
			default:
				what += " set"
			}
			title := fmt.Sprintf("%s, Cloud SQL instance %s %s", what, l.name(), l.target().Via())
			if err := rt.RenderTitled(title, rows, func() output.Grid { return sqlFlagGrid(defs, rows) }); err != nil {
				return err
			}
			if len(set) == 0 && text == "" && !all {
				rt.Infof("every flag has its default; `polyctl gcp sql flag list %s <text>` finds one by a part of its name, --all lists them", l.ref())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "list every flag the version of the instance has, set or not")
	return cmd
}

// flagNames are the names of the flags of a version and of those set.
func flagNames(defs *sqlFlagDefs, set map[string]string) []string {
	names := slices.Clone(defs.names)
	for name := range set {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// sqlFlagGrid is the table of sql flag list.
func sqlFlagGrid(defs *sqlFlagDefs, rows []sqlFlagView) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "VALUE", "TAKES", "RESTART"}, Empty: "no database flags"}
	for _, v := range rows {
		value := sqlDefault
		if v.Value != nil {
			value = cmp.Or(shownFlag(defs.version, v.Name, *v.Value), "set")
		}
		g.Rows = append(g.Rows, []string{v.Name, value, valuePreview(defs.takes(v.Name)), yesNo(v.RequiresRestart)})
	}
	return g
}

// sqlFlagChange is a flag to change: what it becomes, nil for its default.
type sqlFlagChange struct {
	name string
	to   *sqladmin.DatabaseFlags
}

func sqlFlagSetCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "set <instance> <name>=<value>...",
		Short: "Set database flags of an instance",
		Long: help(docSQLFlag,
			`Set database flags of a Cloud SQL instance. The other flags keep their
values. A name or a value its version does not take is exit code 2, and
nothing is changed. --dry-run shows the old and the new values.`,
			`A restart:
  Some flags take effect only once Cloud SQL has restarted the instance,
  which closes its connections: max_connections of PostgreSQL for one,
  not that of MySQL. "sql flag list" says which, and so does this command
  before it asks.`,
			`Times and sizes:
  A flag that holds a time or a size takes its number, in the unit "sql
  flag list" shows, or a value such as 30s, 10m, 512MB or 5GB.`,
			sqlArgHelp,
			confirmHelp(`  Without <name>=<value> you choose the flag, then its value. You
  confirm the change.`)),
		Example: `  # MySQL: more connections, idle ones closed after 10 minutes
  polyctl gcp sql flag set db-1 max_connections=500 wait_timeout=10m \
    interactive_timeout=10m

  # PostgreSQL: end transactions that wait idle for 5 minutes
  polyctl gcp sql flag set db-2 idle_in_transaction_session_timeout=5m

  # what would change
  polyctl gcp sql flag set db-2 max_connections=300 --dry-run`,
		Args: app.MinArgsOrInteractive(rt, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			var specs []string
			if len(args) > 1 {
				specs = args[1:]
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			defs, err := l.flags(ctx)
			if err != nil {
				return err
			}
			if len(specs) == 0 {
				name, err := l.askFlag(rt, defs)
				if err != nil {
					return err
				}
				specs = []string{name}
			}
			var changes []sqlFlagChange
			for _, s := range specs {
				name, value, valued := strings.Cut(s, "=")
				if f := defs.find(name); f != nil && !valued && f.Type != sqlFlagNone && rt.Interactive() {
					if value, err = l.askFlagValue(rt, defs, f); err != nil {
						return err
					}
					valued = true
				}
				f, err := defs.setting("<name>=<value>", name, value, valued)
				if err != nil {
					return err
				}
				if slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return c.name == f.Name }) {
					return app.UsageErrf("<name>=<value>: the flag %s is given twice", f.Name)
				}
				changes = append(changes, sqlFlagChange{name: f.Name, to: f})
			}
			return runSQLFlags(ctx, rt, l, defs, "gcp.sql.flag.set", changes, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

func sqlFlagRemoveCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "remove <instance> <name>...",
		Short: "Give database flags of an instance their defaults again",
		Long: help(docSQLFlag,
			`Take database flags of a Cloud SQL instance off: each one has the default
of Cloud SQL again. The other flags keep their values. A flag that is not
set is reported unchanged.`,
			`A flag that restarts the instance when it is set does so when it is taken
off; the command says so before it asks.`,
			sqlArgHelp,
			confirmHelp(`  Without <name> you tick the flags in a list. You confirm the change.`)),
		Example: `  polyctl gcp sql flag remove db-1 wait_timeout interactive_timeout

  # in a script: without the question
  polyctl gcp sql flag remove db-2 max_connections --yes`,
		Args: app.MinArgsOrInteractive(rt, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			var names []string
			if len(args) > 1 {
				names = args[1:]
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance with database flags", func(in *sqladmin.DatabaseInstance) bool { return len(sqlFlagsSet(in)) > 0 })
			if err != nil {
				return err
			}
			defs, err := l.flags(ctx)
			if err != nil {
				return err
			}
			set := sqlFlagsSet(l.inst)
			if len(names) == 0 {
				var opts []prompt.Option
				for _, name := range flagNames(&sqlFlagDefs{}, set) {
					opts = append(opts, prompt.Option{Label: l.flagLabel(defs, name, set), Value: name})
				}
				if names, err = rt.ChooseMany(app.Choice{Title: "Database flags of " + l.name() + " to give their defaults again", Options: opts, Arg: "<name>",
					What: "database flag set on " + l.name()}); err != nil {
					return err
				}
			}
			var changes []sqlFlagChange
			for _, name := range names {
				own := ""
				for s := range set {
					if sqlFlagKey(s) == sqlFlagKey(name) {
						own = s
					}
				}
				if own == "" {
					// Not set: a name there is no flag of is a typo.
					f := defs.find(name)
					if f == nil {
						return defs.unknown("<name>", name)
					}
					own = f.Name
				}
				if !slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return c.name == own }) {
					changes = append(changes, sqlFlagChange{name: own})
				}
			}
			return runSQLFlags(ctx, rt, l, defs, "gcp.sql.flag.remove", changes, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// flagLabel is a flag in a list to choose from.
func (l *locatedSQL) flagLabel(defs *sqlFlagDefs, name string, set map[string]string) string {
	value := sqlDefault
	if v, ok := set[name]; ok {
		value = cmp.Or(shownFlag(defs.version, name, v), "set")
	}
	restart := ""
	if defs.restarts(name) {
		restart = "restarts the instance"
	}
	return prompt.Cells(name, value, restart)
}

// askFlag chooses the flag to set on a terminal: those that are set first,
// then the ones people change most, then the rest.
func (l *locatedSQL) askFlag(rt *app.Runtime, defs *sqlFlagDefs) (string, error) {
	set := sqlFlagsSet(l.inst)
	rank := func(name string) int {
		if _, ok := set[name]; ok {
			return -1
		}
		if i := slices.Index(sqlCommonFlags, name); i >= 0 {
			return i
		}
		return len(sqlCommonFlags)
	}
	names := slices.Clone(defs.names)
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
	var opts []prompt.Option
	for _, name := range names {
		opts = append(opts, prompt.Option{Label: l.flagLabel(defs, name, set), Value: name})
	}
	return rt.Choose(app.Choice{Title: "Database flag of " + l.name() + " to set", Arg: "<name>=<value>", Options: opts, What: "database flag"})
}

// askFlagValue asks for the value of a flag on a terminal.
func (l *locatedSQL) askFlagValue(rt *app.Runtime, defs *sqlFlagDefs, f *sqladmin.Flag) (string, error) {
	now, isSet := sqlFlagsSet(l.inst)[f.Name]
	shown := sqlDefault
	if isSet {
		shown = shownFlag(defs.version, f.Name, now)
	}
	title := fmt.Sprintf("%s of %s (now %s)", f.Name, l.name(), shown)
	switch {
	case f.Type == sqlFlagBool:
		if v, ok := sqlFlagValue(f, now, sqlUnit{}); isSet && ok {
			on := v == "on"
			return rt.PickOnOff(title, &on)
		}
		return rt.PickOnOff(title, nil)
	case f.Type != sqlFlagList && len(f.AllowedStringValues) > 0:
		var opts []prompt.Option
		for _, v := range f.AllowedStringValues {
			opts = append(opts, prompt.Option{Label: cmp.Or(strings.Trim(v, "'"), "(empty)"), Value: v})
		}
		return rt.Choose(app.Choice{Title: title, Arg: "<value>", Options: opts, Default: now, What: "value"})
	}
	return rt.AskInput("<value>", title+": "+defs.takes(f.Name)+sqlFlagUnit(defs.version, f.Name).also(), "", func(s string) error {
		_, err := defs.setting("--value", f.Name, strings.TrimSpace(s), true)
		return plainUsage(err)
	})
}

// sameFlag reports whether a flag that is set to value is what it is to
// become.
func sameFlag(defs *sqlFlagDefs, value string, to *sqladmin.DatabaseFlags) bool {
	if value == to.Value {
		return true
	}
	// Written another way: ON, true.
	now, err := defs.setting("", to.Name, value, len(to.ForceSendFields) > 0)
	return err == nil && now.Value == to.Value
}

// runSQLFlags reports what changes, says what a restart means, confirms the
// change and applies it.
func runSQLFlags(ctx context.Context, rt *app.Runtime, l *locatedSQL, defs *sqlFlagDefs, event string, changes []sqlFlagChange, wait bool, timeout time.Duration) error {
	name, v := l.name(), l.view()
	set := sqlFlagsSet(l.inst)
	var plan platform.Plan
	var differ []sqlFlagChange
	var changed, restarting, sessions, taken []string
	for _, c := range changes {
		res := l.resource() + "/flag/" + c.name
		value, isSet := set[c.name]
		from, to := sqlDefault, sqlDefault
		if isSet {
			from = cmp.Or(shownFlag(defs.version, c.name, value), "set")
		}
		if c.to != nil {
			to = cmp.Or(shownFlag(defs.version, c.name, c.to.Value), "set")
		}
		if isSet == (c.to != nil) && (!isSet || sameFlag(defs, value, c.to)) {
			plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: c.name, Desc: from})
			continue
		}
		differ = append(differ, c)
		changed = append(changed, fmt.Sprintf("%s %s -> %s", c.name, from, to))
		if defs.restarts(c.name) {
			restarting = append(restarting, c.name)
		}
		if sqlEngine(defs.version) == sqlMySQL && slices.Contains(sqlSessionFlags, c.name) {
			sessions = append(sessions, c.name)
		}
		if sqlEngine(defs.version) == sqlPostgres && c.to != nil && slices.Contains(sqlReplicaFlags, c.name) {
			taken = append(taken, c.name)
		}
		plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: c.name, Desc: from + " -> " + to})
	}
	if len(differ) == 0 {
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	// One request changes them all: the first step that changes sends it.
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
			as, err = l.patchFlags(ctx, defs, differ, wait, timeout)
			return as, l.startFirst(err)
		}
	}
	question := fmt.Sprintf("Change the database flags of Cloud SQL instance %s (%s)?", l.label(), strings.Join(changed, "; "))
	if len(restarting) > 0 && !v.Stopped {
		also := ""
		if len(v.Replicas) > 0 {
			also = "; its read replicas restart too"
		}
		rt.Infof("warning: this restarts Cloud SQL instance %s, for %s: its connections are closed and must be opened again%s", name, strings.Join(restarting, ", "), also)
		question = fmt.Sprintf("Restart Cloud SQL instance %s to change its database flags (%s)?", l.label(), strings.Join(changed, "; "))
	}
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, "the database flags of Cloud SQL instance "+name+" were not changed"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the change of the database flags of Cloud SQL instance %s is requested; `polyctl gcp sql operation list %s` shows how it goes", name, l.ref())
	}
	if len(sessions) > 0 && len(restarting) == 0 {
		rt.Infof("note: connections that are open keep the old value of %s until they connect again", strings.Join(sessions, ", "))
	}
	if len(v.Replicas) > 0 {
		var names []string
		for _, r := range v.Replicas {
			names = append(names, sqlNameOf(r))
		}
		rt.Infof("note: its read replicas have database flags of their own: %s", strings.Join(names, ", "))
		if len(taken) > 0 {
			rt.Infof("note: a read replica takes %s over from its primary when its own value is lower or not set", strings.Join(taken, ", "))
		}
	}
	return nil
}

// patchFlags changes flags of the instance. Cloud SQL replaces the whole
// list of them: it is read again first, and what is set by then and is not
// changed here is sent as it is. A flag that was changed since it was shown
// is left alone.
func (l *locatedSQL) patchFlags(ctx context.Context, defs *sqlFlagDefs, changes []sqlFlagChange, wait bool, timeout time.Duration) (platform.Change, error) {
	in, err := l.unchanged(ctx)
	if err != nil {
		return platform.Change{}, err
	}
	shown, now := sqlFlagsSet(l.inst), sqlFlagsSet(in)
	for _, c := range changes {
		a, was := shown[c.name]
		if b, is := now[c.name]; was != is || a != b {
			return platform.Change{}, l.meanwhile("got another value of the database flag " + c.name)
		}
	}
	var list []*sqladmin.DatabaseFlags
	settings := &sqladmin.Settings{ForceSendFields: []string{"DatabaseFlags"}}
	if in.Settings != nil {
		// Cloud SQL refuses the change when the settings are of a later
		// version by then.
		settings.SettingsVersion = in.Settings.SettingsVersion
		for _, f := range in.Settings.DatabaseFlags {
			if f == nil || slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return c.name == f.Name }) {
				continue
			}
			keep := &sqladmin.DatabaseFlags{Name: f.Name, Value: f.Value}
			if d := defs.find(f.Name); d != nil && d.Type != sqlFlagNone {
				keep.ForceSendFields = []string{"Value"}
			}
			list = append(list, keep)
		}
	}
	for _, c := range changes {
		if c.to != nil {
			list = append(list, c.to)
		}
	}
	settings.DatabaseFlags = list
	ch, err := l.c.patchSQLInstance(ctx, l.name(), settings, wait, timeout)
	var ge *googleapi.Error
	if errors.As(err, &ge) && ge.Code == http.StatusPreconditionFailed {
		return platform.Change{}, l.meanwhile("got other settings")
	}
	return ch, err
}
