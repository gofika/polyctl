package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/shellquote"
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
	// PrimaryValue is what the primary of a read replica of PostgreSQL has
	// the flag set to, for one the replica gets from it when its own value
	// is lower or not set.
	PrimaryValue *string `json:"primary_value,omitempty" yaml:"primary_value,omitempty"`
	// FromPrimary says that the replica gets that value: its own is lower,
	// or not set.
	FromPrimary bool `json:"from_primary,omitempty" yaml:"from_primary,omitempty"`
	// PrimaryFirst says that the read replica takes no value of the flag
	// before its primary has one. PrimaryDefault says that the primary has
	// its default, which a value of the replica is not to be below, and
	// which Cloud SQL does not tell.
	PrimaryFirst   bool `json:"primary_first,omitempty" yaml:"primary_first,omitempty"`
	PrimaryDefault bool `json:"primary_default,omitempty" yaml:"primary_default,omitempty"`
	// Primary is the name of that primary, for a flag that has one of the
	// four above.
	Primary string `json:"primary,omitempty" yaml:"primary,omitempty"`
	// Minimum and Maximum bound an INTEGER.
	Minimum *int64 `json:"minimum,omitempty" yaml:"minimum,omitempty"`
	Maximum *int64 `json:"maximum,omitempty" yaml:"maximum,omitempty"`
	// OtherValues are the whole numbers the flag takes besides the range
	// from Minimum to Maximum: a -1 that stands for no limit or for off
	// where the range is one of amounts of the unit, and the values Cloud
	// SQL lists by themselves. They are no amounts, and what bounds an
	// amount, the memory for one, does not bound them.
	OtherValues []int64 `json:"other_values,omitempty" yaml:"other_values,omitempty"`
	// MemoryMinimum and MemoryMaximum bound a flag that Cloud SQL allows a
	// share of the memory, on this instance: what Google documents for the
	// memory it has, as numbers of the unit of the flag. MemoryAbout says
	// that Google gives the two as about: a value is then warned of further
	// out, below MemoryWarnedBelow and above MemoryWarnedAbove.
	MemoryMinimum     *int64 `json:"memory_minimum,omitempty" yaml:"memory_minimum,omitempty"`
	MemoryMaximum     *int64 `json:"memory_maximum,omitempty" yaml:"memory_maximum,omitempty"`
	MemoryAbout       bool   `json:"memory_about,omitempty" yaml:"memory_about,omitempty"`
	MemoryWarnedBelow *int64 `json:"memory_warned_below,omitempty" yaml:"memory_warned_below,omitempty"`
	MemoryWarnedAbove *int64 `json:"memory_warned_above,omitempty" yaml:"memory_warned_above,omitempty"`
	// MemoryBelow is what Cloud SQL takes less than of such a flag on this
	// instance: all of its memory, as a number of the unit of the flag.
	MemoryBelow *int64 `json:"memory_below,omitempty" yaml:"memory_below,omitempty"`
	// MemoryTooSmall says that Cloud SQL does not take the flag on an
	// instance with as little memory as this one.
	MemoryTooSmall bool `json:"memory_too_small,omitempty" yaml:"memory_too_small,omitempty"`
	// InstanceMemoryMinimumMB is the least memory, in MB as the name of a
	// tier has it, an instance has to have for Cloud SQL to take the flag:
	// what MemoryTooSmall is about, on an instance with enough of it too.
	InstanceMemoryMinimumMB *int64   `json:"instance_memory_minimum_mb,omitempty" yaml:"instance_memory_minimum_mb,omitempty"`
	AllowedValues           []string `json:"allowed_values,omitempty" yaml:"allowed_values,omitempty"`
	RequiresRestart         bool     `json:"requires_restart" yaml:"requires_restart"`
	// Stopped says that the instance is stopped: a change of the flag then
	// restarts nothing, whatever RequiresRestart says.
	Stopped bool `json:"stopped,omitempty" yaml:"stopped,omitempty"`
	// Secret says that the flag holds a secret: Value is not what it is
	// set to.
	Secret bool `json:"secret,omitempty" yaml:"secret,omitempty"`
	// OverMemory and UnderMemory say that the value the flag is set to is
	// above or below what Google documents for the memory of this instance,
	// or, OverMemory, as much as that memory or more.
	OverMemory  bool `json:"over_memory,omitempty" yaml:"over_memory,omitempty"`
	UnderMemory bool `json:"under_memory,omitempty" yaml:"under_memory,omitempty"`
}

// flagView is one flag of the instance; set are the flags set on it, and gb
// is the memory it has.
func (l *locatedSQL) flagView(defs *sqlFlagDefs, name string, set map[string]string, gb float64) sqlFlagView {
	v := sqlFlagView{Name: name, Instance: l.name(), Profile: l.profile, Project: l.c.project, RequiresRestart: defs.restarts(name), Stopped: l.view().Stopped,
		Secret: slices.Contains(sqlSecretFlags, name)}
	if value, ok := set[name]; ok {
		if a, held := sqlMemoryAskOf(defs.version, name, value, gb); held {
			v.OverMemory, v.UnderMemory = a.over(), a.under()
		}
		value = openFlag(name, value)
		v.Value = &value
	}
	f := defs.find(name)
	if f == nil {
		return v
	}
	if v.Type = f.Type; f.Type == sqlFlagInt {
		// The range as the table has it in TAKES.
		least, apart := sqlWholeRange(f, sqlFlagUnit(defs.version, name))
		v.Minimum, v.OtherValues = &least, apart
		if f.MaxValue != 0 && f.MaxValue != math.MaxInt64 {
			v.Maximum = &f.MaxValue
		}
	}
	v.Unit = sqlFlagUnit(defs.version, name).word
	v.AllowedValues = f.AllowedStringValues
	// What the table has in TAKES for the memory of this instance.
	r := defs.memoryRange(name, gb)
	v.MemoryMinimum, v.MemoryMaximum, v.MemoryAbout = r.Minimum, r.Maximum, r.About
	v.MemoryWarnedBelow, v.MemoryWarnedAbove, v.MemoryBelow, v.MemoryTooSmall = r.WarnedBelow, r.WarnedAbove, r.Below, r.TooSmall
	v.InstanceMemoryMinimumMB = r.InstanceMB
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
every flag there is. <text> with --all lists what <text> alone does.`,
			`VALUE is "default" for a flag that is not set. Cloud SQL does not say
what the default is: a SQL client does, with SHOW GLOBAL VARIABLES of
MySQL or SHOW of PostgreSQL. RESTART says whether a change restarts the
instance ("not now" on a stopped one), and TAKES what the flag takes.`,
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
			// A read replica of PostgreSQL gets some flags from its primary:
			// those are listed with the ones that are set on it.
			primary, theirs, _ := l.primaryFlags(ctx, rt)
			has, _ := sqlTierOf(l.view().Tier)
			rows := []sqlFlagView{}
			for _, name := range flagNames(defs, set) {
				_, isSet := set[name]
				_, got := theirs[name]
				got = got && slices.Contains(sqlReplicaFlags, name)
				if (isSet || got || all || text != "") && strings.Contains(sqlFlagKey(name), text) {
					rows = append(rows, l.flagView(defs, name, set, has.gb))
				}
			}
			// The flag the text names comes before those that have it in
			// their names.
			slices.SortStableFunc(rows, func(a, b sqlFlagView) int {
				switch named := func(v sqlFlagView) bool { return sqlFlagKey(v.Name) == text }; {
				case named(a) && !named(b):
					return -1
				case named(b) && !named(a):
					return 1
				}
				return 0
			})
			over, first := primaryValues(rows, primary, theirs)
			what := output.CountOrNo(len(rows), "database flag", "database flags", "database flags")
			switch {
			case text != "":
				what += fmt.Sprintf(" of %s with %q in the name", l.inst.DatabaseVersion, strings.TrimSpace(args[1]))
			case all:
				what += " of " + l.inst.DatabaseVersion
			case len(over) > 0:
				what += " set on it or on its primary"
			default:
				what += " set"
			}
			title := fmt.Sprintf("%s, Cloud SQL instance %s %s", what, l.name(), l.target().Via())
			cut := false
			if err := rt.RenderTitled(title, rows, func() (g output.Grid) {
				g, cut = sqlFlagGrid(defs, rows, text, has.gb)
				return g
			}); err != nil {
				return err
			}
			// A value that is set is held against the memory, as one that
			// is to be set is.
			for _, v := range rows {
				if !v.OverMemory && !v.UnderMemory {
					continue
				}
				if a, held := sqlMemoryAskOf(defs.version, v.Name, set[v.Name], has.gb); held {
					rt.Infof("warning: %s", a.doubt(""))
				}
			}
			if cut {
				rt.Infof("note: a list of values that ends in \"...\" is cut short; `polyctl gcp sql flag list %s <name>` has the whole one of the flag called <name>", l.ref())
			}
			if len(over) > 0 {
				rt.Infof("note: %s, the primary of this read replica, has %s: Cloud SQL gives a read replica the value of its primary when its own is lower or not set", primary, strings.Join(over, ", "))
			}
			// A value set on the replica of a flag its primary has the
			// default of is what is set: the replica has that default
			// instead when it is higher, which the row cannot tell.
			var orDefault, shows []string
			for _, v := range rows {
				if v.PrimaryDefault && v.Value != nil {
					orDefault, shows = append(orDefault, v.Name+"="+*v.Value), append(shows, sqlShowFlag(defs.version, v.Name))
				}
			}
			switch len(orDefault) {
			case 0:
			case 1:
				rt.Infof("note: %s is the value set on this read replica; it has the default of its primary %s instead when that is higher, which Cloud SQL does not tell: %s in a SQL client on the replica shows what it has", orDefault[0], primary, shows[0])
			default:
				rt.Infof("note: %s are the values set on this read replica; of each it has the default of its primary %s instead when that is higher, which Cloud SQL does not tell: %s in a SQL client on the replica show what it has", strings.Join(orDefault, ", "), primary, strings.Join(shows, ", "))
			}
			if len(first) > 0 {
				as, of := "as it is", "a value of it"
				if len(first) > 1 {
					as, of = "as they are", "values of them"
				}
				rt.Infof("note: Cloud SQL leaves %s of this read replica %s until %s, its primary, has %s: `polyctl gcp sql flag set %s <name>=<value>` sets one there", strings.Join(first, ", "), as, primary, of, l.refOf(primary))
			}
			if len(rows) == 0 && text == "" && !all {
				rt.Infof("every flag has its default; `polyctl gcp sql flag list %s <text>` finds one by a part of its name, --all lists them", l.ref())
			}
			// RESTART is about an instance that runs.
			if l.view().Stopped && slices.ContainsFunc(rows, func(v sqlFlagView) bool { return v.RequiresRestart }) {
				rt.Infof("note: Cloud SQL instance %s is stopped: no change of a flag restarts it now, and it has a change from its next start; RESTART has `not now` for a flag that restarts an instance that runs", l.name())
			}
			// What "default" stands for is in the database, not in Cloud
			// SQL. A read replica that gets the value of its primary has
			// that one, which the row has.
			var unset []string
			for _, v := range rows {
				if v.Value == nil && !v.FromPrimary {
					unset = append(unset, v.Name)
				}
			}
			if len(unset) > 0 {
				rt.Infof("note: \"default\" is the value the server has by itself, which Cloud SQL does not tell; in a SQL client, %s", sqlShowFlags(defs.version, unset, text))
			}
			if text != "" {
				for _, name := range sqlNoFlagsOf(defs.version) {
					if strings.Contains(name, text) {
						rt.Infof("note: %s is no flag of Cloud SQL: %s", name, sqlNoFlagWords(name))
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "list every flag the version of the instance has, set or not; adds nothing to <text>")
	return cmd
}

// primaryValues gives the rows of a read replica of PostgreSQL the values
// its primary has of the flags a replica gets from it; theirs are the flags
// set on primary, which is "" for another instance and for a primary that
// cannot be read. over are those the replica gets: its own value is lower,
// or not set. One the primary has no value of says what that means for the
// replica; first are those it takes no value of before the primary has one.
func primaryValues(rows []sqlFlagView, primary string, theirs map[string]string) (over, first []string) {
	for i, v := range rows {
		value, set, gets := primaryValue(v.Name, v.Value, theirs)
		switch {
		case set:
			rows[i].PrimaryValue, rows[i].FromPrimary, rows[i].Primary = &value, gets, primary
			if gets {
				over = append(over, v.Name+"="+value)
			}
		case primary == "" || !slices.Contains(sqlReplicaFlags, v.Name):
		case slices.Contains(sqlParallelFlags, v.Name):
			rows[i].PrimaryFirst, rows[i].Primary = true, primary
			first = append(first, v.Name)
		default:
			rows[i].PrimaryDefault, rows[i].Primary = true, primary
		}
	}
	return over, first
}

// primaryValue is the value the primary of a read replica of PostgreSQL has
// of a flag a replica gets from it: theirs are the flags set on the primary,
// own is the value of the replica, nil when it has none. gets reports
// whether the replica gets it: its own value is lower, or not set.
func primaryValue(name string, own *string, theirs map[string]string) (value string, set, gets bool) {
	if value, set = theirs[name]; !set || !slices.Contains(sqlReplicaFlags, name) {
		return "", false, false
	}
	if own == nil {
		return value, true, true
	}
	a, errA := strconv.ParseInt(*own, 10, 64)
	b, errB := strconv.ParseInt(value, 10, 64)
	return value, true, errA == nil && errB == nil && a < b
}

// withPrimary writes the value of a flag of a read replica with the one its
// primary has, when the replica gets that one: "450 (its primary has 500)".
func withPrimary(defs *sqlFlagDefs, name, shown string, own *string, theirs map[string]string) string {
	if value, _, gets := primaryValue(name, own, theirs); gets {
		return shown + " (its primary has " + defs.words(name, value) + ")"
	}
	return shown
}

// primaryFlags reads the flags set on the primary of a read replica of
// PostgreSQL. ok is false for any other instance, and for a primary that
// cannot be read.
func (l *locatedSQL) primaryFlags(ctx context.Context, rt *app.Runtime) (primary string, set map[string]string, ok bool) {
	p, ok := l.primaryRead(ctx, rt)
	if !ok {
		return "", nil, false
	}
	return l.view().Primary, sqlFlagsSet(p), true
}

// primaryRead reads the primary of a read replica of PostgreSQL, which its
// flags are held against. ok is false for any other instance, and for a
// primary that cannot be read.
func (l *locatedSQL) primaryRead(ctx context.Context, rt *app.Runtime) (p *sqladmin.DatabaseInstance, ok bool) {
	v := l.view()
	if !v.Replica || v.Primary == "" || sqlEngine(l.inst.DatabaseVersion) != sqlPostgres {
		return nil, false
	}
	p, err := l.c.sqlInstance(ctx, v.Primary)
	if err != nil {
		rt.Verbosef("note: the database flags of the primary %s could not be read: %v", v.Primary, err)
		return nil, false
	}
	return p, true
}

// sqlShowFlags says with which statement a SQL client shows the values of
// the flags that are not set: that of the flag for one, and for several the
// one that shows every flag with text in its name ("": every flag).
func sqlShowFlags(version string, unset []string, text string) string {
	if len(unset) == 1 {
		return sqlShowFlag(version, unset[0]) + " shows it"
	}
	like := ""
	if text != "" {
		like = " LIKE '%" + text + "%'"
	}
	switch sqlEngine(version) {
	case sqlMySQL:
		return "SHOW GLOBAL VARIABLES" + like + " shows them"
	case sqlPostgres:
		if like == "" {
			return "SHOW ALL shows them"
		}
		return "SELECT name, setting, unit FROM pg_settings WHERE name" + like + " shows them"
	}
	return sqlShowFlag(version, "") + " shows them"
}

// sqlShowFlag is the statement that shows the value a flag has in the
// database.
func sqlShowFlag(version, name string) string {
	switch sqlEngine(version) {
	case sqlMySQL:
		return "SHOW GLOBAL VARIABLES LIKE '" + name + "'"
	case sqlPostgres:
		return "SHOW " + name
	}
	return "SELECT name, value_in_use FROM sys.configurations"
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

// sqlFlagGrid is the table of sql flag list. TAKES comes last: a long list
// of values then wraps by itself on a narrow terminal. It is whole for a
// flag that is the only one, or that text names; elsewhere a long one is
// cut short, which cut reports. A flag that is allowed a share of the
// memory has what that is with the gb of memory of the instance.
func sqlFlagGrid(defs *sqlFlagDefs, rows []sqlFlagView, text string, gb float64) (g output.Grid, cut bool) {
	g = output.Grid{Headers: []string{"NAME", "VALUE", "RESTART", "TAKES"}, Empty: "no database flags"}
	for _, v := range rows {
		value := sqlDefault
		if v.Value != nil {
			value = defs.words(v.Name, *v.Value)
		}
		// What a read replica gets from its primary is beside its own.
		if v.FromPrimary && v.PrimaryValue != nil {
			value += " (its primary has " + defs.words(v.Name, *v.PrimaryValue) + ")"
		}
		takes := defs.takes(v.Name)
		if short := valuePreview(takes); short != takes && len(rows) > 1 && sqlFlagKey(v.Name) != text {
			takes, cut = short, true
		}
		if here := defs.memoryTakes(v.Name, gb); here != "" {
			takes += "; " + here
		}
		// A read replica takes no value below that of its primary, and
		// of some flags none before its primary has one.
		switch {
		case v.PrimaryValue != nil:
			takes += "; " + *v.PrimaryValue + " or more on this read replica"
		case v.PrimaryFirst:
			takes += "; on this read replica once its primary has a value"
		case v.PrimaryDefault:
			takes += "; the default of its primary or more on this read replica"
		}
		// A stopped instance restarts for no change.
		restart := yesNo(v.RequiresRestart)
		if v.RequiresRestart && v.Stopped {
			restart = "not now"
		}
		g.Rows = append(g.Rows, []string{v.Name, value, restart, takes})
	}
	return g, cut
}

// sqlFlagChange is a flag to change: what it becomes, nil for its default.
type sqlFlagChange struct {
	name string
	to   *sqladmin.DatabaseFlags
	// said is what the brackets of a value copied from the list of a read
	// replica say that its primary has; nil for a value without them.
	said *string
}

func sqlFlagSetCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	var remove []string
	cmd := &cobra.Command{
		Use:   "set <instance> <name>=<value>...",
		Short: "Set database flags of an instance",
		Long: help(docSQLFlag,
			`Set database flags of a Cloud SQL instance; the other flags keep their
values, and --dry-run shows the old and the new ones. A name the version
does not have, or a value outside what Cloud SQL lists for the flag, is
exit code 2. A text it lists no values for is checked when it is sent.`,
			`A restart:
  Some flags take effect only once Cloud SQL has restarted the instance,
  which closes its connections: max_connections of PostgreSQL, not that
  of MySQL. "sql flag list" says which, and this command before it asks.
  --remove takes flags off with the same request: one restart at most.`,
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
		Args: func(cmd *cobra.Command, args []string) error {
			// --remove alone is a change too.
			if len(remove) > 0 {
				return app.MinArgsOrInteractive(rt, 1)(cmd, args)
			}
			return app.MinArgsOrInteractive(rt, 2)(cmd, args)
		},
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
			if len(specs) == 0 && len(remove) == 0 {
				name, err := l.askFlag(ctx, rt, defs)
				if err != nil {
					return err
				}
				specs = []string{name}
			}
			has, _ := sqlTierOf(l.view().Tier)
			var changes []sqlFlagChange
			for _, s := range specs {
				name, value, valued := strings.Cut(s, "=")
				if strings.TrimSpace(name) == "" {
					return app.UsageErrf("<name>=<value>: %q has no name before its value", s)
				}
				if f := defs.find(name); f != nil && !valued && f.Type != sqlFlagNone && rt.Interactive() {
					if value, err = l.askFlagValue(ctx, rt, defs, f); err != nil {
						return err
					}
					valued = true
				}
				f, err := defs.setting("<name>=<value>", name, value, valued, has.gb)
				if err != nil {
					return err
				}
				if slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return c.name == f.Name }) {
					return app.UsageErrf("<name>=<value>: the flag %s is given twice", f.Name)
				}
				c := sqlFlagChange{name: f.Name, to: f}
				if said, ok := sqlPrimarySaid(value); ok {
					c.said = &said
				}
				changes = append(changes, c)
			}
			off, err := l.flagsOff(defs, "--remove", remove)
			if err != nil {
				return err
			}
			for _, c := range off {
				if slices.ContainsFunc(changes, func(o sqlFlagChange) bool { return o.name == c.name }) {
					return app.UsageErrf("--remove: the flag %s is set by <name>=<value> too", c.name)
				}
			}
			return runSQLFlags(ctx, rt, l, defs, "gcp.sql.flag.set", append(changes, off...), wait, timeout)
		},
	}
	cmd.Flags().StringSliceVar(&remove, "remove", nil, "flags to give their defaults again with the same request, comma-separated; may stand alone")
	app.FlagValue(cmd.Flags(), "remove", "names")
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// flagsOff are the changes that take the flags called names off the
// instance: each one by the name it is set with, and one that is not set by
// the name its version has. A name of neither is a typo; arg names the
// input in its message.
func (l *locatedSQL) flagsOff(defs *sqlFlagDefs, arg string, names []string) (changes []sqlFlagChange, err error) {
	set := sqlFlagsSet(l.inst)
	for _, name := range names {
		// No name at all: a comma too many, as a rule.
		if strings.TrimSpace(name) == "" {
			return nil, app.UsageErrf("%s: one of the names is empty: a comma too many, or a variable that has no value", arg)
		}
		own := ""
		for s := range set {
			if sqlFlagKey(s) == sqlFlagKey(name) {
				own = s
			}
		}
		if own == "" {
			f := defs.find(name)
			if f == nil {
				return nil, defs.unknown(arg, name)
			}
			own = f.Name
		}
		if !slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return c.name == own }) {
			changes = append(changes, sqlFlagChange{name: own})
		}
	}
	return changes, nil
}

func sqlFlagRemoveCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "remove <instance> <name>...",
		Short: "Give database flags of an instance their defaults again",
		Long: help(docSQLFlag,
			`Take database flags of a Cloud SQL instance off: each one has the default
of Cloud SQL again. On a read replica, a flag it gets from its primary,
such as max_connections, has the value of the primary. The other flags
keep their values. A flag that is not set is reported unchanged.`,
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
				primary, theirs, _ := l.primaryFlags(ctx, rt)
				var opts []prompt.Option
				for _, name := range flagNames(&sqlFlagDefs{}, set) {
					mark := ""
					if l.primaryBar(name, primary, theirs) != nil {
						mark = sqlPrimaryFirst
					}
					opts = append(opts, prompt.Option{Label: l.flagLabel(defs, name, set, theirs, mark), Value: name})
				}
				// One the replica keeps as it is says why, and the list comes
				// again.
				for barred := true; barred; {
					if names, err = rt.ChooseMany(app.Choice{Title: "Database flags of " + l.titled() + " to give their defaults again", Options: opts, Arg: "<name>",
						What: "database flag set on " + l.name()}); err != nil {
						return err
					}
					barred = false
					for _, name := range names {
						if bar := l.primaryBar(name, primary, theirs); bar != nil {
							rt.Infof("%s", plainUsage(bar).Error())
							barred = true
						}
					}
				}
			}
			changes, err := l.flagsOff(defs, "<name>", names)
			if err != nil {
				return err
			}
			return runSQLFlags(ctx, rt, l, defs, "gcp.sql.flag.remove", changes, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// flagLabel is a flag in a list to choose from. theirs are the flags set on
// the primary of a read replica: a value the replica gets is beside its own.
// mark, when there is one, says why the flag cannot be set, where another
// flag says whether it restarts the instance, which a stopped one does not.
func (l *locatedSQL) flagLabel(defs *sqlFlagDefs, name string, set, theirs map[string]string, mark string) string {
	value, own := sqlDefault, (*string)(nil)
	if v, ok := set[name]; ok {
		value, own = defs.words(name, v), &v
	}
	value = withPrimary(defs, name, value, own, theirs)
	if mark == "" && defs.restarts(name) && !l.view().Stopped {
		mark = "restarts the instance"
	}
	return prompt.Cells(name, value, mark)
}

// What the list of flags says beside one the instance takes no value of:
// short, as the rows are wide.
const (
	sqlNeedsMemory  = "needs more memory"
	sqlPrimaryFirst = "set on its primary first"
)

// flagBar says why the instance takes no value of a flag, whatever that
// is: one Cloud SQL takes with more memory only, and on a read replica one
// that its primary, whose flags are theirs, has to have a value of first
// ("": no primary that could be read). mark is that in a word or two for a
// list; nil when the flag can be set. arg names the input in the message.
func (l *locatedSQL) flagBar(arg, name, primary string, theirs map[string]string) (mark string, err error) {
	has, _ := sqlTierOf(l.view().Tier)
	if err := sqlTooSmall(arg, name, has.gb, "Cloud SQL instance "+l.name()); err != nil {
		return sqlNeedsMemory, err
	}
	if err := l.primaryBar(name, primary, theirs); err != nil {
		return sqlPrimaryFirst, err
	}
	return "", nil
}

// primaryBar is the error about a flag of a read replica that Cloud SQL
// leaves as it is, set or taken off: one its primary, whose flags are
// theirs, has to have a value of first. nil for another flag, and without a
// primary that could be read ("").
func (l *locatedSQL) primaryBar(name, primary string, theirs map[string]string) error {
	if _, set := theirs[name]; primary == "" || set || !slices.Contains(sqlParallelFlags, name) {
		return nil
	}
	return app.UsageErrf("%s is not set on %s, the primary of the read replica %s, and Cloud SQL then leaves the one of the replica as it is: set it on the primary first, with `polyctl gcp sql flag set %s %s=<value>`", name, primary, l.name(), l.refOf(primary), name)
}

// askFlag chooses the flag to set on a terminal: those that are set first,
// then the ones people change most, then the rest. One the instance takes
// no value of is marked; chosen all the same, it says why, and the list
// comes again.
func (l *locatedSQL) askFlag(ctx context.Context, rt *app.Runtime, defs *sqlFlagDefs) (string, error) {
	const arg = "<name>=<value>"
	set := sqlFlagsSet(l.inst)
	primary, theirs, _ := l.primaryFlags(ctx, rt)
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
	// What people look for among the flags and is none comes after the
	// ones they change most, and says where it is set.
	none := sqlNoFlagsOf(defs.version)
	var opts []prompt.Option
	for i, name := range names {
		if rank(name) == len(sqlCommonFlags) && (i == 0 || rank(names[i-1]) < len(sqlCommonFlags)) {
			for _, n := range none {
				opts = append(opts, prompt.Option{Label: prompt.Cells(n, "no flag", "a user or a database has it"), Value: n})
			}
		}
		mark, _ := l.flagBar(arg, name, primary, theirs)
		opts = append(opts, prompt.Option{Label: l.flagLabel(defs, name, set, theirs, mark), Value: name})
	}
	// One that is no flag says where it is set, and the list comes again.
	for {
		name, err := rt.Choose(app.Choice{Title: "Database flag of " + l.titled() + " to set", Arg: arg, Options: opts, What: "database flag"})
		if err != nil {
			return name, err
		}
		_, bar := l.flagBar(arg, name, primary, theirs)
		switch {
		case slices.Contains(none, name):
			rt.Infof("Cloud SQL has no flag %s: %s", name, sqlNoFlagWords(name))
		case bar != nil:
			rt.Infof("%s", strings.TrimPrefix(plainUsage(bar).Error(), arg+": "))
		default:
			return name, nil
		}
	}
}

// askFlagValue asks for the value of a flag on a terminal. On a read replica
// of PostgreSQL it takes no value below that of the primary: Cloud SQL would
// not either.
func (l *locatedSQL) askFlagValue(ctx context.Context, rt *app.Runtime, defs *sqlFlagDefs, f *sqladmin.Flag) (string, error) {
	floor, primary, known, err := l.replicaFloor(ctx, rt, f.Name)
	if err != nil {
		return "", err
	}
	// A flag Cloud SQL does not take with the memory there is says so
	// before a value is asked for.
	has, _ := sqlTierOf(l.view().Tier)
	if err := sqlTooSmall("<name>=<value>", f.Name, has.gb, "Cloud SQL instance "+l.name()); err != nil {
		return "", err
	}
	now, isSet := sqlFlagsSet(l.inst)[f.Name]
	shown := sqlDefault
	if isSet {
		shown = defs.words(f.Name, now)
	}
	title := fmt.Sprintf("%s of %s (now %s)", f.Name, l.titled(), shown)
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
	takes := defs.takesOn(f.Name, has.gb)
	switch {
	case known:
		takes += fmt.Sprintf("; %d or more on this read replica, as its primary %s has %d", floor, primary, floor)
	case primary != "":
		takes += fmt.Sprintf("; the default of its primary %s or more on this read replica", primary)
	}
	// A text is taken as it is typed: the spaces at its ends are part of
	// it, as they are in an argument. A secret is not shown again, so that
	// spaces at its ends would never be seen: it is taken without them.
	ask, typed := rt.AskInput, strings.TrimSpace
	if defs.text(f.Name) && !slices.Contains(sqlSecretFlags, f.Name) {
		ask, typed = rt.AskText, func(s string) string { return s }
		takes += ", taken as it is typed, with the spaces at its ends"
	}
	return ask("<value>", title+": "+takes, "", func(s string) error {
		to, err := defs.setting("--value", f.Name, typed(s), true, has.gb)
		if err != nil {
			return plainUsage(err)
		}
		// What the brackets of a pasted value say of the primary is held
		// against what it has, as it is for an argument.
		if said, ok := sqlPrimarySaid(typed(s)); ok && primary != "" {
			if err := l.saidOfPrimary(defs, "--value", to, said, primary, strconv.FormatInt(floor, 10), known); err != nil {
				return plainUsage(err)
			}
		}
		// The value there is changes nothing, whatever it is.
		if isSet && sameFlag(defs, now, to) {
			return nil
		}
		if n, err := strconv.ParseInt(to.Value, 10, 64); known && err == nil && n < floor {
			return fmt.Errorf("%d or more: its primary %s has %d", floor, primary, floor)
		}
		_, _, err = l.flagMemory("--value", defs, to)
		return plainUsage(err)
	})
}

// flagMemory is what a value of a flag that holds memory asks of the
// instance. A value Cloud SQL cannot take with the memory there is, is an
// error; arg names the input in its message. ok is false for another flag.
func (l *locatedSQL) flagMemory(arg string, defs *sqlFlagDefs, to *sqladmin.DatabaseFlags) (a sqlMemoryAsk, ok bool, err error) {
	has, _ := sqlTierOf(l.view().Tier)
	return sqlFlagMemory(arg, defs.version, to, has.gb, "Cloud SQL instance "+l.name())
}

// sameFlag reports whether a flag that is set to value is what it is to
// become.
func sameFlag(defs *sqlFlagDefs, value string, to *sqladmin.DatabaseFlags) bool {
	if value == to.Value {
		return true
	}
	// Written another way: ON, true.
	now, err := defs.setting("", to.Name, value, len(to.ForceSendFields) > 0, 0)
	if err != nil {
		return false
	}
	// 1.50 is 1.5.
	if f := defs.find(to.Name); f != nil && f.Type == sqlFlagFloat {
		a, okA := sqlFloat(now.Value)
		b, okB := sqlFloat(to.Value)
		return okA && okB && a == b
	}
	// The members of a set of MySQL in another order are that set.
	if sqlEngine(defs.version) == sqlMySQL && slices.Contains(sqlSetFlags, to.Name) {
		return sqlSameSet(now.Value, to.Value)
	}
	return now.Value == to.Value
}

// primaryOf reads the flags set on the primary when one of the changes is of
// a flag a read replica of PostgreSQL gets from it: primary is "" for other
// changes, another instance, and a primary that cannot be read.
func (l *locatedSQL) primaryOf(ctx context.Context, rt *app.Runtime, changes []sqlFlagChange) (primary string, theirs map[string]string) {
	if !slices.ContainsFunc(changes, func(c sqlFlagChange) bool { return slices.Contains(sqlReplicaFlags, c.name) }) {
		return "", nil
	}
	primary, theirs, _ = l.primaryFlags(ctx, rt)
	return primary, theirs
}

// sqlInEffect is the value a read replica has of a flag it gets from its
// primary, which has their: the higher of that and own, the value of the
// replica, nil when it has none. It is "" when one of them is no number.
func sqlInEffect(own *string, their string) string {
	t, err := strconv.ParseInt(their, 10, 64)
	if err != nil {
		return ""
	}
	if own == nil {
		return their
	}
	o, err := strconv.ParseInt(*own, 10, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(max(o, t), 10)
}

// sqlValueOf is the value a flag is to get, nil for one that is taken off.
func sqlValueOf(to *sqladmin.DatabaseFlags) *string {
	if to == nil {
		return nil
	}
	return &to.Value
}

// saidOfPrimary refuses a value whose brackets say that the primary has
// another value of the flag than it has now: has when set is true, its
// default otherwise. The list the value is from is out of date then, and
// what the replica gets from its primary is no longer what was read there.
// arg names the input in the message.
func (l *locatedSQL) saidOfPrimary(defs *sqlFlagDefs, arg string, to *sqladmin.DatabaseFlags, said, primary, has string, set bool) error {
	if !set && strings.EqualFold(said, sqlDefault) {
		return nil
	}
	if was, err := defs.setting("", to.Name, said, true, 0); set && err == nil && was.Value == has {
		return nil
	}
	now := "its default of " + to.Name
	if set {
		now = to.Name + "=" + defs.words(to.Name, has)
	}
	return app.UsageErrf("%s: %s=%s (its primary has %s): %s, the primary of the read replica %s, has %s now, not the %s the brackets say: the value is from a list that is out of date; give it alone, %s, when it is still the one meant", arg, to.Name, to.Value, said, primary, l.name(), now, said, to.Value)
}

// checkSaid holds what the brackets of the values of changes say of the
// primary against theirs, the flags set on it. A primary that could not be
// read, "", leaves them unchecked.
func (l *locatedSQL) checkSaid(defs *sqlFlagDefs, changes []sqlFlagChange, primary string, theirs map[string]string) error {
	if primary == "" {
		return nil
	}
	for _, c := range changes {
		if c.said == nil || c.to == nil {
			continue
		}
		has, set := theirs[c.name]
		if err := l.saidOfPrimary(defs, "<name>=<value>", c.to, *c.said, primary, has, set); err != nil {
			return err
		}
	}
	return nil
}

// checkReplicaFlags refuses a value of a flag of a read replica of PostgreSQL
// that Cloud SQL does not take: one below that of its primary, whose flags
// are theirs. A primary that could not be read, "", leaves it to Cloud SQL.
// byDefault are the flags the primary has its default of: what a value is
// not to be below is then not known here.
func (l *locatedSQL) checkReplicaFlags(changes []sqlFlagChange, primary string, theirs map[string]string) (byDefault []string, err error) {
	if primary == "" {
		return nil, nil
	}
	for _, c := range changes {
		if !slices.Contains(sqlReplicaFlags, c.name) {
			continue
		}
		// One the primary has to have first is left as it is, whether it
		// gets a value or is taken off.
		if err := l.primaryBar(c.name, primary, theirs); err != nil {
			return nil, err
		}
		if c.to == nil {
			continue
		}
		value, set := theirs[c.name]
		n, err := strconv.ParseInt(c.to.Value, 10, 64)
		if err != nil {
			continue
		}
		switch m, err := strconv.ParseInt(value, 10, 64); {
		case set && err == nil && n < m:
			return nil, app.UsageErrf("%s=%d is below the %d of %s, the primary of the read replica %s: Cloud SQL takes a value on a replica that is that of its primary or higher", c.name, n, m, primary, l.name())
		case !set:
			byDefault = append(byDefault, c.name)
		}
	}
	return byDefault, nil
}

// replicaFloor is the lowest value Cloud SQL takes of a flag on a read
// replica of PostgreSQL, that of its primary: primary is "" when there is
// none, for another flag or instance. known is false for a primary that has
// its default, which Cloud SQL does not tell. A flag the primary must have
// first is an error.
func (l *locatedSQL) replicaFloor(ctx context.Context, rt *app.Runtime, name string) (floor int64, primary string, known bool, err error) {
	if !slices.Contains(sqlReplicaFlags, name) {
		return 0, "", false, nil
	}
	primary, theirs, ok := l.primaryFlags(ctx, rt)
	if !ok {
		return 0, "", false, nil
	}
	if err := l.primaryBar(name, primary, theirs); err != nil {
		return 0, "", false, err
	}
	value, set := theirs[name]
	if floor, err = strconv.ParseInt(value, 10, 64); !set || err != nil {
		return 0, primary, false, nil
	}
	return floor, primary, true, nil
}

// runSQLFlags reports what changes, says what a restart means, confirms the
// change and applies it.
func runSQLFlags(ctx context.Context, rt *app.Runtime, l *locatedSQL, defs *sqlFlagDefs, event string, changes []sqlFlagChange, wait bool, timeout time.Duration) error {
	name, v := l.name(), l.view()
	set := sqlFlagsSet(l.inst)
	engine := sqlEngine(defs.version)
	var plan platform.Plan
	var differ []sqlFlagChange
	var restarting, sessions, unset, doubts, unlisted []string
	// lost are the flags whose value is a secret that the change takes
	// away: nothing here can set it again.
	var lost []string
	// changed are the flags that change: the name, the value each one has
	// and the one it gets, in words.
	var changed [][3]string
	var before []*sqladmin.DatabaseFlags
	var allAttrs []map[string]string
	// same are the flags that have the value already: the report says so
	// of the value that was shown.
	var same []string
	// stay are the notes of the flags of a read replica whose value in
	// effect is that of its primary before the change and after it.
	var stay []string
	// A read replica of PostgreSQL gets some flags from its primary: what
	// that has is beside a value of the replica that is lower or not set.
	primary, theirs := l.primaryOf(ctx, rt, changes)
	// A value pasted from a list that is out of date changes nothing, in a
	// preview either: what its brackets say of the primary is not so.
	if err := l.checkSaid(defs, changes, primary, theirs); err != nil {
		return err
	}
	memory, _ := sqlTierOf(v.Tier)
	for _, c := range changes {
		res := l.resource() + "/flag/" + c.name
		value, isSet := set[c.name]
		from, to, own := sqlDefault, sqlDefault, (*string)(nil)
		// The report has the values as Cloud SQL has them; one that is not
		// set, the default, has none.
		attrs := map[string]string{}
		// from and to are numbers of the unit of the flag.
		unit := sqlFlagUnit(defs.version, c.name).word
		if unit != "" {
			attrs["unit"] = unit
		}
		if isSet {
			from, own = defs.words(c.name, value), &value
			attrs["from"] = openFlag(c.name, value)
		}
		from = withPrimary(defs, c.name, from, own, theirs)
		if c.to != nil {
			to = defs.words(c.name, c.to.Value)
			attrs["to"] = openFlag(c.name, c.to.Value)
		} else {
			// Taken off a read replica, the flag is that of its primary.
			to = withPrimary(defs, c.name, to, nil, theirs)
		}
		their, has, _ := primaryValue(c.name, own, theirs)
		if has {
			attrs["primary_value"], attrs["primary"] = their, primary
		}
		// The primary has its default, which Cloud SQL does not tell: what
		// the replica has, with a value of its own or without one, is that
		// default when it is the higher one.
		byPrimary := !has && primary != "" && slices.Contains(sqlReplicaFlags, c.name) && !slices.Contains(sqlParallelFlags, c.name)
		if byPrimary {
			attrs["primary_default"], attrs["primary"] = "true", primary
		}
		if v.Stopped {
			attrs["stopped"] = "true"
		}
		// from and to of a secret are not its values.
		secret := slices.Contains(sqlSecretFlags, c.name)
		if secret {
			attrs["secret"] = "true"
		}
		if isSet == (c.to != nil) && (!isSet || sameFlag(defs, value, c.to)) {
			// A script reads the value there is, as after a change: the one
			// Cloud SQL has, however it was written here.
			var unchanged map[string]string
			if isSet {
				unchanged = map[string]string{"from": attrs["from"], "to": attrs["from"]}
				if unit != "" {
					unchanged["unit"] = unit
				}
			}
			if has && unchanged == nil {
				unchanged = map[string]string{}
			}
			if has {
				unchanged["primary_value"], unchanged["primary"] = their, primary
			}
			if byPrimary {
				if unchanged == nil {
					unchanged = map[string]string{}
				}
				unchanged["primary_default"], unchanged["primary"] = "true", primary
			}
			if secret && unchanged != nil {
				unchanged["secret"] = "true"
			}
			// A value the instance has is held against its memory as one it
			// is to get: the warning is the unchanged, and nothing is refused.
			if isSet {
				if sqlIsAmount(value) {
					defs.memoryRange(c.name, memory.gb).attrs(unchanged)
				}
				if a, held := sqlMemoryAskOf(defs.version, c.name, value, memory.gb); held {
					if doubt := a.doubt(""); doubt != "" {
						doubts = append(doubts, doubt+"; "+name+" has that value already")
					}
					if a.over() {
						unchanged["over_memory"] = "true"
					}
					if a.under() {
						unchanged["under_memory"] = "true"
					}
				}
			}
			plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: c.name, Desc: from, Attrs: unchanged})
			same = append(same, c.name)
			continue
		}
		// A value that holds memory, against the memory of the instance.
		if c.to != nil {
			a, ok, err := l.flagMemory("<name>=<value>", defs, c.to)
			if err != nil {
				return err
			}
			if doubt := a.doubt("the change"); ok && doubt != "" {
				doubts = append(doubts, doubt)
			}
			if ok && a.over() {
				attrs["over_memory"] = "true"
			}
			if ok && a.under() {
				attrs["under_memory"] = "true"
			}
			// What the value is held against, as the list has it: a
			// script that reads over_memory reads from where on. A -1 is
			// no amount, and is held against nothing.
			if sqlIsAmount(c.to.Value) {
				defs.memoryRange(c.name, memory.gb).attrs(attrs)
			}
		}
		differ = append(differ, c)
		desc := from + " -> " + to
		changed = append(changed, [3]string{c.name, from, to})
		restarts := defs.restarts(c.name) && !v.Stopped
		attrs["restart"] = strconv.FormatBool(restarts)
		if len(v.Replicas) > 0 {
			attrs["replicas"], attrs["replicas_restart"] = strings.Join(l.replicaNames(), ","), strconv.FormatBool(restarts)
		}
		if restarts {
			restarting = append(restarting, c.name)
			desc += "; restarts the instance"
		}
		// A read replica has the higher of its own value and that of its
		// primary. A change of its own value that leaves that as it is
		// changes what is set and nothing the database does, which the
		// values on the two sides of the arrow do not tell.
		if has && sqlInEffect(own, their) == sqlInEffect(sqlValueOf(c.to), their) {
			attrs["in_effect_unchanged"] = "true"
			note := fmt.Sprintf("this leaves what %s has of %s as it is: the %s of its primary %s, before the change and after it; what changes is the value set on %s itself", name, c.name, their, primary, name)
			if restarts {
				note += ", and the restart is for that alone"
			}
			stay = append(stay, note)
		}
		if engine == sqlMySQL && slices.Contains(sqlSessionFlags, c.name) {
			sessions = append(sessions, c.name)
		}
		// A value Cloud SQL lists nothing of is held against nothing here.
		if c.to != nil && defs.unlisted(c.name) != "" {
			unlisted = append(unlisted, c.name)
			attrs["unchecked"] = "true"
		}
		// What takes the change back: the value it had, or none.
		switch {
		case !isSet:
			unset = append(unset, c.name)
		case secret && value != "":
			lost = append(lost, c.name)
			attrs["from_lost"] = "true"
		default:
			was := &sqladmin.DatabaseFlags{Name: c.name, Value: value}
			if f := defs.find(c.name); f == nil || f.Type != sqlFlagNone {
				was.ForceSendFields = []string{"Value"}
			}
			before = append(before, was)
		}
		allAttrs = append(allAttrs, attrs)
		plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: c.name, Desc: desc, Attrs: attrs})
	}
	if len(differ) == 0 {
		for _, doubt := range doubts {
			rt.Infof("warning: %s", doubt)
		}
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	byDefault, err := l.checkReplicaFlags(differ, primary, theirs)
	if err != nil {
		return err
	}
	// Open connections of MySQL keep what they took when they were opened,
	// unless a restart closes them.
	reconnect := len(sessions) > 0 && len(restarting) == 0 && !v.Stopped
	for i, c := range differ {
		// One request changes them all, and restarts the instance when one
		// of them takes a restart: the row of a flag that takes none says
		// so too, as a script may read that row alone.
		allAttrs[i]["request_restart"] = strconv.FormatBool(len(restarting) > 0)
		// So do its read replicas, which restart with it.
		if len(v.Replicas) > 0 {
			allAttrs[i]["request_replicas_restart"] = strconv.FormatBool(len(restarting) > 0)
		}
		if reconnect && slices.Contains(sessions, c.name) {
			allAttrs[i]["reconnect"] = "true"
		}
		if slices.Contains(byDefault, c.name) {
			allAttrs[i]["primary_default"], allAttrs[i]["primary"] = "true", primary
		}
	}
	// The row of a flag that is as asked says what the request does too:
	// the others restart the instance all the same, and a script may read
	// that row alone.
	for i := range plan.Steps {
		if plan.Steps[i].Action != platform.Unchanged {
			continue
		}
		attrs := maps.Clone(plan.Steps[i].Attrs)
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs["request_restart"] = strconv.FormatBool(len(restarting) > 0)
		if len(v.Replicas) > 0 {
			attrs["request_replicas_restart"] = strconv.FormatBool(len(restarting) > 0)
		}
		if v.Stopped {
			attrs["stopped"] = "true"
		}
		plan.Steps[i].Attrs = attrs
	}
	// The read replicas of PostgreSQL follow the primary in some flags:
	// each one is read, and the report names those that take the change
	// over and those that have a value of their own, which stays.
	follows, replicas := l.replicasFollowing(ctx, rt, differ)
	for i, c := range differ {
		f, ok := follows[c.name]
		if !ok {
			continue
		}
		// The values the replicas have of their own are in the report too,
		// each after the name of its replica.
		var own, locked, orDefault, values []string
		for _, r := range l.replicaNames() {
			for _, k := range slices.Concat(f.own, f.lower) {
				if k.replica == r {
					values = append(values, k.replica+":"+k.value)
				}
			}
		}
		for _, k := range f.own {
			own = append(own, k.replica)
		}
		// Taken off the primary, a flag that Cloud SQL leaves as it is on a
		// replica until its primary has a value can be changed there no
		// more. Another one stays as it is unless the default the primary
		// then has is higher, which Cloud SQL does not tell: what the
		// replica has after the change is not known here.
		switch {
		case c.to == nil && slices.Contains(sqlParallelFlags, c.name):
			locked = own
		case c.to == nil:
			own, orDefault = nil, own
		}
		for key, names := range map[string][]string{"replicas_follow": f.follow, "replicas_own_value": own, "replicas_own_or_default": orDefault, "replicas_locked": locked, "replicas_values": values, "replicas_unread": replicas.unread} {
			if len(names) > 0 {
				allAttrs[i][key] = strings.Join(names, ",")
			}
		}
	}
	// A value of a read replica below that of its primary cannot be set
	// again, which is said before the question. The replica has the value
	// of its primary all the same: what takes a new value back takes the
	// flag off, which gives it that one again.
	var gone, regained []string
	before = slices.DeleteFunc(before, func(f *sqladmin.DatabaseFlags) bool {
		their, _, lower := primaryValue(f.Name, &f.Value, theirs)
		if !lower {
			return false
		}
		i := slices.IndexFunc(differ, func(c sqlFlagChange) bool { return c.name == f.Name })
		allAttrs[i]["from_lost"] = "true"
		note := fmt.Sprintf("%s=%s cannot be set on %s again after this change while its primary %s has %s: Cloud SQL takes a value on a read replica that is that of its primary or higher", f.Name, f.Value, name, v.Primary, their)
		if differ[i].to != nil {
			unset = append(unset, f.Name)
			note += fmt.Sprintf("; %s has the %s of its primary now, and has it again when the flag is taken off", name, their)
			regained = append(regained, fmt.Sprintf("going back takes %s off %s, which then has the %s of its primary %s again, as before this change", f.Name, name, their, v.Primary))
		} else {
			regained = append(regained, fmt.Sprintf("%s of %s is the %s of its primary %s, as before this change: there is nothing to take back", f.Name, name, their, v.Primary))
		}
		gone = append(gone, note)
		return true
	})
	// What a preview does not show: whether the server takes a value that
	// Cloud SQL lists nothing of.
	if note := defs.uncheckedNote(unlisted, "when the change is made"); note != "" {
		rt.Infof("note: %s", note)
	}
	// One request changes them all: the first step that changes sends it.
	sent, as, n := false, platform.Change{}, 0
	for i := range plan.Steps {
		if plan.Steps[i].Action != platform.Updated {
			continue
		}
		attrs, off := allAttrs[n], differ[n].to == nil
		n++
		// Taken off a read replica, the flag is that of its primary again.
		// While that one has its default, what the replica then has is not
		// known here, nor whether Cloud SQL takes its value again.
		switch value, has, _ := primaryValue(plan.Steps[i].ID, nil, theirs); {
		case !off:
		case has:
			rt.Infof("note: without a value of its own, %s gets %s=%s from its primary %s", name, plan.Steps[i].ID, value, v.Primary)
		case attrs["primary_default"] == "true":
			id := plan.Steps[i].ID
			rt.Infof("note: without a value of its own, %s has its default of %s, or that of its primary %s when that is higher: Cloud SQL tells neither, and a SQL client shows what it has with SHOW %s; it takes %s=%s on %s again while that is the value of %s or higher",
				name, id, v.Primary, id, id, attrs["from"], name, v.Primary)
		}
		plan.Steps[i].Apply = func(ctx context.Context) (platform.Change, error) {
			if sent {
				return withAttrs(as, attrs), nil
			}
			sent = true
			var err error
			as, err = l.patchFlags(ctx, defs, differ, same, primary, theirs, replicas, wait, timeout)
			return withAttrs(as, attrs), l.startFirst(err)
		}
	}
	// One flag is asked about in a sentence; several are listed first, a
	// line each.
	first := changed[0]
	question := fmt.Sprintf("Change the database flag %s of Cloud SQL instance %s from %s to %s?", first[0], l.label(), first[1], first[2])
	restart := fmt.Sprintf("Restart Cloud SQL instance %s to change its database flag %s from %s to %s?", l.label(), first[0], first[1], first[2])
	declined := "the database flag " + first[0] + " of Cloud SQL instance " + name + " was not changed"
	if len(changed) > 1 {
		question = fmt.Sprintf("Change these %d database flags of Cloud SQL instance %s?", len(changed), l.label())
		restart = fmt.Sprintf("Restart Cloud SQL instance %s to change these %d database flags?", l.label(), len(changed))
		declined = "the database flags of Cloud SQL instance " + name + " were not changed"
		if !rt.DryRun() && !rt.Flags.Yes {
			rt.Infof("database flags of Cloud SQL instance %s to change:", name)
			for _, c := range changed {
				rt.Infof("  %s from %s to %s", c[0], c[1], c[2])
			}
		}
	}
	if len(restarting) > 0 {
		also := ""
		if len(v.Replicas) > 0 {
			also = "; its read replicas restart too"
		}
		rt.Infof("warning: this restarts Cloud SQL instance %s, for %s: its connections are closed and must be opened again%s", name, strings.Join(restarting, ", "), also)
		question = restart
	}
	for _, doubt := range doubts {
		rt.Infof("warning: %s", doubt)
	}
	if v.Stopped {
		l.noteStaysStopped(rt)
	}
	// A secret that is replaced or taken off is gone from Cloud SQL, and
	// polyctl has shown it nowhere.
	for _, name := range lost {
		rt.Infof("note: the value %s has now is a secret, which polyctl does not show: no command here sets it again after this change, so keep it where you can find it again", name)
	}
	for _, note := range gone {
		rt.Infof("note: %s", note)
	}
	for _, note := range stay {
		rt.Infof("note: %s", note)
	}
	for _, name := range byDefault {
		rt.Infof("note: Cloud SQL takes a %s on a read replica that is that of its primary or higher; %s has its default, which a SQL client shows with SHOW %s", name, primary, name)
	}
	if reconnect {
		rt.Infof("note: connections that are open keep the old value of %s until they connect again", strings.Join(sessions, ", "))
	}
	if len(v.Replicas) > 0 {
		rt.Infof("note: its read replicas have database flags of their own: %s", strings.Join(l.replicaNames(), ", "))
	}
	for _, c := range differ {
		f, ok := follows[c.name]
		if !ok {
			continue
		}
		for _, note := range l.followNotes(c, f, replicas.unread) {
			rt.Infof("note: %s", note)
		}
	}
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, declined); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the change of the database flags of Cloud SQL instance %s is requested; `polyctl gcp sql operation list %s` shows how it goes", name, l.ref())
	}
	for _, note := range regained {
		rt.Infof("note: %s", note)
	}
	// One command takes the change back, and so with one restart at most:
	// the flags that restarted the instance restart it on the way back too.
	back := "to go back"
	if len(restarting) > 0 {
		back += ", with a restart like this one"
	}
	switch {
	case len(before) > 0 && len(unset) > 0:
		rt.Infof("%s: polyctl gcp sql flag set %s %s --remove %s", back, l.ref(), shellquote.Join(sqlFlagWords(before)...), shellquote.Join(strings.Join(unset, ",")))
	case len(before) > 0:
		rt.Infof("%s: polyctl gcp sql flag set %s %s", back, l.ref(), shellquote.Join(sqlFlagWords(before)...))
	case len(unset) > 0:
		rt.Infof("%s: polyctl gcp sql flag remove %s %s", back, l.ref(), shellquote.Join(unset...))
	}
	// What goes back has no secret: its value was shown nowhere.
	for _, name := range lost {
		rt.Infof("note: to have the %s of before again, set it with the value you kept: polyctl gcp sql flag set %s %s=<value>", name, l.ref(), shellquote.Join(name))
	}
	return nil
}

// flagMoved names the first of the flags called names that in, the instance
// read again, has not as it had them when it was shown: "" when it has
// them all so.
func (l *locatedSQL) flagMoved(in *sqladmin.DatabaseInstance, names []string) string {
	return flagDiffers(sqlFlagsSet(l.inst), sqlFlagsSet(in), names)
}

// flagDiffers names the first of the flags called names that is not set in
// now as it was in shown: "" when all of them are.
func flagDiffers(shown, now map[string]string, names []string) string {
	for _, name := range names {
		a, was := shown[name]
		if b, is := now[name]; was != is || a != b {
			return name
		}
	}
	return ""
}

// primaryMoved names the first of the flags called names that the primary
// of a read replica has not as it had them when the replica was shown:
// theirs are the flags it had, which the values of the replica were held
// against. "" when it has them all so, for flags a replica does not get
// from it, and without a primary that could be read (""). p is the primary
// as it is by then, nil when it was not read.
func (l *locatedSQL) primaryMoved(ctx context.Context, primary string, theirs map[string]string, names []string) (name string, p *sqladmin.DatabaseInstance, err error) {
	names = slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !slices.Contains(sqlReplicaFlags, name) })
	if primary == "" || len(names) == 0 {
		return "", nil, nil
	}
	p, err = l.c.sqlInstance(ctx, primary)
	if err != nil {
		return "", nil, sqlMoved{fmt.Errorf("%s, the primary of the read replica %s, could not be read again, and nothing was changed: %w", primary, l.name(), err)}
	}
	return flagDiffers(theirs, sqlFlagsSet(p), names), p, nil
}

// primaryUnmoved reads the primary of this read replica again, as
// primaryMoved does, before something is sent that was held against its
// flags: an error says which flag the primary has another value of by now,
// and what that is. With a tier, the one the primary had when something
// was said of its memory, a primary that got another size is an error too.
func (l *locatedSQL) primaryUnmoved(ctx context.Context, primary string, theirs map[string]string, names []string, tier string) error {
	switch name, p, err := l.primaryMoved(ctx, primary, theirs, names); {
	case err != nil:
		return err
	case name != "":
		return sqlMoved{fmt.Errorf("%s, the primary of the read replica %s, got another value of the database flag %s meanwhile%s: nothing was changed; run the command again", primary, l.name(), name, flagNow(l.inst.DatabaseVersion, name, sqlFlagsSet(p)))}
	case tier != "" && p != nil && (p.Settings == nil || p.Settings.Tier != tier):
		return sqlMoved{fmt.Errorf("%s, the primary of the read replica %s, got another size meanwhile%s: nothing was changed; run the command again", primary, l.name(), sizeNow(p))}
	}
	return nil
}

// sqlKept is a read replica with the value it has of a flag.
type sqlKept struct{ replica, value string }

// sqlFollow is what the read replicas of a primary of PostgreSQL do with a
// flag of sqlReplicaFlags that changes on it: follow are those that take
// the change over, own those that have a value of their own, which stays.
// lower are the ones among follow that have a value of their own too, a
// lower one, which the change takes the place of.
type sqlFollow struct {
	follow []string
	own    []sqlKept
	lower  []sqlKept
}

// sqlReplicasRead are the flags the read replicas of an instance had when
// they were read, by replica: set those called names, which something was
// said of. unread are the replicas that could not be read.
type sqlReplicasRead struct {
	set    map[string]map[string]string
	names  []string
	unread []string
}

// replicasFollowing reads the read replicas of a primary of PostgreSQL when
// the changes are of flags they take over from it, and says what each one
// does with them, by flag. A replica follows a value when its own is lower
// or not set, and the default when it has none of its own.
func (l *locatedSQL) replicasFollowing(ctx context.Context, rt *app.Runtime, changes []sqlFlagChange) (by map[string]sqlFollow, read sqlReplicasRead) {
	for _, c := range changes {
		if slices.Contains(sqlReplicaFlags, c.name) {
			read.names = append(read.names, c.name)
		}
	}
	replicas := l.replicaNames()
	if len(read.names) == 0 || len(replicas) == 0 || sqlEngine(l.inst.DatabaseVersion) != sqlPostgres {
		return nil, sqlReplicasRead{}
	}
	by, read.set = map[string]sqlFollow{}, map[string]map[string]string{}
	for _, r := range replicas {
		in, err := l.c.sqlInstance(ctx, r)
		if err != nil {
			rt.Verbosef("note: the database flags of the read replica %s could not be read: %v", r, err)
			read.unread = append(read.unread, r)
			continue
		}
		read.set[r] = sqlFlagsSet(in)
	}
	for _, c := range changes {
		if !slices.Contains(read.names, c.name) {
			continue
		}
		var f sqlFollow
		for _, r := range replicas {
			set, ok := read.set[r]
			if !ok {
				continue
			}
			switch value, isSet := set[c.name]; {
			case !isSet:
				f.follow = append(f.follow, r)
			case c.to != nil && sqlLower(value, c.to.Value):
				f.follow, f.lower = append(f.follow, r), append(f.lower, sqlKept{replica: r, value: value})
			default:
				f.own = append(f.own, sqlKept{replica: r, value: value})
			}
		}
		by[c.name] = f
	}
	return by, read
}

// sqlLower reports whether the value a of a flag is a lower number than b.
func sqlLower(a, b string) bool {
	x, errX := strconv.ParseInt(a, 10, 64)
	y, errY := strconv.ParseInt(b, 10, 64)
	return errX == nil && errY == nil && x < y
}

// replicasUnmoved reads the read replicas again that something was said
// of, before a change of their primary is sent: an error names the first
// that has another value of one of the flags by now, or cannot be read.
func (l *locatedSQL) replicasUnmoved(ctx context.Context, read sqlReplicasRead) error {
	for _, r := range l.replicaNames() {
		shown, ok := read.set[r]
		if !ok {
			continue
		}
		in, err := l.c.sqlInstance(ctx, r)
		if err != nil {
			return sqlMoved{fmt.Errorf("%s, a read replica of %s, could not be read again, and nothing was changed: %w", r, l.name(), err)}
		}
		now := sqlFlagsSet(in)
		if name := flagDiffers(shown, now, read.names); name != "" {
			return sqlMoved{fmt.Errorf("%s, a read replica of %s, got another value of the database flag %s meanwhile%s: nothing was changed; run the command again", r, l.name(), name, flagNow(l.inst.DatabaseVersion, name, now))}
		}
	}
	return nil
}

// followNotes say what the read replicas do with a flag that changes on
// their primary: which ones take the change over, and which ones keep a
// value of their own. unread are those that could not be read, which get
// the rule instead.
func (l *locatedSQL) followNotes(c sqlFlagChange, f sqlFollow, unread []string) (notes []string) {
	one := func(names []string) (who, has, their string) {
		if len(names) == 1 {
			return "its read replica " + names[0], "has", "its"
		}
		return "its read replicas " + strings.Join(names, ", "), "have", "their"
	}
	off := c.to == nil
	// The replicas that take the change over: those that have not set the
	// flag in one sentence, and each one that has a lower value of its own
	// in another, with that value, which the change takes the place of.
	unset := slices.DeleteFunc(slices.Clone(f.follow), func(r string) bool {
		return slices.ContainsFunc(f.lower, func(k sqlKept) bool { return k.replica == r })
	})
	if len(unset) > 0 {
		who, has, _ := one(unset)
		if off {
			notes = append(notes, fmt.Sprintf("%s %s not set %s, and %s the default again too", who, has, c.name, has))
		} else {
			notes = append(notes, fmt.Sprintf("%s %s %s=%s from it too: %s not set the flag", who, map[string]string{"has": "gets", "have": "get"}[has], c.name, c.to.Value, map[string]string{"has": "it has", "have": "they have"}[has]))
		}
	}
	for _, k := range f.lower {
		notes = append(notes, fmt.Sprintf("its read replica %s gets %s=%s from it too: its own value of %s is lower", k.replica, c.name, c.to.Value, k.value))
	}
	for _, k := range f.own {
		switch {
		case !off:
			notes = append(notes, fmt.Sprintf("its read replica %s keeps %s=%s of its own, which is not lower", k.replica, c.name, k.value))
		case slices.Contains(sqlParallelFlags, c.name):
			notes = append(notes, fmt.Sprintf("its read replica %s has %s=%s of its own, and Cloud SQL leaves that as it is while %s has no value of the flag: to change it, do that before this change, with `polyctl gcp sql flag set %s %s=<value>` or `polyctl gcp sql flag remove %s %s`",
				k.replica, c.name, k.value, l.name(), l.refOf(k.replica), c.name, l.refOf(k.replica), c.name))
		default:
			notes = append(notes, fmt.Sprintf("its read replica %s keeps %s=%s of its own, unless the default %s has then is higher, which the replica takes over", k.replica, c.name, k.value, l.name()))
		}
	}
	if len(unread) > 0 {
		who, _, _ := one(unread)
		rule := "a read replica takes " + c.name + " over from its primary when its own value is lower or not set"
		if off {
			rule = "a read replica that has not set " + c.name + " itself has the default again too"
		}
		notes = append(notes, who+" could not be read: "+rule)
	}
	return notes
}

// patchFlags changes flags of the instance. Cloud SQL replaces the whole
// list of them: it is read again first, and what is set by then and is not
// changed here is sent as it is. A flag that was changed since it was shown
// is left alone, and so is one that holds memory when the instance got
// another size since, and one of a read replica whose primary, which had
// theirs when the replica was shown, has another value of it by now.
func (l *locatedSQL) patchFlags(ctx context.Context, defs *sqlFlagDefs, changes []sqlFlagChange, same []string, primary string, theirs map[string]string, replicas sqlReplicasRead, wait bool, timeout time.Duration) (platform.Change, error) {
	in, err := l.unchanged(ctx)
	if err != nil {
		return platform.Change{}, err
	}
	var names []string
	for _, c := range changes {
		names = append(names, c.name)
		// A value that was held against the memory is held against the
		// one that was shown.
		if c.to == nil || sqlInstanceFromAPI(in).Tier == l.view().Tier {
			continue
		}
		if _, held, _ := l.flagMemory("", defs, c.to); held {
			return platform.Change{}, l.meanwhile("got another size", sizeNow(in))
		}
	}
	// The report says of the flags that are left as they are that they
	// have the value already: they are read again with the ones that change.
	shown := append(slices.Clone(names), same...)
	if name := l.flagMoved(in, shown); name != "" {
		return platform.Change{}, l.meanwhile("got another value of the database flag "+name, flagNow(defs.version, name, sqlFlagsSet(in)))
	}
	// The read replicas were named, with what a restart or the change
	// means for them.
	now := &locatedSQL{c: l.c, profile: l.profile, inst: in, byProject: l.byProject}
	if has, had := now.replicaNames(), l.replicaNames(); !sqlSameSet(strings.Join(has, ","), strings.Join(had, ",")) {
		return platform.Change{}, l.meanwhile("has other read replicas", ", which are "+cmp.Or(strings.Join(has, ", "), "none")+" now")
	}
	// What a read replica takes was held against the flags of its primary.
	if err := l.primaryUnmoved(ctx, primary, theirs, shown, ""); err != nil {
		return platform.Change{}, err
	}
	// What the read replicas do with a flag was said of the values they
	// had.
	if err := l.replicasUnmoved(ctx, replicas); err != nil {
		return platform.Change{}, err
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
		return platform.Change{}, l.meanwhile("got other settings", "")
	}
	return ch, err
}
