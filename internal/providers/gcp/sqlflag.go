package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The flags of the database server of a Cloud SQL instance: which ones a
// version has, what each one takes, and which are set.

// The types of a flag, as the Cloud SQL Admin API writes them. The others,
// STRING among them, take a text.
const (
	sqlFlagBool  = "BOOLEAN"
	sqlFlagInt   = "INTEGER"
	sqlFlagFloat = "FLOAT"
	sqlFlagList  = "REPEATED_STRING"
	sqlFlagNone  = "NONE"
	sqlFlagZone  = "MYSQL_TIMEZONE_OFFSET"
)

// sqlDefault stands for the value of a flag that is not set: the API does
// not say which one that is.
const sqlDefault = "default"

// sqlSecretFlags hold a secret: their value is never shown.
var sqlSecretFlags = []string{"anon.salt"}

// sqlFlagUnits are the units of the flags that hold a time, which the API
// does not say. The ones of SQL Server have theirs in the name.
var sqlFlagUnits = map[string]map[string]time.Duration{
	sqlMySQL: {
		"wait_timeout": time.Second, "interactive_timeout": time.Second, "net_read_timeout": time.Second, "net_write_timeout": time.Second,
		"lock_wait_timeout": time.Second, "innodb_lock_wait_timeout": time.Second, "connect_timeout": time.Second,
		"max_execution_time": time.Millisecond,
	},
	sqlPostgres: {
		"idle_in_transaction_session_timeout": time.Millisecond, "lock_timeout": time.Millisecond, "deadlock_timeout": time.Millisecond,
		"log_min_duration_statement": time.Millisecond, "log_autovacuum_min_duration": time.Millisecond,
		"max_standby_archive_delay": time.Millisecond, "max_standby_streaming_delay": time.Millisecond,
		"wal_receiver_timeout": time.Millisecond, "wal_sender_timeout": time.Millisecond,
	},
}

// sqlCommonFlags come first when a terminal lists the flags.
var sqlCommonFlags = []string{"max_connections", "wait_timeout", "interactive_timeout", "idle_in_transaction_session_timeout", "lock_timeout",
	"innodb_buffer_pool_size", "work_mem", "long_query_time", "log_min_duration_statement", "slow_query_log",
	"max server memory (mb)", "user connections", "remote query timeout (s)"}

// sqlSessionFlags are the flags of MySQL a connection takes over when it is
// opened: a change does not reach the open ones.
var sqlSessionFlags = []string{"wait_timeout", "interactive_timeout", "net_read_timeout", "net_write_timeout", "lock_wait_timeout", "innodb_lock_wait_timeout", "max_execution_time"}

// sqlNoFlags are settings of PostgreSQL people look for that Cloud SQL has
// no flag for: a user or a database has them.
var sqlNoFlags = []string{"idle_session_timeout", "statement_timeout"}

// sqlFlagKey is what names of flags are compared by: case, "-" and spaces
// make no difference.
func sqlFlagKey(name string) string {
	return strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(name)))
}

// sqlFlagUnit is the unit of a flag that holds a time, 0 for the others.
func sqlFlagUnit(version, name string) time.Duration {
	return sqlFlagUnits[sqlEngine(version)][name]
}

// openFlag is the value of a flag as polyctl prints it: a secret is not.
func openFlag(name, value string) string {
	if slices.Contains(sqlSecretFlags, name) {
		return "(hidden)"
	}
	return value
}

// shownFlag writes the value of a flag for people: a time has its unit and,
// from a minute on, is there in words too: "600000ms (10m)".
func shownFlag(version, name, value string) string {
	value = openFlag(name, value)
	unit := sqlFlagUnit(version, name)
	n, err := strconv.ParseInt(value, 10, 64)
	if unit == 0 || err != nil || n <= 0 {
		return value
	}
	s := value + unitWord(unit)
	if n > int64(math.MaxInt64/unit) {
		return s
	}
	if d := time.Duration(n) * unit; d >= time.Minute || unit < time.Second && d >= time.Second {
		s += " (" + shortDuration(d) + ")"
	}
	return s
}

func unitWord(unit time.Duration) string {
	if unit == time.Second {
		return "s"
	}
	return "ms"
}

// shortDuration writes a duration without its zero parts: "10m", "8h".
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// sqlFlagDefs are the flags a version of a database server has.
type sqlFlagDefs struct {
	version string
	names   []string
	// byKey has every flag by its sqlFlagKey: some versions list one twice,
	// with the values of different minor versions.
	byKey map[string][]*sqladmin.Flag
}

func newSQLFlagDefs(version string, items []*sqladmin.Flag) *sqlFlagDefs {
	d := &sqlFlagDefs{version: version, byKey: map[string][]*sqladmin.Flag{}}
	for _, f := range items {
		if f == nil || f.Name == "" {
			continue
		}
		k := sqlFlagKey(f.Name)
		if len(d.byKey[k]) == 0 {
			d.names = append(d.names, f.Name)
		}
		d.byKey[k] = append(d.byKey[k], f)
	}
	slices.Sort(d.names)
	return d
}

// sqlFlagVersions are the versions to ask the flags of, the most exact one
// first: the flags of MySQL 8.0 differ between its minor versions. Cloud
// SQL does not know every name an instance has.
func sqlFlagVersions(installed, version string) (out []string) {
	if strings.HasPrefix(installed, "MYSQL_8_0_") {
		out = append(out, installed)
	}
	out = append(out, version)
	if parts := strings.Split(version, "_"); parts[0] == sqlMySQL && len(parts) > 3 {
		out = append(out, strings.Join(parts[:3], "_"))
	}
	return slices.Compact(out)
}

// sqlFlags reads the flags of a version (installed is the exact one of an
// instance, "" when there is none yet).
func (c *client) sqlFlags(ctx context.Context, installed, version string) (*sqlFlagDefs, error) {
	var last error
	for _, v := range sqlFlagVersions(installed, version) {
		call := c.sql.Flags.List().DatabaseVersion(v)
		c.asProject(call)
		res, err := call.Context(ctx).Do()
		if err == nil {
			return newSQLFlagDefs(version, res.Items), nil
		}
		last = c.sqlErr(err)
		var ge *googleapi.Error
		if !errors.As(err, &ge) || ge.Code != http.StatusBadRequest {
			break
		}
	}
	return nil, fmt.Errorf("the flags of %s could not be read: %w", version, last)
}

// flags reads the flags the version of the instance has.
func (l *locatedSQL) flags(ctx context.Context) (*sqlFlagDefs, error) {
	return l.c.sqlFlags(ctx, l.inst.DatabaseInstalledVersion, l.inst.DatabaseVersion)
}

// find is the flag called name: nil when the version has none.
func (d *sqlFlagDefs) find(name string) *sqladmin.Flag {
	if of := d.byKey[sqlFlagKey(name)]; len(of) > 0 {
		return of[0]
	}
	return nil
}

// restarts reports whether a change of a flag restarts the server. One that
// is not in the list is taken for one that does.
func (d *sqlFlagDefs) restarts(name string) bool {
	of := d.byKey[sqlFlagKey(name)]
	return len(of) == 0 || slices.ContainsFunc(of, func(f *sqladmin.Flag) bool { return f.RequiresRestart })
}

// unknown is the error about a name the version has no flag of.
func (d *sqlFlagDefs) unknown(arg, name string) error {
	if sqlEngine(d.version) == sqlPostgres && slices.Contains(sqlNoFlags, sqlFlagKey(name)) {
		return app.UsageErrf("%s: Cloud SQL has no flag %s for %s: a user has it instead, set in a SQL client with ALTER ROLE <user> SET %s = '10min'", arg, sqlFlagKey(name), d.version, sqlFlagKey(name))
	}
	near := ""
	if n := platform.Nearest(strings.ToLower(name), d.names); n != "" {
		near = ", did you mean " + n + "?"
	}
	return app.UsageErrf("%s: %s has no flag called %q%s", arg, d.version, name, cmp.Or(near, "; `polyctl gcp sql flag list <instance> <text>` finds one by a part of its name"))
}

// setting is the flag called name with a value, as the API takes it: the
// name and the value as Cloud SQL writes them. valued is false for a name
// given without one. arg names the input in messages.
func (d *sqlFlagDefs) setting(arg, name, value string, valued bool) (*sqladmin.DatabaseFlags, error) {
	of := d.byKey[sqlFlagKey(name)]
	if len(of) == 0 {
		return nil, d.unknown(arg, name)
	}
	name = of[0].Name
	switch none := of[0].Type == sqlFlagNone; {
	case none && valued:
		return nil, app.UsageErrf("%s: the flag %s takes no value: give its name alone", arg, name)
	case none:
		return &sqladmin.DatabaseFlags{Name: name}, nil
	case !valued:
		return nil, app.UsageErrf("%s: the flag %s needs a value, as <name>=<value>: %s", arg, name, d.takes(name))
	}
	for _, f := range of {
		if v, ok := sqlFlagValue(f, value, sqlFlagUnit(d.version, name)); ok {
			return &sqladmin.DatabaseFlags{Name: name, Value: v, ForceSendFields: []string{"Value"}}, nil
		}
	}
	return nil, app.UsageErrf("%s: %s=%s: the flag takes %s", arg, name, value, d.takes(name))
}

// sqlFlagValue reads a value of a flag and writes it as Cloud SQL does; ok
// is false for one the flag does not take. A flag that holds a time, in
// unit, takes a duration such as 10m too.
func sqlFlagValue(f *sqladmin.Flag, value string, unit time.Duration) (v string, ok bool) {
	v = strings.TrimSpace(value)
	switch f.Type {
	case sqlFlagBool:
		switch strings.ToLower(v) {
		case "on", "true", "yes", "1":
			return "on", true
		case "off", "false", "no", "0":
			return "off", true
		}
		return "", false
	case sqlFlagInt:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t, terr := time.ParseDuration(v)
			if unit == 0 || terr != nil || t%unit != 0 {
				return "", false
			}
			n = int64(t / unit)
		}
		in := n >= f.MinValue && (f.MaxValue == 0 || n <= f.MaxValue)
		return strconv.FormatInt(n, 10), in || slices.Contains(f.AllowedIntValues, n)
	case sqlFlagFloat:
		_, err := strconv.ParseFloat(v, 64)
		return v, err == nil
	case sqlFlagList:
		if len(f.AllowedStringValues) == 0 {
			return v, true
		}
		var words []string
		for _, w := range strings.Split(v, ",") {
			w, ok := sqlAllowed(f, w)
			if !ok {
				return "", false
			}
			words = append(words, w)
		}
		return strings.Join(words, ","), true
	}
	if len(f.AllowedStringValues) > 0 {
		return sqlAllowed(f, v)
	}
	return value, true
}

// sqlAllowed finds the value of a flag that v means: neither case nor the
// quotes some values of PostgreSQL have make a difference.
func sqlAllowed(f *sqladmin.Flag, v string) (string, bool) {
	bare := func(s string) string { return strings.ToLower(strings.Trim(strings.TrimSpace(s), `'"`)) }
	for _, a := range f.AllowedStringValues {
		if bare(a) == bare(v) {
			return a, true
		}
	}
	return "", false
}

// takes says in words what a flag takes: "1 to 100000", "on or off", "one of
// FILE, TABLE, NONE".
func (d *sqlFlagDefs) takes(name string) string {
	f := d.find(name)
	if f == nil {
		return "-"
	}
	switch f.Type {
	case sqlFlagBool:
		return "on or off"
	case sqlFlagInt:
		s := fmt.Sprintf("%d to %d", f.MinValue, f.MaxValue)
		if f.MaxValue == 0 || f.MaxValue == math.MaxInt64 {
			s = fmt.Sprintf("%d or more", f.MinValue)
		}
		if len(f.AllowedIntValues) > 0 {
			var also []string
			for _, n := range f.AllowedIntValues {
				also = append(also, strconv.FormatInt(n, 10))
			}
			s = strings.Join(also, ", ") + ", or " + s
		}
		if unit := sqlFlagUnit(d.version, f.Name); unit != 0 {
			s += " " + unitWord(unit)
		}
		return s
	case sqlFlagFloat:
		return "a number"
	case sqlFlagNone:
		return "no value"
	case sqlFlagZone:
		return "a time zone, such as +09:00"
	}
	// The flags of a version listed twice take the values of both.
	var words []string
	for _, f := range d.byKey[sqlFlagKey(name)] {
		for _, w := range f.AllowedStringValues {
			if w = strings.Trim(w, "'"); w != "" && !slices.Contains(words, w) {
				words = append(words, w)
			}
		}
	}
	switch {
	case len(words) == 0:
		return "a text"
	case f.Type == sqlFlagList:
		return "one or more of " + strings.Join(words, ", ")
	}
	return "one of " + strings.Join(words, ", ")
}

// sqlFlagsSet are the flags set on an instance, by name.
func sqlFlagsSet(in *sqladmin.DatabaseInstance) map[string]string {
	set := map[string]string{}
	if in == nil || in.Settings == nil {
		return set
	}
	for _, f := range in.Settings.DatabaseFlags {
		if f != nil && f.Name != "" {
			set[f.Name] = f.Value
		}
	}
	return set
}

// setFlags are the flags set on the instance.
func (l *locatedSQL) setFlags() []*sqladmin.DatabaseFlags {
	if l.inst.Settings == nil {
		return nil
	}
	return l.inst.Settings.DatabaseFlags
}

// sqlFlagWords writes flags as "name=value", one without a value by its
// name.
func sqlFlagWords(flags []*sqladmin.DatabaseFlags) (out []string) {
	for _, f := range flags {
		if f == nil {
			continue
		}
		if f.Value == "" && len(f.ForceSendFields) == 0 {
			out = append(out, f.Name)
			continue
		}
		out = append(out, f.Name+"="+openFlag(f.Name, f.Value))
	}
	return out
}
