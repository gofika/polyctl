package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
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

// sqlNoRange goes with what a flag takes that is a number with a fraction:
// which numbers those are, Cloud SQL says when the flag is changed.
const sqlNoRange = " (Cloud SQL lists no range)"

// sqlNoValues goes with what a flag takes that is a text Cloud SQL lists no
// values of: what is typed is sent, and the server says whether it takes it.
const sqlNoValues = " (Cloud SQL lists no values)"

// sqlDefault stands for the value of a flag that is not set: the API does
// not say which one that is.
const sqlDefault = "default"

// sqlSecretFlags hold a secret: their value is never shown.
var sqlSecretFlags = []string{"anon.salt"}

// sqlUnit is the unit of a flag that holds a time or a size: one of it is
// time long or has size bytes. The zero value is that of the other flags.
type sqlUnit struct {
	word string
	time time.Duration
	size int64
}

var (
	unitSecond = sqlUnit{word: "s", time: time.Second}
	unitMilli  = sqlUnit{word: "ms", time: time.Millisecond}
	unitByte   = sqlUnit{word: "B", size: 1}
	unitKB     = sqlUnit{word: "KB", size: 1 << 10}
	unitPage   = sqlUnit{word: "8KB", size: 8 << 10}
	unitMB     = sqlUnit{word: "MB", size: 1 << 20}
)

// sqlFlagUnits are the units of the flags of MySQL and PostgreSQL that hold
// a time or a size: the API does not have them. Those of MySQL are the
// Unit rows of the system variables in its reference manual (8.0, 8.4 and
// 9.7), those of PostgreSQL what its documentation takes a value without a
// unit as, and those of the flags Cloud SQL adds what Google's pages about
// the flags say. A flag in microseconds, minutes or days has none here.
var sqlFlagUnits = map[string]map[string]sqlUnit{
	sqlMySQL: {
		"wait_timeout": unitSecond, "interactive_timeout": unitSecond, "net_read_timeout": unitSecond, "net_write_timeout": unitSecond,
		"lock_wait_timeout": unitSecond, "innodb_lock_wait_timeout": unitSecond, "connect_timeout": unitSecond,
		"replica_net_timeout": unitSecond, "slave_net_timeout": unitSecond, "slow_launch_time": unitSecond, "flush_time": unitSecond,
		"binlog_expire_logs_seconds": unitSecond, "long_query_time": unitSecond, "information_schema_stats_expiry": unitSecond,
		"innodb_flush_log_at_timeout": unitSecond, "performance_schema_max_digest_sample_age": unitSecond,
		"max_execution_time": unitMilli, "innodb_old_blocks_time": unitMilli, "innodb_replication_delay": unitMilli,
		"replica_checkpoint_period": unitMilli, "slave_checkpoint_period": unitMilli, "cloudsql_mysql_audit_log_write_period": unitMilli,
		"innodb_autoextend_increment": unitMB, "innodb_buffer_pool_size": unitByte, "innodb_log_buffer_size": unitByte,
		"innodb_log_file_size": unitByte, "innodb_redo_log_capacity": unitByte,
		"join_buffer_size": unitByte, "sort_buffer_size": unitByte, "read_buffer_size": unitByte, "read_rnd_buffer_size": unitByte, "key_buffer_size": unitByte,
		"tmp_table_size": unitByte, "max_heap_table_size": unitByte, "temptable_max_ram": unitByte, "temptable_max_mmap": unitByte,
		"max_allowed_packet": unitByte, "max_binlog_size": unitByte,
		"binlog_cache_size": unitByte, "binlog_stmt_cache_size": unitByte, "max_binlog_cache_size": unitByte, "max_binlog_stmt_cache_size": unitByte,
		"bulk_insert_buffer_size": unitByte, "myisam_sort_buffer_size": unitByte, "myisam_max_sort_file_size": unitByte, "myisam_mmap_size": unitByte,
		"myisam_data_pointer_size": unitByte, "key_cache_block_size": unitByte, "preload_buffer_size": unitByte,
		"innodb_buffer_pool_chunk_size": unitByte, "innodb_ddl_buffer_size": unitByte, "innodb_sort_buffer_size": unitByte,
		"innodb_ft_cache_size": unitByte, "innodb_ft_total_cache_size": unitByte, "innodb_ft_result_cache_limit": unitByte,
		"innodb_log_write_ahead_size": unitByte, "innodb_max_undo_log_size": unitByte, "innodb_online_alter_log_max_size": unitByte,
		"connection_memory_limit": unitByte, "connection_memory_chunk_size": unitByte, "connection_memory_status_limit": unitByte,
		"global_connection_memory_limit": unitByte, "global_connection_memory_status_limit": unitByte,
		"histogram_generation_max_mem_size": unitByte, "optimizer_trace_max_mem_size": unitByte, "parser_max_mem_size": unitByte,
		"range_optimizer_max_mem_size": unitByte, "cloudsql_vector_max_mem_size": unitByte,
		"thread_stack": unitByte, "regexp_stack_limit": unitByte, "net_buffer_length": unitByte, "rpl_read_size": unitByte,
		"replica_pending_jobs_size_max": unitByte, "slave_pending_jobs_size_max": unitByte,
		"query_alloc_block_size": unitByte, "query_prealloc_size": unitByte, "range_alloc_block_size": unitByte,
		"transaction_alloc_block_size": unitByte, "transaction_prealloc_size": unitByte,
		"group_concat_max_len": unitByte, "max_sort_length": unitByte, "max_length_for_sort_data": unitByte, "max_digest_length": unitByte,
		"performance_schema_max_digest_length": unitByte, "performance_schema_max_sql_text_length": unitByte,
		"performance_schema_session_connect_attrs_size": unitByte,
	},
	sqlPostgres: {
		"idle_in_transaction_session_timeout": unitMilli, "lock_timeout": unitMilli, "deadlock_timeout": unitMilli,
		"log_min_duration_statement": unitMilli, "log_autovacuum_min_duration": unitMilli,
		"max_standby_archive_delay": unitMilli, "max_standby_streaming_delay": unitMilli,
		"wal_receiver_timeout": unitMilli, "wal_sender_timeout": unitMilli,
		"auto_explain.log_min_duration": unitMilli, "bgwriter_delay": unitMilli, "wal_writer_delay": unitMilli,
		"autovacuum_vacuum_cost_delay": unitMilli, "vacuum_cost_delay": unitMilli, "client_connection_check_interval": unitMilli,
		"checkpoint_timeout": unitSecond, "autovacuum_naptime": unitSecond, "checkpoint_warning": unitSecond,
		"tcp_keepalives_idle": unitSecond, "tcp_keepalives_interval": unitSecond, "plv8.execution_timeout": unitSecond,
		"max_stack_depth": unitKB, "max_slot_wal_keep_size": unitMB, "plv8.memory_limit": unitMB,
		"work_mem": unitKB, "maintenance_work_mem": unitKB, "autovacuum_work_mem": unitKB, "logical_decoding_work_mem": unitKB,
		"temp_file_limit": unitKB, "log_temp_files": unitKB, "gin_pending_list_limit": unitKB,
		"shared_buffers": unitPage, "effective_cache_size": unitPage, "temp_buffers": unitPage, "wal_buffers": unitPage,
		"backend_flush_after": unitPage, "bgwriter_flush_after": unitPage, "checkpoint_flush_after": unitPage, "wal_writer_flush_after": unitPage,
		"min_parallel_index_scan_size": unitPage, "min_parallel_table_scan_size": unitPage,
		"max_wal_size": unitMB, "min_wal_size": unitMB,
		"wal_decode_buffer_size": unitByte, "track_activity_query_size": unitByte,
		"log_parameter_max_length": unitByte, "log_parameter_max_length_on_error": unitByte,
	},
}

// sqlServerUnits are the units the flags of SQL Server have in their names:
// "max server memory (mb)".
var sqlServerUnits = map[string]sqlUnit{"(s)": unitSecond, "(b)": unitByte, "(kb)": unitKB, "(mb)": unitMB}

// sqlCommonFlags come first when a terminal lists the flags.
var sqlCommonFlags = []string{"max_connections", "wait_timeout", "interactive_timeout", "idle_in_transaction_session_timeout", "lock_timeout",
	"innodb_buffer_pool_size", "work_mem", "long_query_time", "log_min_duration_statement", "slow_query_log",
	"max server memory (mb)", "user connections", "remote query timeout (s)"}

// sqlReplicaFlags are the flags of PostgreSQL a read replica takes over from
// its primary when its own value is lower or not set.
var sqlReplicaFlags = []string{"max_connections", "max_locks_per_transaction", "max_parallel_maintenance_workers", "max_parallel_workers", "max_parallel_workers_per_gather",
	"max_prepared_transactions", "max_wal_senders", "max_worker_processes"}

// sqlParallelFlags are those of sqlReplicaFlags that a read replica keeps
// as they are for as long as its primary has the default.
var sqlParallelFlags = []string{"max_parallel_maintenance_workers", "max_parallel_workers", "max_parallel_workers_per_gather"}

// sqlNoFlags are settings of PostgreSQL people look for that Cloud SQL has
// no flag for: a user or a database has them.
var sqlNoFlags = []string{"idle_session_timeout", "statement_timeout"}

// sqlNoFlagsOf are the sqlNoFlags a version has: idle_session_timeout came
// with PostgreSQL 14.
func sqlNoFlagsOf(version string) []string {
	if sqlEngine(version) != sqlPostgres {
		return nil
	}
	if major, _ := strconv.Atoi(strings.Split(strings.TrimPrefix(version, sqlPostgres+"_"), "_")[0]); major < 14 {
		return sqlNoFlags[1:]
	}
	return sqlNoFlags
}

// sqlNoFlagWords says where a setting that is no flag is set instead.
func sqlNoFlagWords(name string) string {
	return fmt.Sprintf("a user or a database has it instead, set in a SQL client with ALTER ROLE <user> SET %s = '10min' or ALTER DATABASE <database> SET %s = '10min'", name, name)
}

// sqlFlagKey is what names of flags are compared by: case, "-" and spaces
// make no difference.
func sqlFlagKey(name string) string {
	return strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(name)))
}

// sqlFlagUnit is the unit of a flag that holds a time or a size.
func sqlFlagUnit(version, name string) sqlUnit {
	if sqlEngine(version) == sqlSQLServer {
		return sqlServerUnits[name[strings.LastIndex(name, " ")+1:]]
	}
	if version == "POSTGRES_9_6" && strings.HasSuffix(name, "_wal_size") {
		return sqlUnit{} // 16MB there, not the 1MB of the later versions.
	}
	return sqlFlagUnits[sqlEngine(version)][name]
}

// openFlag is the value of a flag as polyctl prints it: a secret is not.
func openFlag(name, value string) string {
	if slices.Contains(sqlSecretFlags, name) {
		return "(hidden)"
	}
	return value
}

// sqlQuoted reports whether a value is written in quotes for people: one
// that is empty, one that reads like the word for a flag that is not set,
// and a text a shell would not take as it is, one with spaces, quotes, a $
// or the like in it, which nobody would see or could type back as shown.
func sqlQuoted(value string) bool {
	return value == sqlDefault || shellquote.Arg(value) != value
}

// text reports whether the flag called name takes any text: the spaces and
// the quotes of one are part of it.
func (d *sqlFlagDefs) text(name string) bool {
	of := d.byKey[sqlFlagKey(name)]
	for _, f := range of {
		switch f.Type {
		case sqlFlagBool, sqlFlagInt, sqlFlagFloat, sqlFlagList, sqlFlagNone, sqlFlagZone:
			return false
		}
		if len(f.AllowedStringValues) > 0 {
			return false
		}
	}
	return len(of) > 0
}

// shownFlag writes the value of a flag for people: a time and a size have
// their unit and, when that is far from how one says it, are there in words
// too: "600000ms (10m)", "5368709120B (5GB)". A number with a fraction has
// the unit alone: "1.5s". A text is in quotes where sqlQuoted says so, as
// a shell takes it: ' %m $zone ' is that text in an argument too.
func shownFlag(version, name, value string) string {
	if value != "" && sqlQuoted(value) && !slices.Contains(sqlSecretFlags, name) {
		return shellquote.Quote(value)
	}
	value = openFlag(name, value)
	unit := sqlFlagUnit(version, name)
	n, err := strconv.ParseInt(value, 10, 64)
	if f, ok := sqlFloat(value); unit.word != "" && err != nil && ok && f > 0 {
		return unit.of(value)
	}
	if unit.word == "" || err != nil || n <= 0 {
		return value
	}
	s, words := unit.of(value), unit.words(n)
	if words != "" && words != s {
		s += " (" + words + ")"
	}
	return s
}

// words writes the value a flag is set to for people, as shownFlag does:
// "set" for a flag that takes none, and in quotes a text that is empty or
// that reads like the word for a flag that is not set: ”, 'default'.
func (d *sqlFlagDefs) words(name, value string) string {
	if f := d.find(name); value == "" && (f == nil || f.Type == sqlFlagNone) {
		return "set"
	}
	if value == "" || value == sqlDefault {
		return shellquote.Quote(value)
	}
	return shownFlag(d.version, name, value)
}

// of writes a number of the unit: "600s", "2 x 8KB".
func (u sqlUnit) of(n string) string {
	if u == unitPage {
		return n + " x " + u.word
	}
	return n + u.word
}

// words says how long or how large n of the unit is: "10m", "5GB"; "" when
// the number itself says it. What it says can be typed as the value, and is
// then n again; a size that reads as no short number says "about".
func (u sqlUnit) words(n int64) string {
	if u.time != 0 {
		if n > int64(math.MaxInt64/u.time) {
			return ""
		}
		if d := time.Duration(n) * u.time; d >= time.Minute || u.time < time.Second && d >= time.Second {
			return shortDuration(d)
		}
		return ""
	}
	if n > math.MaxInt64/u.size {
		return "about " + sizeAbout(float64(n)*float64(u.size))
	}
	words, _, exact := sizeWords(n * u.size)
	if !exact {
		return "about " + words
	}
	return words
}

var sizeUnits = []string{"B", "KB", "MB", "GB", "TB"}

// sizeWords writes a number of bytes for people, in the unit i of sizeUnits.
// exact says that the words are that number and none near it: the largest
// unit it is one or more of, with three decimals at most, "2.625GB", or a
// whole number of the unit below that, up to five digits, "1500MB". Any
// other number is rounded to a decimal of the largest unit.
func sizeWords(bytes int64) (words string, i int, exact bool) {
	for i = len(sizeUnits) - 1; i > 0 && bytes < 1<<(10*i); i-- {
	}
	if words, exact = sizeIn(bytes, i); exact {
		return words, i, true
	}
	if below := int64(1) << (10 * (i - 1)); bytes%below == 0 && bytes/below < 100000 {
		return strconv.FormatInt(bytes/below, 10) + sizeUnits[i-1], i - 1, true
	}
	return sizeAbout(float64(bytes)), i, false
}

// sizeIn writes a number of bytes in the unit i of sizeUnits: ok is false
// for one that is no number of it with three decimals at most.
func sizeIn(bytes int64, i int) (words string, ok bool) {
	one := int64(1) << (10 * i)
	rest := bytes % one
	if rest*1000%one != 0 {
		return "", false
	}
	words = strconv.FormatInt(bytes/one, 10)
	if rest != 0 {
		words += strings.TrimRight("."+fmt.Sprintf("%03d", rest*1000/one), "0")
	}
	return words + sizeUnits[i], true
}

// sizeAbout rounds a number of bytes to a decimal of the largest unit it
// is one or more of.
func sizeAbout(size float64) string {
	i := 0
	for size >= 1<<10 && i < len(sizeUnits)-1 {
		size, i = size/(1<<10), i+1
	}
	return strconv.FormatFloat(math.Round(size*10)/10, 'f', -1, 64) + sizeUnits[i]
}

var sqlSizeWordsRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(I?B)?$`)

// sqlBlocksRE is a number of blocks as polyctl writes it: "2 x 8KB".
var sqlBlocksRE = regexp.MustCompile(`^([0-9]+)\s*X\s*8\s*KB$`)

// amount reads a time (10m) or a size (5GB) as a number of the unit: n of
// it, and more that is no whole one when rest is true. A size is whole
// bytes: what 1.7GB has beyond them is no rest, but what is written in
// bytes is, and so is what is less than one. A number alone is one of the
// unit, and no size. A number of blocks is read as polyctl writes it, too:
// "2 x 8KB".
func (u sqlUnit) amount(s string) (n int64, rest, ok bool) {
	switch {
	case u == unitPage && sqlBlocksRE.MatchString(strings.ToUpper(s)):
		n, err := strconv.ParseInt(sqlBlocksRE.FindStringSubmatch(strings.ToUpper(s))[1], 10, 64)
		return n, false, err == nil
	case u.time != 0:
		// What a time has below a nanosecond is a rest as well: 0.1ns is
		// no 0, which as a rule stands for off or for no limit.
		d, whole, ok := sqlDuration(s)
		return int64(d / u.time), !whole || d%u.time != 0, ok
	case u.size != 0:
		m := sqlSizeWordsRE.FindStringSubmatch(strings.ToUpper(s))
		if m == nil || m[2] == "" && m[3] == "" {
			return 0, false, false
		}
		// Reckoned exactly: a number of bytes that a float cannot hold
		// is not the one beside it.
		r, ok := new(big.Rat).SetString(m[1])
		if !ok {
			return 0, false, false
		}
		r.Mul(r, big.NewRat(int64(1)<<(10*strings.Index("BKMGT", cmp.Or(m[2], "B"))), u.size))
		whole := new(big.Int).Quo(r.Num(), r.Denom())
		rest = !r.IsInt() && (u.size > 1 || m[2] == "" || r.Cmp(big.NewRat(1, 1)) < 0)
		return whole.Int64(), rest, whole.IsInt64()
	}
	return 0, false, false
}

// sqlTimeRE is a time: numbers with their units, as Go writes one and as
// PostgreSQL does, which has min for minutes and d for days: "1h30m",
// "1.5s", "5min", "2d". sqlTimePartRE is one number of it with its unit.
var (
	sqlTimeRE     = regexp.MustCompile(`^[+-]?(?:(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:ns|us|µs|μs|ms|min|m|s|h|d))+$`)
	sqlTimePartRE = regexp.MustCompile(`([0-9]+\.?[0-9]*|\.[0-9]+)(ns|us|µs|μs|ms|min|m|s|h|d)`)
)

// sqlTimeUnits are the units of a time, in nanoseconds.
var sqlTimeUnits = map[string]int64{"ns": 1, "us": 1e3, "µs": 1e3, "μs": 1e3, "ms": 1e6, "s": 1e9, "m": 60e9, "min": 60e9, "h": 3600e9, "d": 86400e9}

// sqlDuration reads a time. It is reckoned exactly: whole is false for one
// that is no whole number of nanoseconds, of which d has the whole ones, so
// that a time of less than one is not read as none. ok is false for what is
// no time, and for one that is longer than a duration holds.
func sqlDuration(s string) (d time.Duration, whole, ok bool) {
	// As time.ParseDuration has it, a 0 needs no unit.
	if s == "0" || s == "+0" || s == "-0" {
		return 0, true, true
	}
	if !sqlTimeRE.MatchString(s) {
		return 0, false, false
	}
	sum := new(big.Rat)
	for _, m := range sqlTimePartRE.FindAllStringSubmatch(s, -1) {
		number := strings.TrimSuffix(m[1], ".")
		if strings.HasPrefix(number, ".") {
			number = "0" + number
		}
		part, good := new(big.Rat).SetString(number)
		if !good {
			return 0, false, false
		}
		sum.Add(sum, part.Mul(part, new(big.Rat).SetInt64(sqlTimeUnits[m[2]])))
	}
	n := new(big.Int).Quo(sum.Num(), sum.Denom())
	if !n.IsInt64() {
		return 0, false, false
	}
	if d = time.Duration(n.Int64()); strings.HasPrefix(s, "-") {
		d = -d
	}
	return d, sum.IsInt(), true
}

// parse reads a time or a size as a number of the unit; ok is false for one
// that is no whole number of it.
func (u sqlUnit) parse(s string) (n int64, ok bool) {
	n, rest, ok := u.amount(s)
	return n, ok && !rest
}

// sqlUnitNouns say what a flag counts in.
var sqlUnitNouns = map[string]string{"s": "seconds", "ms": "milliseconds", "B": "bytes", "KB": "KB", "8KB": "blocks of 8KB", "MB": "MB"}

// between names the whole numbers of the unit around a time or a size that
// is none, "1s or 2s" for 1500ms, as values that can be typed: those of the
// two that takes holds, and never 0, which as a rule stands for off. "" for
// a number alone, which is one of the unit, for a value that is a whole
// number of it or neither a time nor a size, and when takes holds neither.
func (u sqlUnit) between(s string, takes func(n int64) bool) string {
	s = strings.TrimSpace(s)
	if _, plain := sqlFloat(s); plain {
		return ""
	}
	n, rest, ok := u.amount(s)
	if !ok || !rest || n < 0 || strings.HasPrefix(s, "-") {
		return ""
	}
	var words []string
	for _, m := range []int64{n, n + 1} {
		if m > 0 && takes(m) {
			words = append(words, u.typed(m))
		}
	}
	return strings.Join(words, " or ")
}

// typed writes n of the unit as a value to type: "600s", and for blocks
// the number alone, which needs no quotes on a command line.
func (u sqlUnit) typed(n int64) string {
	if u == unitPage {
		return strconv.FormatInt(n, 10)
	}
	return u.of(strconv.FormatInt(n, 10))
}

// The times and the sizes that show how a value can be written. A flag
// that takes "30s or 10m", or "512MB or 5GB", is shown those; another one
// the two largest it takes.
var (
	sqlTimeExamples = []time.Duration{10 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond,
		time.Second, 5 * time.Second, 30 * time.Second, time.Minute, 10 * time.Minute}
	sqlSizeExamples = []int64{64 << 10, 512 << 10, 4 << 20, 32 << 20, 256 << 20, 512 << 20, 1 << 30, 2 << 30, 5 << 30}
	sqlUsualTimes   = []string{"30s", "10m"}
	sqlUsualSizes   = []string{"512MB", "5GB"}
)

// also says how else than by its number a value can be written, with
// examples that a flag takes which holds lo to hi of the unit (hi 0: any
// number from lo): ", or a size such as 4MB or 32MB". "" when there is no
// other way.
func (u sqlUnit) also(lo, hi int64) string {
	kind, usual, words := "time", sqlUsualTimes, []string(nil)
	in := func(n int64, whole bool) bool { return whole && n >= lo && (hi == 0 || n <= hi) }
	switch {
	case u.time != 0:
		for _, d := range sqlTimeExamples {
			if in(int64(d/u.time), d%u.time == 0) {
				words = append(words, shortDuration(d))
			}
		}
	case u.size != 0:
		kind, usual = "size", sqlUsualSizes
		for _, b := range sqlSizeExamples {
			if in(b/u.size, b%u.size == 0) {
				words = append(words, unitByte.words(b))
			}
		}
	}
	switch n := len(words); {
	case n == 0:
		return ""
	case n == 1:
		return ", or a " + kind + " such as " + words[0]
	case slices.Contains(words, usual[0]) && slices.Contains(words, usual[1]):
		words = usual
	default:
		words = words[n-2:]
	}
	return ", or a " + kind + " such as " + words[0] + " or " + words[1]
}

// also says how else than by its number a value of the flag called name
// can be written, with examples the flag takes; with the gb of memory of
// an instance (0: of any), a flag that holds memory has examples that the
// instance holds.
func (d *sqlFlagDefs) also(name string, gb float64) string {
	unit := sqlFlagUnit(d.version, name)
	var lo, hi int64
	if f := d.find(name); f != nil && f.Type == sqlFlagInt && f.MaxValue != math.MaxInt64 {
		lo, hi = f.MinValue, f.MaxValue
	} else if f != nil && f.Type == sqlFlagInt {
		lo = f.MinValue
	}
	if unit.size != 0 && gb > 0 && slices.Contains(sqlMemoryFlags, name) {
		// Less than the whole memory, which is warned about.
		most := int64(math.Ceil(gb*(1<<30)/float64(unit.size))) - 1
		if least, m, _, ok := sqlMemoryBounds(d.version, name, gb); ok {
			lo, most = max(lo, least), m
		}
		if hi == 0 || most < hi {
			hi = most
		}
	}
	return unit.also(lo, hi)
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
	// replica says that the flags are those of a read replica of
	// PostgreSQL, whose lists have what its primary has beside a value.
	replica bool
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
	d, err := l.c.sqlFlags(ctx, l.inst.DatabaseInstalledVersion, l.inst.DatabaseVersion)
	if err == nil {
		d.replica = l.view().Replica && sqlEngine(l.inst.DatabaseVersion) == sqlPostgres
	}
	return d, err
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
		return app.UsageErrf("%s: Cloud SQL has no flag %s for %s: %s", arg, sqlFlagKey(name), d.version, sqlNoFlagWords(sqlFlagKey(name)))
	}
	near := ""
	if n := platform.Nearest(strings.ToLower(name), d.names); n != "" {
		near = ", did you mean " + n + "?"
	}
	return app.UsageErrf("%s: %s has no flag called %q%s", arg, d.version, name, cmp.Or(near, "; `polyctl gcp sql flag list <instance> <text>` finds one by a part of its name"))
}

// takesOn says what the flag called name takes on an instance with gb of
// memory (0: on any): what it takes anywhere, how else than by its number
// a value can be written, with examples that instance holds, and for a
// flag that is allowed a share of the memory what that is there.
func (d *sqlFlagDefs) takesOn(name string, gb float64) string {
	takes := d.takes(name) + d.also(name, gb)
	if here := d.memoryTakes(name, gb); here != "" {
		takes += "; " + here
	}
	return takes
}

// setting is the flag called name with a value, as the API takes it: the
// name and the value as Cloud SQL writes them. valued is false for a name
// given without one. arg names the input in messages, which say what the
// flag takes on an instance with gb of memory (0: on any).
func (d *sqlFlagDefs) setting(arg, name, value string, valued bool, gb float64) (*sqladmin.DatabaseFlags, error) {
	of := d.byKey[sqlFlagKey(name)]
	if len(of) == 0 {
		return nil, d.unknown(arg, name)
	}
	name = of[0].Name
	unit := sqlFlagUnit(d.version, name)
	switch none := of[0].Type == sqlFlagNone; {
	case none && valued:
		return nil, app.UsageErrf("%s: the flag %s takes no value: give its name alone", arg, name)
	case none:
		return &sqladmin.DatabaseFlags{Name: name}, nil
	case !valued:
		return nil, app.UsageErrf("%s: the flag %s needs a value, as <name>=<value>: %s", arg, name, d.takesOn(name, gb))
	}
	// A value copied whole from the list of a read replica has what its
	// primary has in brackets after it: the value is the one before them.
	// No other list has them, so that elsewhere they are no part of a value.
	if m := sqlPrimaryHasRE.FindStringSubmatch(value); m != nil {
		if !d.replica || !slices.Contains(sqlReplicaFlags, name) {
			return nil, app.UsageErrf("%s: %s=%s: what a primary has is beside a value in the list of a read replica of PostgreSQL, for a flag the replica gets from it, which %s is not here: give the value alone, %s", arg, name, value, name, strings.TrimSpace(m[1]))
		}
		value = m[1]
	}
	// A value copied whole from a list or a report, with its amount in
	// words in brackets, is the one before the brackets.
	// So is one copied from a warning, whose brackets have the same amount
	// written another way: "(1536MB)", "(about 768.01MB)".
	both := false
	if m := sqlShownRE.FindStringSubmatch(strings.TrimSpace(value)); m != nil && unit.word != "" {
		for _, f := range of {
			if v, ok := sqlFlagValue(f, m[1], unit); ok {
				n, err := strconv.ParseInt(v, 10, 64)
				if sameWords(shownFlag(d.version, name, v), value) || err == nil && unit.says(n, m[2]) || err != nil && unit.saysTime(v, m[2]) {
					return &sqladmin.DatabaseFlags{Name: name, Value: v, ForceSendFields: []string{"Value"}}, nil
				}
				both = true
			}
		}
	}
	if both {
		return nil, app.UsageErrf("%s: %s=%s: the flag takes one amount, the one before the brackets or the one in them", arg, name, value)
	}
	for _, f := range of {
		if v, ok := sqlFlagValue(f, value, unit); ok {
			return &sqladmin.DatabaseFlags{Name: name, Value: v, ForceSendFields: []string{"Value"}}, nil
		}
	}
	// A time or a size that the flag cannot hold: the rounding is not
	// polyctl's to choose. The numbers around it are named when the flag
	// takes them.
	holds := func(n int64) bool {
		return slices.ContainsFunc(of, func(f *sqladmin.Flag) bool {
			_, ok := sqlFlagValue(f, strconv.FormatInt(n, 10), unit)
			return ok
		})
	}
	if around := unit.between(value, holds); around != "" && of[0].Type == sqlFlagInt {
		// 0 is none of the numbers to round to, and is named beside them
		// when the flag takes it.
		if n, rest, ok := unit.amount(strings.TrimSpace(value)); ok && rest && n == 0 && holds(0) {
			around += "; the flag takes 0 too, which as a rule is no amount but stands for off or for no limit"
		}
		return nil, app.UsageErrf("%s: %s=%s: the flag takes a whole number of %s, which %s is not: %s", arg, name, value, sqlUnitNouns[unit.word], strings.TrimSpace(value), around)
	}
	// "default" is what the lists have for a flag that is not set.
	if strings.EqualFold(strings.TrimSpace(value), sqlDefault) {
		return nil, app.UsageErrf("%s: %s=%s: \"default\" is no value of the flag, which takes %s; a flag has its default when it is not set, and `polyctl gcp sql flag remove` takes one off", arg, name, value, d.takesOn(name, gb))
	}
	return nil, app.UsageErrf("%s: %s=%s: the flag takes %s", arg, name, value, d.takesOn(name, gb))
}

// sqlPrimaryHasRE is a value of a read replica as withPrimary writes it,
// with what its primary has after it: "1100 (its primary has 1200)".
var sqlPrimaryHasRE = regexp.MustCompile(`(?i)^(.*?)\s*\(\s*its\s+primary\s+has\s([^()]*(?:\([^()]*\)[^()]*)?)\)\s*$`)

// sqlPrimarySaid is what the brackets of such a value say that the primary
// has: the 1200 of "1100 (its primary has 1200)". ok is false for a value
// without them.
func sqlPrimarySaid(value string) (said string, ok bool) {
	m := sqlPrimaryHasRE.FindStringSubmatch(value)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(m[2]), true
}

// sqlShownRE is a value with an amount in brackets after it, as shownFlag
// writes a time or a size: "28800s (8h)", "123457 x 8KB (about 964.5MB)".
var sqlShownRE = regexp.MustCompile(`^(.*[^\s(])\s*\(([^()]+)\)$`)

// sqlAboutRE is what an amount that is rounded begins with.
var sqlAboutRE = regexp.MustCompile(`(?i)^about\s+`)

// says reports whether words, the amount in brackets after a value, are
// what n of the unit comes to: the same amount written another way,
// "1536MB" for 196608 blocks of 8KB, or after "about" that amount rounded
// to the figures the words have, "about 768.01MB".
func (u sqlUnit) says(n int64, words string) bool {
	words = strings.TrimSpace(words)
	about := sqlAboutRE.MatchString(words)
	words = sqlAboutRE.ReplaceAllString(words, "")
	switch {
	case u.time != 0:
		d, whole, ok := sqlDuration(words)
		return ok && whole && !about && n >= 0 && n <= math.MaxInt64/int64(u.time) && d == time.Duration(n)*u.time
	case u.size != 0:
		m := sqlSizeWordsRE.FindStringSubmatch(strings.ToUpper(words))
		if m == nil || m[2] == "" && m[3] == "" {
			return false
		}
		f, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return false
		}
		in := float64(n) * float64(u.size) / float64(int64(1)<<(10*strings.Index("BKMGT", cmp.Or(m[2], "B"))))
		if !about {
			return in == f
		}
		// Half of the last figure the words have.
		half := 0.5
		if i := strings.IndexByte(m[1], '.'); i >= 0 {
			half = 0.5 / math.Pow10(len(m[1])-i-1)
		}
		return math.Abs(in-f) <= half+1e-9
	}
	return false
}

// saysTime is says for a flag that counts a time in decimal numbers, as
// long_query_time does its seconds: 1.5 of them are "1500ms".
func (u sqlUnit) saysTime(value, words string) bool {
	f, ok := sqlFloat(value)
	if !ok || u.time == 0 || f < 0 || f > float64(math.MaxInt64)/float64(u.time) {
		return false
	}
	d, whole, ok := sqlDuration(strings.TrimSpace(words))
	return ok && whole && d == time.Duration(math.Round(f*float64(u.time)))
}

// sameWords reports whether a and b are the same but for their case and
// the spaces in them.
func sameWords(a, b string) bool {
	return strings.EqualFold(strings.Join(strings.Fields(a), " "), strings.Join(strings.Fields(b), " "))
}

// sqlFloatRE is a number as the flags that take one have it: no NaN, no
// Infinity, no hexadecimal.
var sqlFloatRE = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// sqlFloat reads a number as sqlFloatRE has it.
func sqlFloat(s string) (float64, bool) {
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil && sqlFloatRE.MatchString(s)
}

// sqlFlagValue reads a value of a flag and writes it as Cloud SQL does; ok
// is false for one the flag does not take. A flag that holds a time or a
// size takes 10m or 5GB too.
func sqlFlagValue(f *sqladmin.Flag, value string, unit sqlUnit) (v string, ok bool) {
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
			if n, ok = unit.parse(v); !ok {
				return "", false
			}
		}
		in := n >= f.MinValue && (f.MaxValue == 0 || n <= f.MaxValue)
		return strconv.FormatInt(n, 10), in || slices.Contains(f.AllowedIntValues, n)
	case sqlFlagFloat:
		if _, ok := sqlFloat(v); ok {
			return v, true
		}
		if unit.time == 0 {
			return "", false
		}
		// A time is a number of the unit with its fraction: 1500ms is 1.5.
		if d, whole, ok := sqlDuration(v); ok && whole {
			return strconv.FormatFloat(float64(d)/float64(unit.time), 'f', -1, 64), true
		}
		// A number with the unit of the flag after it is that number, as
		// the lists and the reports show one: 2.5e-1s is 2.5e-1.
		if number, found := strings.CutSuffix(v, unit.word); found {
			if _, ok := sqlFloat(number); ok {
				return number, true
			}
		}
		return "", false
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

// unlisted says what Cloud SQL does not list of a flag, so that a value of
// it is held against nothing here and Cloud SQL alone says whether the
// server takes it, when the change is made: "values" for a text without a
// list of them, "range" for a decimal number. "" for a flag whose values
// are checked here, and for one there is not.
func (d *sqlFlagDefs) unlisted(name string) string {
	f := d.find(name)
	if f == nil {
		return ""
	}
	switch f.Type {
	case sqlFlagFloat:
		return "range"
	case sqlFlagBool, sqlFlagInt, sqlFlagNone:
		return ""
	}
	for _, same := range d.byKey[sqlFlagKey(name)] {
		for _, w := range same.AllowedStringValues {
			if strings.Trim(w, "'") != "" {
				return ""
			}
		}
	}
	return "values"
}

// uncheckedNote says of the flags in names, which are unlisted ones, that
// their values are held against nothing: no preview shows whether the
// server takes them, which shows when: "when the change is made". "" when
// there are none.
func (d *sqlFlagDefs) uncheckedNote(names []string, when string) string {
	if len(names) == 0 {
		return ""
	}
	lists, of := map[string]bool{}, ""
	for _, name := range names {
		lists[d.unlisted(name)] = true
	}
	switch {
	case lists["values"] && lists["range"]:
		of = "neither values nor a range"
	case lists["range"]:
		of = "no range"
	default:
		of = "no values"
	}
	value, it := "the value is held against nothing here", "it"
	if len(names) > 1 {
		value, it = "the values are held against nothing here", "them"
	}
	return fmt.Sprintf("Cloud SQL lists %s for %s: %s, and whether the server takes %s shows %s, not before", of, strings.Join(names, ", "), value, it, when)
}

// sqlWholeRange says which whole numbers a flag takes, as the lists have
// them in words and in JSON: the range starts at least, and apart are the
// values the flag takes besides the range. Those are the ones Cloud SQL
// lists by themselves, and a -1 where the range is one of amounts of a
// unit: it is a word of its own there, as a rule for "no limit" or "off",
// and no number of the unit: "-1, or 0 to 262143 x 8KB".
func sqlWholeRange(f *sqladmin.Flag, unit sqlUnit) (least int64, apart []int64) {
	least, apart = f.MinValue, slices.Clone(f.AllowedIntValues)
	if least == -1 && unit.word != "" {
		least, apart = 0, append(apart, -1)
	}
	return least, apart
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
		unit := sqlFlagUnit(d.version, f.Name)
		least, apart := sqlWholeRange(f, unit)
		s := fmt.Sprintf("%d to %s", least, unit.of(strconv.FormatInt(f.MaxValue, 10)))
		if f.MaxValue == 0 || f.MaxValue == math.MaxInt64 {
			s = unit.of(strconv.FormatInt(least, 10)) + " or more"
		}
		if len(apart) > 0 {
			var also []string
			for _, n := range apart {
				also = append(also, strconv.FormatInt(n, 10))
			}
			s = strings.Join(also, ", ") + ", or " + s
		}
		return s
	case sqlFlagFloat:
		// Cloud SQL lists the least and the most of whole numbers only.
		if noun := sqlUnitNouns[sqlFlagUnit(d.version, f.Name).word]; noun != "" {
			return "a number of " + noun + sqlNoRange
		}
		return "a number" + sqlNoRange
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
		return "a text" + sqlNoValues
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

// sqlFlagsShown writes flags for people, as "name=value" with the units.
func sqlFlagsShown(version string, flags []*sqladmin.DatabaseFlags) (out []string) {
	for _, f := range flags {
		if f == nil {
			continue
		}
		s := f.Name
		if v := shownFlag(version, f.Name, f.Value); v != "" {
			s += "=" + v
		}
		out = append(out, s)
	}
	return out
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
