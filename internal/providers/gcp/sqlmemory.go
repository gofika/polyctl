package gcp

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
)

// The flags of a database server that hold memory, and how their values go
// with the memory of the instance.

// sqlMemoryFlags are the flags of a database server whose value goes with
// the memory: one that is set stays as it is when the size changes. Those
// that hold an amount of memory the server takes, a buffer, a cache, a
// block it allocates or the room of an operation, are held against that
// of the instance. The ones that hold room on the disk (the logs, the
// temporary files) are none, nor are a limit that stands for none when it
// is more than the memory, as connection_memory_limit, the most one value
// or one packet may be long, as max_allowed_packet, and a buffer whose
// most is less than the least memory an instance has, as
// net_buffer_length. Every flag with a size as its unit is one or the
// other: a test has the ones that are left out, each with its reason.
var sqlMemoryFlags = []string{
	// MySQL
	"max_connections", "innodb_buffer_pool_size", "innodb_log_buffer_size", "tmp_table_size", "max_heap_table_size", "temptable_max_ram",
	"join_buffer_size", "sort_buffer_size", "read_buffer_size", "read_rnd_buffer_size", "key_buffer_size",
	"bulk_insert_buffer_size", "myisam_sort_buffer_size", "preload_buffer_size", "binlog_cache_size", "binlog_stmt_cache_size",
	"innodb_ddl_buffer_size", "innodb_ft_total_cache_size", "innodb_ft_result_cache_limit", "thread_stack",
	"histogram_generation_max_mem_size", "optimizer_trace_max_mem_size", "range_optimizer_max_mem_size", "cloudsql_vector_max_mem_size",
	"innodb_buffer_pool_chunk_size", "query_prealloc_size", "query_alloc_block_size", "range_alloc_block_size", "regexp_stack_limit",
	"rpl_read_size", "replica_pending_jobs_size_max", "slave_pending_jobs_size_max",
	// PostgreSQL
	"shared_buffers", "effective_cache_size", "work_mem", "maintenance_work_mem", "autovacuum_work_mem", "logical_decoding_work_mem",
	"temp_buffers", "wal_buffers", "wal_decode_buffer_size",
	// SQL Server
	"max server memory (mb)", "index create memory (kb)", "user connections",
}

// sqlBufferPool is the flag of MySQL that Cloud SQL takes on instances with
// sqlBufferPoolGB of memory or more only: 3,840MiB.
const (
	sqlBufferPool   = "innodb_buffer_pool_size"
	sqlBufferPoolGB = 3.75
)

// sqlMemoryShare is the share of the memory of an instance with gb of it
// that Google documents for a flag: the least and the most it takes; a
// least of 0 is none. Those of the buffer pool of MySQL are about: "Your
// exact values may vary", and the ones Google lists for single machine
// types are up to three points away from them. ok is false for a flag
// without a share.
func sqlMemoryShare(name string, gb float64) (least, most float64, about, ok bool) {
	switch name {
	case "shared_buffers":
		return 0.1, 0.6, false, true
	case "effective_cache_size":
		return 0.1, 0.7, false, true
	case "wal_buffers":
		return 0, 0.05, false, true
	case sqlBufferPool:
		switch {
		case gb >= 24:
			most = 0.72
		case gb >= 12:
			most = 0.67
		case gb >= 7.5:
			most = 0.52
		default:
			most = 0.34
		}
		return 0.2, most, true, true
	}
	return 0, 0, false, false
}

// sqlDefaultsByMemory are the flags whose default Google documents as one
// that goes by the memory of the instance, by engine: one that is not set
// may get another value with a new size. performance_schema is one from
// MySQL 8.0 on.
var sqlDefaultsByMemory = map[string][]string{
	sqlMySQL:    {"max_connections", "innodb_buffer_pool_size", "performance_schema"},
	sqlPostgres: {"max_connections", "shared_buffers", "effective_cache_size", "max_wal_size"},
}

// sqlDefaultsOfMemory are the flags of sqlDefaultsByMemory of a version
// that are not among set: the ones a new amount of memory changes what the
// database has of. A read replica of PostgreSQL has no max_connections by
// its own memory: it is that of its primary, or a default that goes by
// the most memory among the replica and its primaries.
func sqlDefaultsOfMemory(version string, set map[string]string, replica bool) (unset []string) {
	engine := sqlEngine(version)
	for _, name := range sqlDefaultsByMemory[engine] {
		_, isSet := set[name]
		switch {
		case isSet:
		case name == "performance_schema" && strings.HasPrefix(version, "MYSQL_5_"):
		case name == "max_connections" && engine == sqlPostgres && replica:
		default:
			unset = append(unset, name)
		}
	}
	return unset
}

// sqlMemoryAsk is the value of a flag that holds memory, against the memory
// of an instance.
type sqlMemoryAsk struct {
	name string
	// value is the number the flag is set to. raw is that with its unit,
	// "5368709120B", and shown that in words too: "5368709120B (5GB)".
	value, raw, shown string
	// gb is how much the value holds, of the memory an instance has; bytes
	// is that as a whole number, -1 for more than one can hold.
	gb, of float64
	bytes  int64
	// least and most are the shares of the memory Google documents for the
	// flag, when shared says there are any.
	least, most   float64
	about, shared bool
}

// sqlMemoryAskOf is what the value of a flag asks of an instance with gb of
// memory. ok is false for a flag that holds no memory, a value that is no
// number or one below 0, which stands for no amount, and a memory polyctl
// does not know.
func sqlMemoryAskOf(version, name, value string, gb float64) (a sqlMemoryAsk, ok bool) {
	unit := sqlFlagUnit(version, name)
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 || unit.size == 0 || gb <= 0 || !slices.Contains(sqlMemoryFlags, name) {
		return a, false
	}
	a = sqlMemoryAsk{name: name, value: value, raw: unit.of(value), shown: shownFlag(version, name, value), gb: float64(n) * float64(unit.size) / (1 << 30), of: gb, bytes: -1}
	if n >= 0 && n <= math.MaxInt64/unit.size {
		a.bytes = n * unit.size
	}
	a.least, a.most, a.about, a.shared = sqlMemoryShare(name, gb)
	return a, true
}

// sqlMemoryAsks are what the flags ask of an instance with gb of memory:
// those that hold memory, in their order.
func sqlMemoryAsks(version string, flags []*sqladmin.DatabaseFlags, gb float64) (asks []sqlMemoryAsk) {
	for _, f := range flags {
		if f == nil {
			continue
		}
		if a, ok := sqlMemoryAskOf(version, f.Name, f.Value, gb); ok {
			asks = append(asks, a)
		}
	}
	return asks
}

// tooSmall reports whether the instance has less memory than Cloud SQL
// takes the flag with.
func (a sqlMemoryAsk) tooSmall() bool { return a.name == sqlBufferPool && a.of < sqlBufferPoolGB }

// whole says how the value compares with the whole memory when it leaves
// none of it: "more than" it, or "as much as" it. "" for a value below
// that.
func (a sqlMemoryAsk) whole() string {
	switch {
	case a.gb > a.of:
		return "more than"
	case a.gb == a.of:
		return "as much as"
	}
	return ""
}

// refused reports whether Cloud SQL cannot take the value on the instance:
// that is so for a flag with a share of the memory that asks for all of it.
func (a sqlMemoryAsk) refused() bool { return a.tooSmall() || a.shared && a.whole() != "" }

// sqlAboutSlack is how far a value may be from a share Google gives about
// before it is called outside it.
const sqlAboutSlack = 0.03

// slack is what the shares of the flag leave open.
func (a sqlMemoryAsk) slack() float64 {
	if a.about {
		return sqlAboutSlack
	}
	return 0
}

// sqlMemoryEps is what the arithmetic of the shares may add to an amount of
// GB or take from it: a value that is the most or the least Google documents
// is within the range.
const sqlMemoryEps = 1e-8

// over and under report whether the value is as much as the instance has
// or more, or more than Google documents as the most for it, and less than
// the least. The most and the least are the ends of the range as the lists
// and the messages write it, whole MB within the share: a value is outside
// where it is outside what was shown. A share Google gives as about has
// its slack instead.
func (a sqlMemoryAsk) over() bool {
	switch {
	case a.whole() != "":
		return true
	case !a.shared:
		return false
	case a.about:
		return a.gb > (a.most+a.slack())*a.of+sqlMemoryEps
	}
	b := a.bounds()
	return a.gb > b.gb(b.hi)+sqlMemoryEps
}

func (a sqlMemoryAsk) under() bool {
	switch {
	case !a.shared:
		return false
	case a.about:
		return a.gb < (a.least-a.slack())*a.of-sqlMemoryEps
	}
	b := a.bounds()
	return a.gb < b.gb(b.lo)-sqlMemoryEps
}

// sqlBounds are the least and the most memory Google documents for a flag
// with the memory of an instance, as amounts that can be typed as a value
// of the flag, which a share written with one decimal of a GB is not as a
// rule: whole MB, rounded into the range. The shares Google gives as about
// are tenths of a GB, which their flag, one in bytes, takes.
type sqlBounds struct {
	// lo and hi are MB, or tenths of a GB.
	lo, hi int64
	tenths bool
}

func sqlBoundsOf(least, most, gb float64, about bool) sqlBounds {
	per := 1024.0
	if about {
		per = 10
	}
	return sqlBounds{lo: int64(math.Ceil((least*gb - sqlMemoryEps) * per)), hi: int64(math.Floor((most*gb + sqlMemoryEps) * per)), tenths: about}
}

// gb is an end of the range in GB.
func (b sqlBounds) gb(n int64) float64 {
	if b.tenths {
		return float64(n) / 10
	}
	return float64(n) / 1024
}

// inGB reports whether an end of the range reads well in GB: one of whole
// MB does when it is a whole quarter of a GB, "2.25GB".
func (b sqlBounds) inGB(n int64) bool { return b.tenths || n%256 == 0 }

// words writes an end of the range as one types it: "1.5GB", "384MB".
func (b sqlBounds) words(n int64, inGB bool) string {
	if inGB {
		return memoryGB(b.gb(n))
	}
	return strconv.FormatInt(n, 10) + "MB"
}

// wholeGB reports whether both ends of the range read well in GB: the
// range, and either end by itself, are written in one unit. A range without
// a least has its most in GB when that is one or more: "768MB", "1.5GB".
func (b sqlBounds) wholeGB() bool {
	if b.lo == 0 {
		return b.inGB(b.hi) && (b.tenths || b.hi >= 1024)
	}
	return b.inGB(b.lo) && b.inGB(b.hi)
}

// String writes the range: "1.5GB to 9GB", "384MB to 2304MB", and one
// without a least "up to 768MB".
func (b sqlBounds) String() string {
	if b.lo == 0 {
		return "up to " + b.words(b.hi, b.wholeGB())
	}
	return b.words(b.lo, b.wholeGB()) + " to " + b.words(b.hi, b.wholeGB())
}

// units are the ends of the range as numbers of a unit of size bytes: what
// each end is when it is typed as a value. Whole MB are whole numbers of a
// unit; a tenth of a GB is whole bytes and a rest that counts for nothing.
func (b sqlBounds) units(size int64) (lo, hi int64) {
	const part = 1e-3 // of a unit, which the arithmetic may take
	of := func(n int64) int64 { return int64(math.Floor(b.gb(n)*(1<<30)/float64(size) + part)) }
	return of(b.lo), of(b.hi)
}

// bounds are the least and the most Google documents for the flag with the
// memory of the instance.
func (a sqlMemoryAsk) bounds() sqlBounds { return sqlBoundsOf(a.least, a.most, a.of, a.about) }

// sqlMemoryBounds are the least and the most Google documents for a flag on
// an instance with gb of memory, as numbers of the unit of the flag. ok is
// false for a flag without a share, and for a memory polyctl does not know.
func sqlMemoryBounds(version, name string, gb float64) (lo, hi int64, about, ok bool) {
	unit := sqlFlagUnit(version, name)
	least, most, about, ok := sqlMemoryShare(name, gb)
	if !ok || gb <= 0 || unit.size == 0 {
		return 0, 0, false, false
	}
	lo, hi = sqlBoundsOf(least, most, gb, about).units(unit.size)
	return lo, hi, about, true
}

// sqlMemoryWarned are the first and the last value of a flag whose share
// Google gives as about that is not warned of on an instance with gb of
// memory, as numbers of the unit of the flag: the slack is beyond the range
// that is shown. ok is false for another flag.
func sqlMemoryWarned(version, name string, gb float64) (lo, hi int64, ok bool) {
	unit := sqlFlagUnit(version, name)
	least, most, about, ok := sqlMemoryShare(name, gb)
	if !ok || !about || gb <= 0 || unit.size == 0 {
		return 0, 0, false
	}
	// As over and under have it.
	per := (1 << 30) / float64(unit.size)
	lo = max(int64(math.Ceil(((least-sqlAboutSlack)*gb-sqlMemoryEps)*per)), 0)
	return lo, int64(math.Floor(((most+sqlAboutSlack)*gb + sqlMemoryEps) * per)), true
}

// percent writes a share: "60%".
func percent(share float64) string { return strconv.Itoa(int(math.Round(share*100))) + "%" }

// shares writes the range Google documents for the flag: "10% to 60% of the
// memory, 1.5GB to 9GB", and one without a least "up to 5% of the memory,
// 768MB".
func (a sqlMemoryAsk) shares() string {
	about := ""
	if a.about {
		about = "about "
	}
	if a.least == 0 {
		b := a.bounds()
		return fmt.Sprintf("up to %s%s of the memory, %s", about, percent(a.most), b.words(b.hi, b.wholeGB()))
	}
	return fmt.Sprintf("%s%s to %s of the memory, %s", about, percent(a.least), percent(a.most), a.bounds())
}

// sqlMemoryRange is the range Google documents for a flag on an instance
// with gb of memory, in words that can be typed as a value: "1.5GB to 9GB",
// "about 1.5GB to 3.9GB". "" for a flag without one, and for a memory
// polyctl does not know.
func sqlMemoryRange(name string, gb float64) string {
	least, most, about, ok := sqlMemoryShare(name, gb)
	if !ok || gb <= 0 {
		return ""
	}
	words := sqlBoundsOf(least, most, gb, about).String()
	if about {
		return "about " + words
	}
	return words
}

// sqlMemoryNow is the least Google documents for a flag with the now GB of
// memory an instance has, when the range it documents for the gb of memory
// the instance is to get reaches below that: "1.5GB or more". A value for
// the new memory is set while the instance has the memory of now, where one
// below that least is warned about; warned says that this is so for all of
// the range. Where Google gives the share as about, a value is warned about
// from further down only, and below is an amount under which every value
// is: "1.27GB" beside "about 1.5GB or more". "" for a least that is where
// the warning begins. least is "" for a range that does not reach below it,
// for a flag without one, and for a memory polyctl does not know.
func sqlMemoryNow(name string, gb, now float64) (least, below string, warned bool) {
	share, most, about, ok := sqlMemoryShare(name, gb)
	shareNow, mostNow, _, _ := sqlMemoryShare(name, now)
	if !ok || gb <= 0 || now <= 0 {
		return "", "", false
	}
	to, has := sqlBoundsOf(share, most, gb, about), sqlBoundsOf(shareNow, mostNow, now, about)
	if has.gb(has.lo) <= to.gb(to.lo) {
		return "", "", false
	}
	if least = has.words(has.lo, has.inGB(has.lo)) + " or more"; about {
		least = "about " + least
		// Rounded down, so that what is said of a value below it holds.
		if from := (shareNow - sqlAboutSlack) * now; has.inGB(has.lo) {
			below = memoryGB(math.Floor(from*100) / 100)
		} else {
			below = strconv.FormatFloat(math.Floor(from*1024), 'f', -1, 64) + "MB"
		}
	}
	top := sqlMemoryAsk{gb: to.gb(to.hi), of: now, least: shareNow, most: mostNow, about: about, shared: true}
	return least, below, top.under()
}

// outside says that the value is outside the range Google documents for
// the flag: "shared_buffers=1310720 x 8KB (10GB) is above the 9GB that
// Google documents as the most for it with <memory> (60%)". memory says
// which memory that is. "" for a value within the range and for a flag
// without one.
func (a sqlMemoryAsk) outside(memory string) string {
	b := a.bounds()
	side, end, share, bound := "above", "most", a.most, b.hi
	switch {
	case !a.shared:
		return ""
	case a.under():
		side, end, share, bound = "below", "least", a.least, b.lo
	case !a.over():
		return ""
	}
	about := ""
	if a.about {
		about = "about "
	}
	is, inGB := a.isBeside(b, bound)
	return fmt.Sprintf("%s is %s the %s that Google documents as the %s for it with %s (%s%s)", is, side, b.words(bound, inGB), end, memory, about, percent(share))
}

// isBeside writes the flag with its value for a sentence that has the end
// n of a range in it, and says whether that end is to be written in GB. The
// amount is in the unit of the end when it is a number of it that can be
// typed: "(1.25GB)" beside "1.5GB", "(6144MB)" beside "5734MB". An amount of
// whole MB beside an end that reads well in GB has both in MB: "1500MB"
// reads as no less than "1.5GB", and is less than its 1536MB. Any other
// amount is as the flag has it anywhere, "(about 964.5MB)"; one that reads
// like the end then is in the unit of the end, with as many decimals as
// tell the two apart: "(about 1.4999GB)" beside "1.5GB".
func (a sqlMemoryAsk) isBeside(b sqlBounds, n int64) (is string, inGB bool) {
	with := func(amount string) string {
		if amount == a.raw {
			return a.name + "=" + a.raw
		}
		return a.name + "=" + a.raw + " (" + amount + ")"
	}
	inGB = b.wholeGB()
	const mb, gb = 2, 3
	if a.bytes >= 0 {
		if words, ok := sizeIn(a.bytes, gb); ok && inGB {
			return with(words), true
		}
		if a.bytes%(1<<20) == 0 && !b.tenths {
			words, _ := sizeIn(a.bytes, mb)
			return with(words), false
		}
	}
	// An amount that is told from the end as the flag has it anywhere stays
	// so: "(about 964.5MB)" beside "1.5GB".
	if words, _, _ := sizeWords(max(a.bytes, 0)); a.bytes < 0 || words != b.words(n, inGB) {
		return a.is(), inGB
	}
	per, word, decimals, end := 1.0, "GB", 1, b.gb(n)
	if !inGB {
		per, word, decimals, end = 1024, "MB", 0, float64(n)
	}
	amount := ""
	for ; amount == ""; decimals++ {
		scale := math.Pow(10, float64(decimals))
		switch v := math.Round(a.gb*per*scale) / scale; {
		case v == 0:
			// Too little to be written in that unit.
			return a.is(), inGB
		case v != end || decimals >= 9:
			amount = strconv.FormatFloat(v, 'f', -1, 64) + word
		}
	}
	return with("about " + amount), inGB
}

// is writes the flag with its value: "work_mem=4194304KB (4GB)".
func (a sqlMemoryAsk) is() string { return a.name + "=" + a.shown }

// doubt is the warning about a value that the instance may not hold: one
// outside what Google documents for its memory, which Cloud SQL may refuse
// with what, or one of as much as the memory or more. With no what the
// value is one the instance has, which nothing is refused about. "" for a
// value without a warning.
func (a sqlMemoryAsk) doubt(what string) string {
	memory := "the " + memoryGB(a.of) + " of memory of the instance"
	switch outside := a.outside(memory); {
	case outside != "" && what == "":
		return outside
	case outside != "":
		return outside + ": Cloud SQL may refuse " + what
	case a.over():
		return a.is() + " is " + a.whole() + " " + memory
	}
	return ""
}

// sqlFlagMemory is what a value of a flag that holds memory asks of an
// instance with gb of memory; owner says whose memory that is. A value
// Cloud SQL cannot take with that memory is an error; arg names the input
// in its message. ok is false for another flag.
func sqlFlagMemory(arg, version string, to *sqladmin.DatabaseFlags, gb float64, owner string) (a sqlMemoryAsk, ok bool, err error) {
	if a, ok = sqlMemoryAskOf(version, to.Name, to.Value, gb); !ok {
		return a, false, nil
	}
	switch {
	case a.tooSmall():
		return a, true, sqlTooSmall(arg, a.name, gb, owner)
	case a.refused():
		return a, true, app.UsageErrf("%s: %s is %s the %s of memory of %s, and Cloud SQL allows this flag a share of the memory only: Google documents %s", arg, a.is(), a.whole(), memoryGB(a.of), owner, a.shares())
	}
	return a, true, nil
}

// sqlTooSmall is the error about a flag that Cloud SQL does not take on an
// instance with as little memory as gb; nil for another flag or memory.
func sqlTooSmall(arg, name string, gb float64, owner string) error {
	if name != sqlBufferPool || gb <= 0 || gb >= sqlBufferPoolGB {
		return nil
	}
	return app.UsageErrf("%s: Cloud SQL takes %s on instances with %s of memory or more only, and %s has %s", arg, name, memoryGB(sqlBufferPoolGB), owner, memoryGB(gb))
}

// memoryTakes is what a flag that is allowed a share of the memory takes
// on an instance with gb of it, to go with what the flag takes anywhere:
// what Cloud SQL refuses, and what Google documents, "less than the 15GB of
// memory here; Google documents 1.5GB to 9GB for it". An amount that is
// more than the flag takes at all is left out, so that each one that is
// named can be typed as a value. A flag that holds memory without a share
// of it has from where on it is warned of, "the 15GB of memory here or
// more is warned of". "" for another flag, and for a memory polyctl does
// not know.
func (d *sqlFlagDefs) memoryTakes(name string, gb float64) string {
	if sqlTooSmall("", name, gb, "") != nil {
		return "not on an instance with less than " + memoryGB(sqlBufferPoolGB) + " of memory, as this one"
	}
	least, most, about, ok := sqlMemoryShare(name, gb)
	if !ok || gb <= 0 {
		// A flag that holds memory without a share of it is warned of
		// from all of the memory on, where it takes that much at all.
		if last, held := sqlMemoryLast(d.version, name, gb); held && d.holds(name, last+1) {
			return "the " + memoryGB(gb) + " of memory here or more is warned of"
		}
		return ""
	}
	var parts []string
	if below, known := sqlMemoryBelow(d.version, name, gb); !known || d.holds(name, below) {
		parts = append(parts, "less than the "+memoryGB(gb)+" of memory here")
	}
	b, words := sqlBoundsOf(least, most, gb, about), ""
	switch _, hi, _, known := sqlMemoryBounds(d.version, name, gb); {
	case !known || d.holds(name, hi):
		words = b.String()
	case b.lo > 0:
		words = b.words(b.lo, b.inGB(b.lo)) + " or more"
	}
	if words != "" && about {
		words = "about " + words
	}
	if words != "" {
		parts = append(parts, "Google documents "+words+" for it")
	}
	return strings.Join(parts, "; ")
}

// sqlMemoryHeld is what a list and a report have of a flag that is held
// against the memory of an instance, as numbers of the unit of the flag.
type sqlMemoryHeld struct {
	// Minimum and Maximum are what Google documents for a flag that is
	// allowed a share of the memory, and About says that it gives the two
	// as about: a value is then warned of further out, below WarnedBelow
	// and above WarnedAbove. A flag without a share has WarnedAbove alone,
	// the last value that is less than the whole memory.
	Minimum, Maximum         *int64
	About                    bool
	WarnedBelow, WarnedAbove *int64
	// Below is what Cloud SQL takes less than of a flag with a share: all
	// of the memory.
	Below *int64
	// TooSmall says that Cloud SQL does not take the flag with as little
	// memory.
	TooSmall bool
	// InstanceMB is the least memory, in MB as a tier has it, an instance
	// has to have for Cloud SQL to take the flag at all: what TooSmall is
	// held against. nil for a flag every instance takes.
	InstanceMB *int64
}

// memoryRange is the range of the flag called name on an instance with gb
// of memory, as the table has it in TAKES: an amount that is more than the
// flag takes at all bounds nothing, and is left out. It is empty for a
// flag that holds no memory.
func (d *sqlFlagDefs) memoryRange(name string, gb float64) (r sqlMemoryHeld) {
	lo, hi, about, shared := sqlMemoryBounds(d.version, name, gb)
	if name == sqlBufferPool {
		mb := int64(sqlBufferPoolGB * 1024)
		r.InstanceMB = &mb
	}
	switch {
	case sqlTooSmall("", name, gb, "") != nil:
		r.TooSmall = true
	case shared:
		r.Minimum, r.About = &lo, about
		if d.holds(name, hi) {
			r.Maximum = &hi
		} else if lo == 0 {
			r.Minimum, r.About = nil, false
		}
		if below, above, ok := sqlMemoryWarned(d.version, name, gb); ok {
			r.WarnedBelow, r.WarnedAbove = &below, &above
		}
		if below, ok := sqlMemoryBelow(d.version, name, gb); ok && d.holds(name, below) {
			r.Below = &below
		}
	default:
		// Where the flag takes all of the memory at all, as the table
		// has it.
		if last, ok := sqlMemoryLast(d.version, name, gb); ok && d.holds(name, last+1) {
			r.WarnedAbove = &last
		}
	}
	return r
}

// sqlIsAmount reports whether the value of a flag is an amount, which the
// memory bounds: a negative number, the -1 that stands for no limit or for
// off, is none.
func sqlIsAmount(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	return err != nil || n >= 0
}

// attrs writes the range into the attrs of a row of a report, under the
// names the list has: numbers as text, as from and to are.
func (r sqlMemoryHeld) attrs(into map[string]string) {
	for key, n := range map[string]*int64{"memory_minimum": r.Minimum, "memory_maximum": r.Maximum, "memory_warned_below": r.WarnedBelow, "memory_warned_above": r.WarnedAbove, "memory_below": r.Below,
		"instance_memory_minimum_mb": r.InstanceMB} {
		if n != nil {
			into[key] = strconv.FormatInt(*n, 10)
		}
	}
	if r.About {
		into["memory_about"] = "true"
	}
	if r.TooSmall {
		into["memory_too_small"] = "true"
	}
}

// sqlMemoryEnds are the first and the last value of a flag that holds
// memory that is not warned of on an instance with gb of memory, as numbers
// of the unit of the flag: the ends of what Google documents for a flag
// with a share of the memory, further out for a share it gives as about,
// and the last value below all of the memory for a flag without a share,
// which has no first one. Both are nil for another flag.
func sqlMemoryEnds(version, name string, gb float64) (first, last *int64) {
	if lo, hi, ok := sqlMemoryWarned(version, name, gb); ok {
		return &lo, &hi
	}
	if lo, hi, _, ok := sqlMemoryBounds(version, name, gb); ok {
		return &lo, &hi
	}
	if n, ok := sqlMemoryLast(version, name, gb); ok {
		return nil, &n
	}
	return nil, nil
}

// sqlMemoryAttrs writes what the flags that go with the memory are in the
// attrs of the row of an instance: the names of those that are set, which
// keep their values, in flags_kept, the value of each in flags_values, and
// those among asks that are outside the memory, in
// flags_over_memory and flags_under_memory, with what a script holds them
// against, the last or the first value that is not warned of with gb of
// memory, in flags_memory_warned_above and flags_memory_warned_below. The
// values and the ends are name:number each.
func sqlMemoryAttrs(attrs map[string]string, version string, set []*sqladmin.DatabaseFlags, asks []sqlMemoryAsk, gb float64) {
	var kept, over, under, values, above, below []string
	for _, f := range set {
		if f != nil {
			kept = append(kept, f.Name)
			values = append(values, f.Name+":"+f.Value)
		}
	}
	pair := func(name string, n int64) string { return name + ":" + strconv.FormatInt(n, 10) }
	for _, a := range asks {
		first, last := sqlMemoryEnds(version, a.name, gb)
		switch {
		case a.over():
			over = append(over, a.name)
			if last != nil {
				above = append(above, pair(a.name, *last))
			}
		case a.under():
			under = append(under, a.name)
			if first != nil {
				below = append(below, pair(a.name, *first))
			}
		}
	}
	for key, of := range map[string][]string{"flags_kept": kept, "flags_over_memory": over, "flags_under_memory": under, "flags_values": values,
		"flags_memory_warned_above": above, "flags_memory_warned_below": below} {
		if len(of) > 0 {
			attrs[key] = strings.Join(of, ",")
		}
	}
}

// sqlMemoryLast is the last value of a flag that holds memory without a
// share of it that is not warned of on an instance with gb of memory: the
// last one that is less than all of it, as a number of the unit of the
// flag. ok is false for another flag, and for a memory polyctl does not
// know.
func sqlMemoryLast(version, name string, gb float64) (n int64, ok bool) {
	unit := sqlFlagUnit(version, name)
	if _, _, _, shared := sqlMemoryShare(name, gb); shared || unit.size == 0 || gb <= 0 || !slices.Contains(sqlMemoryFlags, name) {
		return 0, false
	}
	// As over has it, whatever the arithmetic of the division rounds to.
	over := func(n int64) bool {
		a, held := sqlMemoryAskOf(version, name, strconv.FormatInt(n, 10), gb)
		return held && a.over()
	}
	n = int64(math.Ceil(gb*(1<<30)/float64(unit.size))) - 1
	for i := 0; i < 4 && n > 0 && over(n); i++ {
		n--
	}
	for i := 0; i < 4 && !over(n+1); i++ {
		n++
	}
	return n, n >= 0 && !over(n) && over(n+1)
}

// holds reports whether n of its unit is no more than the flag called name
// takes at all: true for a flag without a most.
func (d *sqlFlagDefs) holds(name string, n int64) bool {
	f := d.find(name)
	return f == nil || f.Type != sqlFlagInt || f.MaxValue == 0 || f.MaxValue == math.MaxInt64 || n <= f.MaxValue
}

// sqlMemoryBelow is what a value of a flag that is allowed a share of the
// memory has to be less than on an instance with gb of it: all of it, as a
// number of the unit of the flag. ok is false for another flag.
func sqlMemoryBelow(version, name string, gb float64) (n int64, ok bool) {
	unit := sqlFlagUnit(version, name)
	if _, _, _, shared := sqlMemoryShare(name, gb); !shared || gb <= 0 || unit.size == 0 {
		return 0, false
	}
	return int64(math.Round(gb * (1 << 30) / float64(unit.size))), true
}
