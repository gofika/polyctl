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
// that hold an amount of memory are held against that of the instance; the
// ones that hold room on the disk (the logs, the temporary files) are none.
var sqlMemoryFlags = []string{
	// MySQL
	"max_connections", "innodb_buffer_pool_size", "innodb_log_buffer_size", "tmp_table_size", "max_heap_table_size", "temptable_max_ram",
	"join_buffer_size", "sort_buffer_size", "read_buffer_size", "read_rnd_buffer_size", "key_buffer_size",
	// PostgreSQL
	"shared_buffers", "effective_cache_size", "work_mem", "maintenance_work_mem", "autovacuum_work_mem", "logical_decoding_work_mem",
	"temp_buffers", "wal_buffers",
	// SQL Server
	"max server memory (mb)", "user connections",
}

// sqlBufferPool is the flag of MySQL that Cloud SQL takes on instances with
// sqlBufferPoolGB of memory or more only: 3,840MiB.
const (
	sqlBufferPool   = "innodb_buffer_pool_size"
	sqlBufferPoolGB = 3.75
)

// sqlMemoryShare is the share of the memory of an instance with gb of it
// that Google documents for a flag: the least and the most it takes. Those
// of the buffer pool of MySQL are about: "Your exact values may vary", and
// the ones Google lists for single machine types are up to three points
// away from them. ok is false for a flag without a share.
func sqlMemoryShare(name string, gb float64) (least, most float64, about, ok bool) {
	switch name {
	case "shared_buffers":
		return 0.1, 0.6, false, true
	case "effective_cache_size":
		return 0.1, 0.7, false, true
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

// sqlMemoryAsk is the value of a flag that holds memory, against the memory
// of an instance.
type sqlMemoryAsk struct {
	name string
	// shown is the value in words: "5368709120B (5GB)".
	shown string
	// gb is how much the value holds, of the memory an instance has.
	gb, of float64
	// least and most are the shares of the memory Google documents for the
	// flag, when shared says there are any.
	least, most   float64
	about, shared bool
}

// sqlMemoryAskOf is what the value of a flag asks of an instance with gb of
// memory. ok is false for a flag that holds no memory, a value that is no
// number, and a memory polyctl does not know.
func sqlMemoryAskOf(version, name, value string, gb float64) (a sqlMemoryAsk, ok bool) {
	unit := sqlFlagUnit(version, name)
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || unit.size == 0 || gb <= 0 || !slices.Contains(sqlMemoryFlags, name) {
		return a, false
	}
	a = sqlMemoryAsk{name: name, shown: shownFlag(version, name, value), gb: float64(n) * float64(unit.size) / (1 << 30), of: gb}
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

// whole says how the value compares with the whole memory when the instance
// cannot hold it: "more than" it, and for a flag that is allowed a share of
// the memory "as much as" it too. "" for a value below that.
func (a sqlMemoryAsk) whole() string {
	switch {
	case a.gb > a.of:
		return "more than"
	case a.shared && a.gb == a.of:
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

// over and under report whether the value is more than the instance has or
// than Google documents as the most for it, and less than the least.
func (a sqlMemoryAsk) over() bool {
	return a.gb > a.of || a.shared && a.gb > (a.most+a.slack())*a.of
}

func (a sqlMemoryAsk) under() bool { return a.shared && a.gb < (a.least-a.slack())*a.of }

// gbWords writes an amount of memory with one decimal: "1.7GB".
func gbWords(gb float64) string { return memoryGB(math.Round(gb*10) / 10) }

// percent writes a share: "60%".
func percent(share float64) string { return strconv.Itoa(int(math.Round(share*100))) + "%" }

// shares writes the range Google documents for the flag: "10% to 60% of the
// memory, 1.5GB to 9GB".
func (a sqlMemoryAsk) shares() string {
	about := ""
	if a.about {
		about = "about "
	}
	return fmt.Sprintf("%s%s to %s of the memory, %s to %s", about, percent(a.least), percent(a.most), gbWords(a.least*a.of), gbWords(a.most*a.of))
}

// sqlMemoryRange is the range Google documents for a flag on an instance
// with gb of memory, in words: "1.5GB to 9GB", "about 1.5GB to 3.9GB". ""
// for a flag without one, and for a memory polyctl does not know.
func sqlMemoryRange(name string, gb float64) string {
	least, most, about, ok := sqlMemoryShare(name, gb)
	if !ok || gb <= 0 {
		return ""
	}
	words := gbWords(least*gb) + " to " + gbWords(most*gb)
	if about {
		return "about " + words
	}
	return words
}

// outside says that the value is outside the range Google documents for
// the flag: "shared_buffers=1310720 x 8KB (10GB) is above the 9GB that
// Google documents as the most for it with <memory> (60%)". memory says
// which memory that is. "" for a value within the range and for a flag
// without one.
func (a sqlMemoryAsk) outside(memory string) string {
	side, end, share := "above", "most", a.most
	switch {
	case !a.shared:
		return ""
	case a.under():
		side, end, share = "below", "least", a.least
	case !a.over():
		return ""
	}
	about := ""
	if a.about {
		about = "about "
	}
	limit := gbWords(share * a.of)
	return fmt.Sprintf("%s is %s the %s that Google documents as the %s for it with %s (%s%s)", a.isBeside(limit), side, limit, end, memory, about, percent(share))
}

// isBeside writes the flag with its value for a sentence that has limit in
// it: a value that reads like the limit when both are rounded has as many
// decimals as tell them apart, "(1.46GB)" beside "1.5GB".
func (a sqlMemoryAsk) isBeside(limit string) string {
	if !strings.HasSuffix(a.shown, "("+limit+")") {
		return a.is()
	}
	for decimals := 2.0; decimals <= 4; decimals++ {
		scale := math.Pow(10, decimals)
		if exact := memoryGB(math.Round(a.gb*scale) / scale); exact != limit {
			return a.name + "=" + strings.TrimSuffix(a.shown, "("+limit+")") + "(" + exact + ")"
		}
	}
	return a.is()
}

// is writes the flag with its value: "work_mem=4194304KB (4GB)".
func (a sqlMemoryAsk) is() string { return a.name + "=" + a.shown }

// doubt is the warning about a value that the instance may not hold: one
// outside what Google documents for its memory, which Cloud SQL may refuse
// with what, or one of more than the memory. "" for a value without one.
func (a sqlMemoryAsk) doubt(what string) string {
	memory := "the " + memoryGB(a.of) + " of memory of the instance"
	switch outside := a.outside(memory); {
	case outside != "":
		return outside + ": Cloud SQL may refuse " + what
	case a.over():
		return a.is() + " is more than " + memory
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

// sqlMemoryTakes is what a flag that is allowed a share of the memory takes
// on an instance with gb of it, to go with what the flag takes anywhere:
// "Google documents 1.5GB to 9GB for the 15GB of memory here". "" for
// another flag, and for a memory polyctl does not know.
func sqlMemoryTakes(name string, gb float64) string {
	if sqlTooSmall("", name, gb, "") != nil {
		return "not on an instance with less than " + memoryGB(sqlBufferPoolGB) + " of memory, as this one"
	}
	if r := sqlMemoryRange(name, gb); r != "" {
		return "Google documents " + r + " for the " + memoryGB(gb) + " of memory here"
	}
	return ""
}
