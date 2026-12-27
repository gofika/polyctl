package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// The vCPUs and the memory of a Cloud SQL instance: its tier, which a
// restart changes.

// resizeTiersOffered are the tiers a terminal lists for the instance: those
// of its edition whose disk is the one it has, without the tier it has.
func (l *locatedSQL) resizeTiersOffered() []string {
	v := l.view()
	var ids []string
	own, _, plus := sqlFamilyOf(v.Tier)
	switch {
	case plus:
		ids = own.tiers()
	case strings.HasPrefix(v.Tier, sqlN4Tier):
		for _, size := range []string{"2-8192", "4-16384", "8-32768", "16-65536", "32-131072"} {
			ids = append(ids, sqlN4Tier+size)
		}
	default:
		ids = slices.DeleteFunc(slices.Clone(sqlTiersOffered), func(id string) bool {
			t, _ := sqlTierOf(id)
			return t.edition != cmp.Or(v.Edition, sqlEnterprise) || sqlTierFault(id, v.DatabaseVersion) != ""
		})
	}
	now, _ := sqlTierOf(v.Tier)
	return slices.DeleteFunc(ids, func(id string) bool {
		t, _ := sqlTierOf(id)
		return id == v.Tier || t.size() == now.size()
	})
}

// sqlTierNextTo is the tier of ids, which are in the order of their sizes,
// that a list of new sizes starts at: the next larger one than now, or the
// largest when there is none, not the smallest of them all.
func sqlTierNextTo(now sqlTier, ids []string) string {
	for _, id := range ids {
		if t, _ := sqlTierOf(id); t.cores > now.cores || t.cores == now.cores && t.gb > now.gb {
			return id
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

// checkSize refuses a <size> that is neither one nor the name of a tier,
// before anything is looked up.
func checkSize(s string) error {
	if fault := sqlTierNameFault(s); fault != "" {
		return app.UsageErrf("<size> %q: %s", s, fault)
	}
	if _, short, err := platform.ParseTypeShorthand(s); short || strings.HasPrefix(s, "db-") {
		return err
	}
	return app.UsageErrf("<size> %q is neither a size such as 4H16G nor the name of a tier, such as db-custom-4-16384", s)
}

// tierFor is the tier <size> means for the instance: one of its edition,
// for the disk it has, that Cloud SQL lists. A size it has already is its
// own tier.
func (l *locatedSQL) tierFor(ctx context.Context, rt *app.Runtime, s string) (string, error) {
	tier, err := l.tierNamed(s)
	if err != nil || tier == l.view().Tier {
		return tier, err
	}
	return tier, l.c.checkSQLTierListed(ctx, rt, tier)
}

// tierNamed is tierFor by what the names of the tiers say.
func (l *locatedSQL) tierNamed(s string) (string, error) {
	s = strings.TrimSpace(s)
	if err := checkSize(s); err != nil {
		return "", err
	}
	v := l.view()
	now, _ := sqlTierOf(v.Tier)
	edition := cmp.Or(v.Edition, now.edition, sqlEnterprise)
	size, short, err := platform.ParseTypeShorthand(s)
	if err != nil {
		return "", err
	}
	if short {
		// The size the instance has, written exactly: one beside it,
		// 4H15.0001G, is a size there is not, and is not read as that one.
		if size.Cores == now.cores && size.WholeMiB() && float64(size.MemoryMiB()) == now.gb*1024 {
			return v.Tier, nil
		}
		if s, err = sqlTierForSize("<size>", size, edition, v.Tier); err != nil {
			return "", err
		}
	}
	t, known := sqlTierOf(s)
	fault := sqlTierFault(s, v.DatabaseVersion)
	switch hyperdisk := v.DiskType == sqlHyperdisk; {
	case !known || s == v.Tier:
		// Cloud SQL says whether a tier polyctl does not know exists.
	case t.edition != edition:
		return "", app.UsageErrf("tier %s is of the %s edition, and Cloud SQL instance %s has the %s edition: a new size keeps the edition", s, sqlEditionTitle[t.edition], v.Name, sqlEditionTitle[edition])
	case t.hyperdisk != hyperdisk:
		return "", app.UsageErrf("tier %s has no disks of the type %s, which Cloud SQL instance %s has: a move to it moves the data to another type of disk, which this command does not do", s, cmp.Or(sqlDiskFlag[v.DiskType], v.DiskType), v.Name)
	case fault != "":
		return "", app.UsageErrf("tier %s: %s", s, fault)
	}
	return s, nil
}

// sqlDurableFlags are the values of flags of MySQL that a change of the size
// without downtime needs: they are the defaults.
var sqlDurableFlags = map[string]string{"sync_binlog": "1", "innodb_flush_log_at_trx_commit": "1", "replica_skip_errors": "off", "slave_skip_errors": "off", "binlog_order_commits": "on"}

// nearZeroDowntime reports whether the instance meets what Google asks for
// to change its size within a second.
func (l *locatedSQL) nearZeroDowntime() bool {
	v := l.view()
	switch engine := sqlEngine(v.DatabaseVersion); {
	case v.Edition != sqlEnterprisePlus || v.Replica:
		return false
	case engine == sqlMySQL:
		for name, value := range v.DatabaseFlags {
			if want, ok := sqlDurableFlags[name]; ok && !strings.EqualFold(value, want) {
				return false
			}
		}
		return v.Backup.PointInTimeRecovery
	case engine == sqlPostgres:
		// A replication slot has to be free.
		for _, name := range []string{"max_wal_senders", "max_replication_slots"} {
			if n, err := strconv.Atoi(v.DatabaseFlags[name]); err == nil && n <= len(v.Replicas) {
				return false
			}
		}
		return true
	}
	return false
}

// resizeDowntime is for how long the database is away while the size of the
// instance changes, as Google documents it.
func (l *locatedSQL) resizeDowntime() string {
	engine := sqlEngine(l.inst.DatabaseVersion)
	switch {
	case l.inst.InstanceType == sqlReadPool:
		return "less than a second"
	case l.nearZeroDowntime():
		return "less than a second as a rule, longer when it is made smaller twice within three hours"
	case engine == sqlMySQL:
		return "several minutes"
	}
	return "less than a minute"
}

// memoryFlags are the flags set on the instance that go with its memory.
func (l *locatedSQL) memoryFlags() (set []*sqladmin.DatabaseFlags) {
	for _, f := range l.setFlags() {
		if f != nil && slices.Contains(sqlMemoryFlags, f.Name) {
			set = append(set, f)
		}
	}
	return set
}

func sqlInstanceResizeCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "resize <instance> [<size>]",
		Short: "Change the vCPUs and the memory of an instance",
		Long: help(docSQLResize,
			`Change the vCPUs and the memory of a Cloud SQL instance. Its data,
addresses and other settings stay. --dry-run shows the size it has and
the one it gets.`,
			`A restart:
  Cloud SQL restarts the instance, which closes its connections. Google
  says the database is away for several minutes with MySQL, for less than
  a minute with PostgreSQL and SQL Server, and for less than a second on
  some primaries of Enterprise Plus. The command says which holds here.`,
			`The size:
  <size> is 4H16G for 4 vCPUs and 16GB, or the exact name of a tier. The
  edition and the type of disk stay. A shared vCPU is a size like any
  other: db-g1-small gives an instance one, and 1H3.75G a vCPU of its
  own again. A read replica has a size of its own.`,
			sqlArgHelp,
			confirmHelp(`  Without <size> you choose one from a list. You confirm the change.`)),
		Example: `  # what would change
  polyctl gcp sql instance resize db-1 4H16G --dry-run

  # in a script: without the question
  polyctl gcp sql instance resize db-1 4H16G --yes

  # by the name of a tier
  polyctl gcp sql instance resize db-2 db-perf-optimized-N-8`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			size := ""
			if len(args) > 1 {
				// A tier copied from a report with its size in brackets
				// is that tier.
				if size, err = sqlTierTyped("<size>", strings.TrimSpace(args[1])); err != nil {
					return err
				}
				if err := checkSize(size); err != nil {
					return err
				}
			} else if !rt.Interactive() {
				return app.UsageErrf("<size> is required: the new size, such as 4H16G, or the name of a tier; with --dry-run a size is held against the instance and its database flags, and nothing is changed")
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			if size == "" {
				if size, err = l.askSize(ctx, rt); err != nil {
					return err
				}
			}
			tier, err := l.tierFor(ctx, rt, size)
			if err != nil {
				return err
			}
			return runSQLResize(ctx, rt, l, tier, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// What the list of sizes says beside one that a database flag rules out,
// and beside one that the change warns about a flag with: short, as the
// rows are wide.
const (
	sqlRuledOut = "needs a flag changed"
	sqlWarnedOf = "warns about a flag"
)

// askSize chooses the new size of the instance on a terminal. A size that a
// database flag rules out is marked in the list, and a note above it names
// the flags; chosen all the same, the size says what to do first, and the
// list comes again.
func (l *locatedSQL) askSize(ctx context.Context, rt *app.Runtime) (string, error) {
	now, _ := sqlTierOf(l.view().Tier)
	offered := l.resizeTiersOffered()
	var flags, warned []string
	for _, id := range offered {
		out, doubts := l.sizeFlags(id)
		for _, a := range out {
			if !slices.Contains(flags, a.is()) {
				flags = append(flags, a.is())
			}
		}
		for _, a := range doubts {
			if !slices.Contains(warned, a.is()) {
				warned = append(warned, a.is())
			}
		}
	}
	note := func(id string) string {
		switch out, doubts := l.sizeFlags(id); {
		case len(out) > 0:
			return sqlRuledOut
		case len(doubts) > 0:
			return sqlWarnedOf
		}
		return ""
	}
	for {
		if len(flags) > 0 {
			rules := "rules"
			if len(flags) > 1 {
				rules = "rule"
			}
			rt.Infof("note: %s, set by hand on %s, %s out the sizes marked %q; choose one of them to see what to do first", strings.Join(flags, " and "), l.name(), rules, sqlRuledOut)
		}
		if len(warned) > 0 {
			suits := "does not suit"
			if len(warned) > 1 {
				suits = "do not suit"
			}
			rt.Infof("note: %s, set by hand on %s, %s the memory of the sizes marked %q: the change says how before it asks", strings.Join(warned, " and "), l.name(), suits, sqlWarnedOf)
		}
		size, err := askSQLTier(rt, fmt.Sprintf("New size of %s (now %s)", l.titled(), now.words()), "<size>", offered, sqlTierNextTo(now, offered), note, func(s string) error {
			tier, err := l.tierFor(ctx, rt, s)
			if err != nil {
				return err
			}
			return l.sizeFault(ctx, tier)
		})
		if err != nil {
			return "", err
		}
		fault := l.sizeFault(ctx, size)
		if fault == nil {
			return size, nil
		}
		rt.Infof("%s", strings.TrimPrefix(plainUsage(fault).Error(), "<size>: "))
	}
}

// sizeFlags are the database flags set on the instance that do not go with
// the memory of a tier. out are those the tier cannot have as they are: the
// ones Cloud SQL allows a share of the memory only, or takes on instances
// with more memory than that. doubts are those the change warns about: a
// value outside what Google documents for that memory, or more than it.
func (l *locatedSQL) sizeFlags(tier string) (out, doubts []sqlMemoryAsk) {
	to, _ := sqlTierOf(tier)
	for _, a := range sqlMemoryAsks(l.inst.DatabaseVersion, l.memoryFlags(), to.gb) {
		switch {
		case a.refused():
			out = append(out, a)
		case a.over() || a.under():
			doubts = append(doubts, a)
		}
	}
	return out, doubts
}

// sizeRuledOut are the database flags set on the instance that a tier
// cannot have as they are.
func (l *locatedSQL) sizeRuledOut(tier string) []sqlMemoryAsk {
	out, _ := l.sizeFlags(tier)
	return out
}

// sqlReplicaSize is what becomes of a read replica while its primary gets a
// tier: note says it in a sentence. same is true for a replica that has the
// tier already, unread for one that could not be read, and by says what is
// in the way of the same tier for one that cannot get it as it is: "tier"
// when there is no such tier for it, or the database flags it has to have
// changed first, with "+" between them. warned are the database flags
// that the change of the replica warns about, once nothing is in its way.
type sqlReplicaSize struct {
	note         string
	same, unread bool
	by, warned   string
	// gb is the memory the replica has, 0 when it is not known, and
	// connections says that it has a max_connections of its own.
	gb          float64
	connections bool
	// name is the replica, and tier and set are the size and the flags it
	// had when it was read, which all of this was said of.
	name, tier string
	set        map[string]string
}

// replicasSized reads the read replicas again that something was said of
// before the instance got a size, the ones in shown that could be read:
// an error names the first one that has another size by now, or another
// value of a flag that goes with the memory, or cannot be read.
func (l *locatedSQL) replicasSized(ctx context.Context, shown []sqlReplicaSize) error {
	for _, s := range shown {
		if s.unread {
			continue
		}
		in, err := l.c.sqlInstance(ctx, s.name)
		if err != nil {
			return sqlMoved{fmt.Errorf("%s, a read replica of %s, could not be read again, and nothing was changed: %w", s.name, l.name(), err)}
		}
		if in.Settings == nil || in.Settings.Tier != s.tier {
			return sqlMoved{fmt.Errorf("%s, a read replica of %s, got another size meanwhile%s: nothing was changed; run the command again", s.name, l.name(), sizeNow(in))}
		}
		now := sqlFlagsSet(in)
		if name := flagDiffers(s.set, now, sqlMemoryFlags); name != "" {
			return sqlMoved{fmt.Errorf("%s, a read replica of %s, got another value of the database flag %s meanwhile%s: nothing was changed; run the command again", s.name, l.name(), name, flagNow(in.DatabaseVersion, name, now))}
		}
	}
	return nil
}

// replicaSize says what becomes of a read replica while the instance gets
// a tier: it keeps its size, and the command that gives it the same one is
// named as a change of its own, which restarts the replica by itself, with
// what the replica has to have changed first, or what that command warns
// about. A replica that cannot be read gets the command alone.
func (l *locatedSQL) replicaSize(ctx context.Context, rt *app.Runtime, replica, tier string) sqlReplicaSize {
	keeps := "its read replica " + replica + " keeps the size it has"
	command := fmt.Sprintf(": polyctl gcp sql instance resize %s %s", l.refOf(replica), tier)
	in, err := l.c.sqlInstance(ctx, replica)
	if err != nil {
		rt.Verbosef("note: the read replica %s could not be read: %v", replica, err)
		return sqlReplicaSize{note: keeps + "; to change that one too, in a restart of its own" + command, unread: true, name: replica}
	}
	r := &locatedSQL{c: l.c, profile: l.profile, inst: in, byProject: l.byProject}
	has, _ := sqlTierOf(r.view().Tier)
	had := sqlFlagsSet(in)
	_, own := had["max_connections"]
	s := sqlReplicaSize{gb: has.gb, connections: own, name: replica, tier: r.view().Tier, set: had}
	if r.view().Tier == tier {
		s.note, s.same = "its read replica "+replica+" has that size already", true
		return s
	}
	if _, err := r.tierNamed(tier); err != nil {
		s.note, s.by = keeps+", and cannot get this one: "+plainUsage(err).Error(), "tier"
		return s
	}
	// The flags that are in the way come before those it warns about: both
	// are named at once, as one plans the work on the replica once.
	out, doubts := r.sizeFlags(tier)
	words := func(asks []sqlMemoryAsk) (flags, is, names string) {
		var set, plain []string
		for _, a := range asks {
			set, plain = append(set, a.is()), append(plain, a.name)
		}
		flags, is = "flag "+strings.Join(set, " and "), "is"
		if len(set) > 1 {
			flags, is = "flags "+strings.Join(set, " and "), "are"
		}
		return flags, is, strings.Join(plain, "+")
	}
	s.note = keeps + "; to change that one too, in a restart of its own"
	if len(out) > 0 {
		flags, is, names := words(out)
		s.note, s.by = fmt.Sprintf("%s, once its database %s %s changed or removed", s.note, flags, is), names
	}
	if len(doubts) > 0 {
		flags, _, names := words(doubts)
		with := ", with a warning about its database "
		if len(out) > 0 {
			with = ", and then with a warning about its database "
		}
		s.note, s.warned = s.note+with+flags, names
	}
	s.note += command
	return s
}

// sizeFault refuses a tier that database flags of the instance rule out,
// and says what to do with them first: all of them at once, with what
// Google documents for each with the memory of the tier, and that the
// instance restarts for it when one of them takes a restart. The flags are
// changed while the instance has the memory of now: where Google documents
// a higher least for that, the message has it too.
func (l *locatedSQL) sizeFault(ctx context.Context, tier string) error {
	out, doubts := l.sizeFlags(tier)
	if len(out) == 0 || tier == l.view().Tier {
		return nil
	}
	a := out[0]
	// The flags are changed with a restart of their own, which the new
	// size then is not: an instance that runs restarts twice.
	again := ""
	if !l.view().Stopped {
		if defs, err := l.flags(ctx); err == nil && slices.ContainsFunc(out, func(a sqlMemoryAsk) bool { return defs.restarts(a.name) }) {
			again = "; that restarts the instance too, before the new size does"
		}
	}
	// The flags the size is warned about once these are out of the way are
	// named with them: the work on the flags is planned once.
	if len(doubts) > 0 {
		var set []string
		for _, d := range doubts {
			set = append(set, d.is())
		}
		again += "; after that, the new size still comes with a warning about " + strings.Join(set, " and ")
	}
	if a.tooSmall() {
		return app.UsageErrf("<size>: %s is set on Cloud SQL instance %s, and Cloud SQL takes this flag on instances with %s of memory or more only, not with the %s it would get: give the flag its default again first, with `polyctl gcp sql flag remove %s %s`%s",
			a.name, l.name(), memoryGB(sqlBufferPoolGB), memoryGB(a.of), l.ref(), a.name, again)
	}
	has, _ := sqlTierOf(l.view().Tier)
	var set, names, ranges, now, leasts []string
	// What the change of a flag warns below: the least that is named, or
	// an amount of its own where Google gives the share as about.
	warned, below := false, "that"
	for _, a := range out {
		set, names = append(set, a.is()), append(names, a.name)
		ranges = append(ranges, sqlMemoryRange(a.name, a.of)+" for "+a.name)
		if least, from, all := sqlMemoryNow(a.name, a.of, has.gb); least != "" {
			now, leasts, warned = append(now, least+" for "+a.name), append(leasts, least), warned || all
			if from != "" && all {
				below = from
			}
		}
	}
	documents, flag := strings.Join(ranges, " and "), "a flag"
	if len(out) == 1 {
		documents, flag = strings.TrimSuffix(documents, a.name)+"it", "the flag"
	}
	documents += " with that memory"
	if len(now) > 0 {
		least := strings.Join(now, " and ")
		switch {
		case len(out) == 1:
			least = leasts[0]
		case len(now) == len(out) && len(slices.Compact(slices.Clone(leasts))) == 1:
			least = leasts[0] + " for each"
		}
		if documents += "; with the " + memoryGB(has.gb) + " it has now, " + least; warned {
			documents += ": the change of " + flag + " warns about a value below " + below
		}
	}
	if len(out) == 1 {
		return app.UsageErrf("<size>: %s is set to %s on Cloud SQL instance %s, %s the %s of memory it would get, and Cloud SQL allows this flag a share of the memory only: change the flag first, with `polyctl gcp sql flag set %s %s=<value>` (Google documents %s), or give it its default again, with `polyctl gcp sql flag remove %s %s`%s",
			a.name, a.shown, l.name(), a.whole(), memoryGB(a.of), l.ref(), a.name, documents, l.ref(), a.name, again)
	}
	return app.UsageErrf("<size>: %s are set on Cloud SQL instance %s, each to as much as the %s of memory it would get or more, and Cloud SQL allows these flags a share of the memory only: change them first, with `polyctl gcp sql flag set %s <name>=<value>` (Google documents %s), or give them their defaults again, with `polyctl gcp sql flag remove %s %s`%s",
		strings.Join(set, " and "), l.name(), memoryGB(a.of), l.ref(), documents, l.ref(), shellquote.Join(names...), again)
}

// sqlPrimarySays is what a new size of a read replica of PostgreSQL says
// of the flags that go by its primary.
type sqlPrimarySays struct {
	// fromPrimary are the flags it gets from its primary, as name=value;
	// byMemory those set on neither, whose default goes by the most memory
	// among them: the name of no instance is the one the default is from,
	// so that they are no flags_from_primary. primaryDefault are those the
	// replica has set while its primary has the default.
	fromPrimary, byMemory, primaryDefault, notes []string
	// primary is the primary that was read, when something is said of it,
	// with the flags it had (theirs) and, when something is said of its
	// memory, its size (tier): they are read again before a change.
	primary, tier string
	theirs        map[string]string
	// lower are the flags the replica has a value of its own of and gets
	// that of its primary all the same, as its own is lower, with the value
	// of the primary: its own is kept, and is not the one it has.
	lower map[string]string
}

// primarySays reads the primary of a read replica of PostgreSQL and says
// what the replica has from it. It gets max_connections from its primary
// when its own is lower or not set, and the default of it goes by the most
// memory among the replica and its primaries: neither goes by the memory
// the replica gets. A value of its own stays, and is the one it has unless
// the default of the primary is higher, which Cloud SQL does not tell.
// sized says that the memory changes: with the same memory nothing is said
// of the primary, but for a value of the replica that is not the one it
// has. changes says that the size changes at all.
func (l *locatedSQL) primarySays(ctx context.Context, rt *app.Runtime, sized, changes bool) (s sqlPrimarySays) {
	s.lower = map[string]string{}
	p, ok := l.primaryRead(ctx, rt)
	if !ok {
		return s
	}
	name, v := l.name(), l.view()
	primary, theirs := v.Primary, sqlFlagsSet(p)
	// The memory the primary has, which a default goes by with that of
	// the replica: ", which has 15GB of memory".
	tierOfPrimary, memory := "", ""
	if p.Settings != nil {
		tierOfPrimary = p.Settings.Tier
		if has, _ := sqlTierOf(tierOfPrimary); has.gb > 0 {
			memory = ", which has " + memoryGB(has.gb) + " of memory,"
		}
	}
	own := sqlFlagsSet(l.inst)
	for _, f := range sqlMemoryFlags {
		if !slices.Contains(sqlReplicaFlags, f) {
			continue
		}
		var mine *string
		if value, isSet := own[f]; isSet {
			mine = &value
		}
		value, has, gets := primaryValue(f, mine, theirs)
		if !sized && (!gets || mine == nil) {
			continue
		}
		s.primary, s.theirs = primary, theirs
		switch {
		case gets && mine != nil:
			s.lower[f] = value
			s.fromPrimary = append(s.fromPrimary, f+"="+value)
			when := ""
			if changes {
				when = ", before the change and after it"
			}
			s.notes = append(s.notes, fmt.Sprintf("%s gets %s=%s from its primary %s, as its own value of %s is lower: that is the one it has%s", name, f, value, primary, *mine, when))
		case gets:
			s.fromPrimary = append(s.fromPrimary, f+"="+value)
			s.notes = append(s.notes, fmt.Sprintf("%s gets %s=%s from its primary %s, and keeps that with the new memory", name, f, value, primary))
		case !has && mine == nil:
			s.byMemory, s.tier = append(s.byMemory, f), tierOfPrimary
			s.notes = append(s.notes, fmt.Sprintf("%s is set neither on %s nor on its primary %s%s and Google documents that its default goes by the most memory among a read replica and its primaries: it does not go by the new memory alone", f, name, primary, cmp.Or(memory, ",")))
		case !has:
			s.primaryDefault, s.tier = append(s.primaryDefault, f), tierOfPrimary
			s.notes = append(s.notes, fmt.Sprintf("%s=%s of %s stays as it is set, and its primary %s%s has its default of the flag, which Cloud SQL does not tell and which goes by the most memory among a read replica and its primaries: %s has that default when it is higher than its own value, and a SQL client shows what it has with SHOW %s", f, *mine, name, primary, memory, name, f))
		}
	}
	return s
}

// attrs writes what was said into the row of a report.
func (s sqlPrimarySays) attrs(attrs map[string]string) {
	if len(s.fromPrimary) > 0 {
		attrs["flags_from_primary"], attrs["primary"] = strings.Join(s.fromPrimary, ","), s.primary
	}
	if len(s.byMemory) > 0 {
		attrs["flags_by_most_memory"], attrs["primary"] = strings.Join(s.byMemory, ","), s.primary
	}
	if len(s.primaryDefault) > 0 {
		attrs["flags_primary_default"], attrs["primary"] = strings.Join(s.primaryDefault, ","), s.primary
	}
	if s.tier != "" {
		attrs["primary_tier"] = s.tier
	}
}

// runSQLResize shows the size the instance has and the one it gets, says
// what the restart means, confirms the change and applies it.
func runSQLResize(ctx context.Context, rt *app.Runtime, l *locatedSQL, tier string, wait bool, timeout time.Duration) error {
	const event = "gcp.sql.instance.resize"
	name, v := l.name(), l.view()
	from, _ := sqlTierOf(v.Tier)
	to, _ := sqlTierOf(tier)
	res := l.resource() + "/tier"
	var plan platform.Plan
	if tier == v.Tier {
		// The flags that go with the memory are held against the size the
		// instance has, as against one it is to get.
		same := map[string]string{"from": tier, "to": tier}
		set := l.memoryFlags()
		asks := sqlMemoryAsks(v.DatabaseVersion, set, from.gb)
		for _, a := range asks {
			if doubt := a.doubt(""); doubt != "" {
				rt.Infof("warning: %s; %s has that size already", doubt, name)
			}
		}
		sqlMemoryAttrs(same, v.DatabaseVersion, set, asks, from.gb)
		// A value of a read replica that is not the one it has is said
		// here as with a new size: a script reads flags_values beside it.
		says := l.primarySays(ctx, rt, false, false)
		says.attrs(same)
		if v.Stopped {
			same["stopped"] = "true"
		}
		for _, note := range says.notes {
			rt.Infof("note: %s", note)
		}
		plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: name, Desc: from.String(), Attrs: same})
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	// The report says what the table, the warning and the notes say: both
	// sizes, and what the change costs.
	desc := from.String() + " -> " + to.String()
	attrs := map[string]string{"from": v.Tier, "to": tier, "restart": strconv.FormatBool(!v.Stopped)}
	settings := &sqladmin.Settings{Tier: tier}
	if d := l.inst.Settings.DataCacheConfig; d != nil && d.DataCacheEnabled && strings.HasPrefix(tier, sqlC4DTier) {
		settings.DataCacheConfig = &sqladmin.DataCacheConfig{ForceSendFields: []string{"DataCacheEnabled"}}
		attrs["data_cache_off"] = "true"
		rt.Infof("note: the data cache of Cloud SQL instance %s goes off: the C4D machines have none. A change back to %s does not turn it on again: gcloud or the console does", name, v.Tier)
	}
	if !v.Stopped {
		desc += "; restarts the instance"
		attrs["downtime"] = l.resizeDowntime()
	} else {
		attrs["stopped"] = "true"
	}
	if err := l.sizeFault(ctx, tier); err != nil {
		return err
	}
	// The flags set by hand that go with the memory keep their values: those
	// that ask for more than the instance gets, or for something outside
	// what Google documents for that much memory, are named.
	set := l.memoryFlags()
	var plain, doubts []string
	var all, more bool
	asks := sqlMemoryAsks(v.DatabaseVersion, set, to.gb)
	for _, a := range asks {
		switch outside := a.outside("the " + memoryGB(to.gb) + " of memory the instance gets"); {
		case outside != "":
			doubts = append(doubts, outside)
		case a.over():
			plain = append(plain, a.is())
			all, more = all || a.gb == a.of, more || a.gb > a.of
		}
	}
	// The flags that are not set and whose default goes by the memory: the
	// database may have another value of them after the change, which
	// neither size tells, an application that counts on one reads from it.
	var defaults []string
	if to.gb != from.gb || to.gb == 0 {
		defaults = sqlDefaultsOfMemory(v.DatabaseVersion, sqlFlagsSet(l.inst), v.Replica)
	}
	if len(defaults) > 0 {
		attrs["flags_default_by_memory"] = strings.Join(defaults, ",")
	}
	sqlMemoryAttrs(attrs, v.DatabaseVersion, set, asks, to.gb)
	// What a read replica of PostgreSQL has from its primary, which the new
	// memory does not change.
	sized := to.gb != from.gb || to.gb == 0
	says := l.primarySays(ctx, rt, sized, true)
	says.attrs(attrs)
	primaryRead, primaryTier, theirsRead, lower, primaryNotes := says.primary, says.tier, says.theirs, says.lower, says.notes
	// The read replicas of PostgreSQL take max_connections over, and that
	// follows the memory when it is not set: with the same memory it stays.
	follow := sqlEngine(v.DatabaseVersion) == sqlPostgres && len(v.Replicas) > 0 && (to.gb != from.gb || to.gb == 0) &&
		!slices.ContainsFunc(set, func(f *sqladmin.DatabaseFlags) bool { return f.Name == "max_connections" })
	// Each read replica keeps its size: the report has which ones have the
	// new one already, and which cannot get it as they are.
	var replicaNotes, same, blocked, blockedBy, warned, unread []string
	// Google documents that the default of max_connections goes by the
	// most memory among a read replica and its primaries. A replica that
	// has the most itself, before the change and after it, and no value of
	// its own, keeps its default: byOwn. Another one may get a new one,
	// and restart for it: may.
	var may, byOwn []string
	// shown are the replicas as they were read: they are read again before
	// the change.
	var shown []sqlReplicaSize
	if len(v.Replicas) > 0 {
		attrs["replicas"], attrs["replicas_restart"] = strings.Join(l.replicaNames(), ","), "false"
		for _, r := range l.replicaNames() {
			s := l.replicaSize(ctx, rt, r, tier)
			shown = append(shown, s)
			switch {
			case !follow:
			case s.gb > 0 && from.gb > 0 && to.gb > 0 && s.gb >= max(from.gb, to.gb) && !s.connections:
				byOwn = append(byOwn, r)
			default:
				may = append(may, r)
			}
			switch {
			case s.same:
				same = append(same, r)
			case s.unread:
				unread = append(unread, r)
			case s.by != "":
				blocked, blockedBy = append(blocked, r), append(blockedBy, r+":"+s.by)
			}
			if s.warned != "" {
				warned = append(warned, r+":"+s.warned)
			}
			replicaNotes = append(replicaNotes, s.note)
		}
		if len(may) > 0 {
			attrs["replicas_restart"] = "possible"
		}
		for key, names := range map[string][]string{"replicas_same_size": same, "replicas_blocked": blocked, "replicas_blocked_by": blockedBy, "replicas_warned": warned, "replicas_unread": unread,
			"replicas_may_restart": may, "replicas_own_memory": byOwn} {
			if len(names) > 0 {
				attrs[key] = strings.Join(names, ",")
			}
		}
	}
	plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: name, Desc: desc, Attrs: attrs, Apply: func(ctx context.Context) (platform.Change, error) {
		in, err := l.unchanged(ctx)
		if err != nil {
			return platform.Change{}, err
		}
		if in.Settings == nil || in.Settings.Tier != v.Tier {
			return platform.Change{}, l.meanwhile("got another size", sizeNow(in))
		}
		// What was said about the flags that go with the memory was said
		// of the values that were shown, and so was which ones are not
		// set and have a default that goes by it.
		said := append(slices.Clone(sqlMemoryFlags), sqlDefaultsByMemory[sqlEngine(v.DatabaseVersion)]...)
		if name := l.flagMoved(in, said); name != "" {
			return platform.Change{}, l.meanwhile("got another value of the database flag "+name, flagNow(v.DatabaseVersion, name, sqlFlagsSet(in)))
		}
		// The time of the restart goes by settings and flags of its own,
		// the edition and the recovery to a point in time among them.
		now := &locatedSQL{c: l.c, profile: l.profile, inst: in, byProject: l.byProject}
		if away := now.resizeDowntime(); !v.Stopped && away != attrs["downtime"] {
			return platform.Change{}, l.meanwhile("got settings by which its restart takes another time", ", which Google gives as "+away+" now")
		}
		// The read replicas were named, each with what becomes of it.
		if has, had := now.replicaNames(), l.replicaNames(); !sqlSameSet(strings.Join(has, ","), strings.Join(had, ",")) {
			return platform.Change{}, l.meanwhile("has other read replicas", ", which are "+cmp.Or(strings.Join(has, ", "), "none")+" now")
		}
		// And the data cache, which a C4D machine has none of.
		cached := func(in *sqladmin.DatabaseInstance) bool {
			return in.Settings != nil && in.Settings.DataCacheConfig != nil && in.Settings.DataCacheConfig.DataCacheEnabled
		}
		if is := cached(in); is != cached(l.inst) && strings.HasPrefix(tier, sqlC4DTier) {
			return platform.Change{}, l.meanwhile("got its data cache turned "+map[bool]string{true: "on", false: "off"}[is], "")
		}
		// So was what a read replica has from its primary: that one is
		// read again too.
		if err := l.primaryUnmoved(ctx, primaryRead, theirsRead, sqlMemoryFlags, primaryTier); err != nil {
			return platform.Change{}, err
		}
		// And what was said of its read replicas, of the sizes and the
		// flags they had.
		if err := l.replicasSized(ctx, shown); err != nil {
			return platform.Change{}, err
		}
		ch, err := l.c.patchSQLInstance(ctx, name, settings, wait, timeout)
		return withAttrs(ch, attrs), l.startFirst(err)
	}})
	question := fmt.Sprintf("Change Cloud SQL instance %s from %s to %s?", l.label(), from.words(), to.words())
	back := "to go back to " + from.words()
	if !v.Stopped {
		rt.Infof("warning: this restarts Cloud SQL instance %s, to change it from %s to %s: its connections are closed, and Google says that the database is away for %s", name, from.words(), to.words(), attrs["downtime"])
		question = fmt.Sprintf("Restart Cloud SQL instance %s to change it from %s to %s?", l.label(), from.words(), to.words())
		back += ", with a restart like this one"
	} else {
		l.noteStaysStopped(rt)
	}
	var warnings []string
	if len(plain) > 0 {
		ask := "this database flag asks for"
		if len(plain) > 1 {
			ask = "these database flags ask for"
		}
		// All of the memory, more than it, or the one for some and the
		// other for the rest.
		memory, least := "the "+memoryGB(to.gb)+" of memory the instance gets", "as much as "
		switch {
		case !all:
			least = "more than "
		case more:
			memory += ", or more"
		}
		warnings = append(warnings, fmt.Sprintf("%s %s%s: %s", ask, least, memory, strings.Join(plain, ", ")))
	}
	for _, doubt := range doubts {
		warnings = append(warnings, doubt+": Cloud SQL may refuse the new size")
	}
	// The last of them says what to do about a flag.
	for i, w := range warnings {
		if i == len(warnings)-1 {
			w += fmt.Sprintf("; `polyctl gcp sql flag set %s <name>=<value>` changes a flag, `polyctl gcp sql flag remove %s <name>` gives it the default of Cloud SQL again", l.ref(), l.ref())
		}
		rt.Infof("warning: %s", w)
	}
	if len(set) > 0 {
		// Every flag set by hand stays; these are the ones that hold
		// memory or go by it, which a new size is held against.
		flags, them := "these database flags hold memory or go by it, were set by hand and keep their values", "them"
		if len(set) == 1 {
			flags, them = "this database flag holds memory or goes by it, was set by hand and keeps its value", "it"
		}
		// A value of a read replica that is below that of its primary is
		// kept as it is set, and is not the one the replica has: it is
		// written as the lists have it, "400 (its primary has 500)".
		shown := sqlFlagsShown(v.DatabaseVersion, set)
		for i, f := range set {
			if theirs, gets := lower[f.Name]; gets {
				shown[i] += " (its primary has " + shownFlag(v.DatabaseVersion, f.Name, theirs) + ")"
			}
		}
		rt.Infof("note: %s with the new memory: %s (`polyctl gcp sql flag set %s <name>=<value>` changes %s); another flag set by hand stays as it is too, and is not named here", flags, strings.Join(shown, ", "), l.ref(), them)
	}
	switch len(defaults) {
	case 0:
	case 1:
		rt.Infof("note: %s is not set on %s, and Google documents that its default goes by the memory: the database may have another value of it with the new size; in a SQL client, %s", defaults[0], name, sqlShowFlags(v.DatabaseVersion, defaults, ""))
	default:
		rt.Infof("note: %s are not set on %s, and Google documents that their defaults go by the memory: the database may have other values of them with the new size; in a SQL client, %s",
			strings.Join(defaults, ", "), name, sqlShowFlags(v.DatabaseVersion, defaults, ""))
	}
	for _, note := range append(primaryNotes, replicaNotes...) {
		rt.Infof("note: %s", note)
	}
	const rule = "the default of max_connections, which is not set here, goes by the most memory among a read replica and its primaries"
	switch len(may) {
	case 0:
	case 1:
		rt.Infof("note: its read replica %s may restart too: %s, and the replica takes a new one over when that changes", may[0], rule)
	default:
		rt.Infof("note: its read replicas %s may restart too: %s, and they take a new one over when that changes", strings.Join(may, ", "), rule)
	}
	for _, r := range byOwn {
		rt.Infof("note: its read replica %s does not restart for a new default of max_connections: that one goes by the most memory among a read replica and its primaries, which %s has itself, before the change and after it", r, r)
	}
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, "Cloud SQL instance "+name+" keeps its size"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the new size of Cloud SQL instance %s is requested; `polyctl gcp sql operation list %s` shows how it goes", name, l.ref())
	}
	rt.Infof("%s: polyctl gcp sql instance resize %s %s", back, l.ref(), v.Tier)
	if attrs["data_cache_off"] != "" {
		rt.Infof("note: that leaves the data cache off, which gcloud or the console turns on again")
	}
	return nil
}
