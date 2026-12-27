package gcp

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The tiers of Cloud SQL: what the name of one says, and the tier that has
// a size written as 4H16G.

// sqlTier is what the name of a tier says: the edition it belongs to, its
// size, and whether its disk is a Hyperdisk Balanced.
type sqlTier struct {
	id, edition string
	// cores is 0 for a tier that shares a vCPU, gb 0 for a size polyctl does
	// not know.
	cores     int
	gb        float64
	hyperdisk bool
}

// size writes the size of a tier, "4 vCPUs, 16GB": "" when its name says
// none.
func (t sqlTier) size() string {
	switch {
	case t.cores == 0 && t.gb == 0:
		return ""
	case t.cores == 0:
		return "shared vCPU, " + memoryGB(t.gb)
	case t.gb == 0:
		return output.Count(t.cores, "vCPU", "vCPUs")
	}
	return output.Count(t.cores, "vCPU", "vCPUs") + ", " + memoryGB(t.gb)
}

// words is the size of a tier, its name when that says none.
func (t sqlTier) words() string { return cmp.Or(t.size(), t.id) }

// String writes a tier with its size: "db-custom-4-16384 (4 vCPUs, 16GB)".
func (t sqlTier) String() string {
	if t.size() == "" {
		return t.id
	}
	return t.id + " (" + t.size() + ")"
}

// sqlTierTyped takes a tier typed as the reports and the messages show one,
// with its size in brackets after it, "db-custom-4-15360 (4 vCPUs, 15GB)",
// for that tier: it is s without the brackets. Brackets that say another
// size than the tier has, or that follow something polyctl knows no size
// of, are an error about arg, the argument that s is.
func sqlTierTyped(arg, s string) (string, error) {
	name, rest, ok := strings.Cut(s, " (")
	if !ok || !strings.HasSuffix(rest, ")") {
		return s, nil
	}
	t, _ := sqlTierOf(name)
	switch {
	case t.String() == s:
		return name, nil
	case t.size() != "":
		return "", app.UsageErrf("%s %q: tier %s has %s, which is not what the brackets say; the name alone is the size", arg, s, name, t.size())
	}
	return "", app.UsageErrf("%s %q: a size or a tier is written alone, without brackets after it", arg, s)
}

// The starts of the names of the tiers of some machines. The C4D ones have
// no data cache.
const (
	sqlN4Tier  = "db-custom-N4-"
	sqlC4DTier = "db-perf-optimized-C4D-"
)

var (
	sqlCustomTierRE = regexp.MustCompile(`^db-custom-(N4-)?([1-9]\d*)-([1-9]\d*)$`)
	// sqlN1TierRE are the tiers of before the custom ones, which instances
	// still have.
	sqlN1TierRE = regexp.MustCompile(`^db-n1-(standard|highmem)-(\d+)$`)
)

// sqlFamily are the fixed sizes of one kind of machine of Enterprise Plus:
// tiers named prefix<vCPUs>.
type sqlFamily struct {
	prefix    string
	hyperdisk bool
	// memoryGB is the memory of the sizes by their vCPUs.
	memoryGB map[int]int
}

// sqlFamilies are the machines of Enterprise Plus, as the Cloud SQL Admin
// API lists them. A new instance gets one of the first unless it is named.
var sqlFamilies = []sqlFamily{
	{prefix: "db-perf-optimized-N-", memoryGB: map[int]int{2: 16, 4: 32, 8: 64, 16: 128, 32: 256, 48: 384, 64: 512, 80: 640, 96: 768, 128: 864}},
	{prefix: "db-memory-optimized-N-", memoryGB: map[int]int{4: 128, 8: 256, 16: 512}},
	{prefix: "db-c4a-highmem-", hyperdisk: true, memoryGB: map[int]int{2: 16, 4: 32, 8: 64, 16: 128, 32: 256, 48: 384, 64: 512, 72: 576}},
	{prefix: "db-perf-optimized-C4-", hyperdisk: true, memoryGB: map[int]int{2: 15, 4: 31, 8: 62}},
	{prefix: sqlC4DTier, hyperdisk: true, memoryGB: map[int]int{2: 15, 4: 31, 8: 63, 16: 126, 32: 252, 48: 378, 64: 504, 96: 756, 192: 1512}},
}

// tiers are the names of the sizes of a family, the smallest first.
func (f sqlFamily) tiers() (ids []string) {
	for _, n := range slices.Sorted(maps.Keys(f.memoryGB)) {
		ids = append(ids, f.prefix+strconv.Itoa(n))
	}
	return ids
}

// sizes are the sizes of a family as people write them: "2H16G, 4H32G".
func (f sqlFamily) sizes() string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(f.memoryGB)) {
		out = append(out, fmt.Sprintf("%dH%dG", n, f.memoryGB[n]))
	}
	return strings.Join(out, ", ")
}

// sqlFamilyOf finds the family of a tier and its vCPUs.
func sqlFamilyOf(id string) (f sqlFamily, vcpus int, ok bool) {
	for _, f := range sqlFamilies {
		if rest, found := strings.CutPrefix(id, f.prefix); found {
			if n, err := strconv.Atoi(rest); err == nil && n > 0 {
				return f, n, true
			}
		}
	}
	return sqlFamily{}, 0, false
}

// sqlTierOf reads the name of a tier. known is false for a tier polyctl
// does not know: Cloud SQL then says whether it exists.
func sqlTierOf(id string) (t sqlTier, known bool) {
	if i := slices.Index(sqlSharedCoreTiers, id); i >= 0 {
		return sqlTier{id: id, edition: sqlEnterprise, gb: []float64{0.6, 1.7}[i]}, true
	}
	if m := sqlCustomTierRE.FindStringSubmatch(id); m != nil {
		cores, _ := strconv.Atoi(m[2])
		mib, _ := strconv.ParseFloat(m[3], 64)
		return sqlTier{id: id, edition: sqlEnterprise, cores: cores, gb: mib / 1024, hyperdisk: m[1] != ""}, true
	}
	if m := sqlN1TierRE.FindStringSubmatch(id); m != nil {
		cores, _ := strconv.Atoi(m[2])
		return sqlTier{id: id, edition: sqlEnterprise, cores: cores, gb: float64(cores) * map[string]float64{"standard": 3.75, "highmem": 6.5}[m[1]]}, true
	}
	if f, cores, ok := sqlFamilyOf(id); ok {
		return sqlTier{id: id, edition: sqlEnterprisePlus, cores: cores, gb: float64(f.memoryGB[cores]), hyperdisk: f.hyperdisk}, true
	}
	return sqlTier{id: id}, false
}

// sqlTierForSize is the tier of an edition with a size written as 4H16G: a
// custom one of Enterprise, one of the fixed sizes of Enterprise Plus. like
// is the tier the instance has ("" for a new one): it stays on machines of
// its kind, or on others that take its disk. arg names the size in messages.
func sqlTierForSize(arg string, size platform.TypeShorthand, edition, like string) (string, error) {
	mib := size.MemoryMiB()
	// A memory that is no whole number of MB is that of no tier: it is not
	// rounded to one, as 15.24999G would be to the 15.25GB there are.
	whole := size.WholeMiB()
	if edition == sqlEnterprisePlus {
		if !whole {
			mib = -1
		}
		return sqlFixedTierForSize(arg, size.Text, size.Cores, mib, like)
	}
	prefix := "db-custom-"
	if strings.HasPrefix(like, sqlN4Tier) {
		prefix = sqlN4Tier
	}
	fault := sqlCustomFault(size.Cores, mib, prefix == sqlN4Tier)
	if fault == "" && !whole {
		fault = "the memory is a multiple of 0.25GB"
	}
	if fault != "" {
		n4 := prefix == sqlN4Tier
		// The size the instance has is no new one.
		written := func(cores, m int) string {
			s := fmt.Sprintf("%dH%sG", cores, strconv.FormatFloat(float64(m)/1024, 'f', -1, 64))
			if has, known := sqlTierOf(like); known && has.cores == cores && has.gb*1024 == float64(m) {
				s += ", which it has already"
			}
			return s
		}
		near := ""
		if m, ok := sqlNearestMiB(size.Cores, mib, n4); ok {
			near = fmt.Sprintf("; the nearest size with %s is %s", output.Count(size.Cores, "vCPU", "vCPUs"), written(size.Cores, m))
		} else {
			// A number of vCPUs no tier has: the numbers next to it that
			// one has, each with the memory nearest to the one asked for.
			var sizes []string
			for _, cores := range sqlNearestCores(size.Cores, n4) {
				if m, ok := sqlNearestMiB(cores, mib, n4); ok {
					sizes = append(sizes, written(cores, m))
				}
			}
			switch len(sizes) {
			case 0:
			case 1:
				near = "; the nearest size is " + sizes[0]
			default:
				// "a, which it has already, and b" keeps its comma.
				sep := " and "
				if strings.Contains(sizes[0], ",") {
					sep = ", and "
				}
				near = "; the nearest sizes are " + sizes[0] + sep + sizes[1]
			}
		}
		return "", app.UsageErrf("%s %s: %s%s", arg, size.Text, fault, near)
	}
	return fmt.Sprintf("%s%d-%d", prefix, size.Cores, mib), nil
}

// sqlCustomFault says why there is no custom tier of a size, "" when there
// is one.
func sqlCustomFault(cores, mib int, n4 bool) string {
	perCPU := float64(mib) / 1024 / float64(max(cores, 1))
	switch {
	case n4 && (cores < 2 || cores > 80 || cores%2 != 0):
		return "the N4 machines have an even number of vCPUs up to 80"
	case n4 && (perCPU < 2 || perCPU > 8):
		return "the N4 machines have 2 to 8GB of memory for each vCPU"
	case n4:
		return ""
	case cores < 1 || cores > 96 || cores > 1 && cores%2 != 0:
		return "the Enterprise edition has 1 vCPU, or an even number of them up to 96"
	case perCPU < 0.9 || perCPU > 6.5 || mib < 3840:
		return "the Enterprise edition has 0.9 to 6.5GB of memory for each vCPU, and 3.75GB or more"
	case mib%256 != 0:
		return "the memory is a multiple of 0.25GB"
	}
	return ""
}

// sqlNearestCores are the numbers of vCPUs a custom tier has that are next
// to cores, which none has: the even numbers on both sides of an odd one,
// and the least or the most there is for one outside them.
func sqlNearestCores(cores int, n4 bool) []int {
	least, most := 1, 96
	if n4 {
		least, most = 2, 80
	}
	switch {
	case cores < least:
		return []int{least}
	case cores > most:
		return []int{most}
	}
	return []int{cores - 1, cores + 1}
}

// sqlNearestMiB is the memory of the custom tier with cores vCPUs that is
// nearest to mib: within what the machines have for each vCPU, a multiple
// of 0.25GB. ok is false for a number of vCPUs no custom tier has.
func sqlNearestMiB(cores, mib int, n4 bool) (near int, ok bool) {
	const step = 256
	lo, hi := max(0.9*float64(cores)*1024, 3840), 6.5*float64(cores)*1024
	switch {
	case n4 && (cores < 2 || cores > 80 || cores%2 != 0), !n4 && (cores < 1 || cores > 96 || cores > 1 && cores%2 != 0):
		return 0, false
	case n4:
		lo, hi = 2*float64(cores)*1024, 8*float64(cores)*1024
	}
	least, most := int(math.Ceil(lo/step))*step, int(math.Floor(hi/step))*step
	near = int(math.Round(float64(mib)/step)) * step
	return min(max(near, least), most), true
}

// sqlServerCores are the most vCPUs the smaller editions of SQL Server have
// on a custom tier.
var sqlServerCores = map[string]int{"EXPRESS": 8, "WEB": 32, "STANDARD": 48}

// sqlTierFault says why a tier does not run a version, "" when it does or
// when polyctl does not know the tier.
func sqlTierFault(id, version string) string {
	server := sqlEngine(version) == sqlSQLServer
	if server && slices.Contains(sqlSharedCoreTiers, id) {
		return "it does not run SQL Server"
	}
	m := sqlCustomTierRE.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	cores, _ := strconv.Atoi(m[2])
	mib, _ := strconv.Atoi(m[3])
	if fault := sqlCustomFault(cores, mib, m[1] != ""); fault != "" {
		if near, ok := sqlNearestMiB(cores, mib, m[1] != ""); ok {
			return fault + fmt.Sprintf("; the nearest tier with %s is db-custom-%s%d-%d", output.Count(cores, "vCPU", "vCPUs"), m[1], cores, near)
		}
		// A number of vCPUs no tier has: the tiers with the numbers next
		// to it, as a size written 3H12G names them.
		var tiers []string
		for _, c := range sqlNearestCores(cores, m[1] != "") {
			if near, ok := sqlNearestMiB(c, mib, m[1] != ""); ok {
				tiers = append(tiers, fmt.Sprintf("db-custom-%s%d-%d", m[1], c, near))
			}
		}
		switch len(tiers) {
		case 0:
		case 1:
			fault += "; the nearest tier is " + tiers[0]
		default:
			fault += "; the nearest tiers are " + tiers[0] + " and " + tiers[1]
		}
		return fault
	}
	edition := version[strings.LastIndex(version, "_")+1:]
	if most := sqlServerCores[edition]; server && m[1] == "" && most > 0 && cores > most {
		return fmt.Sprintf("SQL Server %s has up to %d vCPUs", strings.ToUpper(edition[:1])+strings.ToLower(edition[1:]), most)
	}
	return ""
}

// sqlTierNameFault says why a name is not that of a tier, before anything
// is looked up: "" when it may be one.
func sqlTierNameFault(id string) string {
	if strings.HasPrefix(id, "db-custom-") && !sqlCustomTierRE.MatchString(id) {
		return "a custom tier is named db-custom-<vCPUs>-<MB of memory>, such as db-custom-4-16384"
	}
	return ""
}

// checkSQLTierListed refuses the name of a tier of a fixed size that Cloud
// SQL does not list. The custom tiers are not in its list; and when the
// list cannot be read, Cloud SQL says whether there is such a tier as the
// instance is changed.
func (c *client) checkSQLTierListed(ctx context.Context, rt *app.Runtime, id string) error {
	if sqlCustomTierRE.MatchString(id) {
		return nil
	}
	call := c.sql.Tiers.List(c.project)
	c.asProject(call)
	res, err := call.Context(ctx).Do()
	if err != nil {
		rt.Verbosef("note: the tier %s is not checked: the tiers of Cloud SQL could not be listed: %v", id, c.sqlErr(err))
		return nil
	}
	var names []string
	for _, t := range res.Items {
		if t != nil && t.Tier != "" {
			names = append(names, t.Tier)
		}
	}
	if len(names) == 0 || slices.Contains(names, id) {
		return nil
	}
	hint := "; a size such as 4H16G names one"
	if n := platform.Nearest(id, names); n != "" {
		hint = ", did you mean " + n + "?"
	}
	return app.UsageErrf("Cloud SQL has no tier called %s%s", id, hint)
}

// sqlFixedTierForSize is sqlTierForSize for Enterprise Plus: text is the
// size as it was given.
func sqlFixedTierForSize(arg, text string, cores, mib int, like string) (string, error) {
	try := sqlFamilies[:1]
	if own, _, ok := sqlFamilyOf(like); ok {
		try = []sqlFamily{own}
		for _, f := range sqlFamilies {
			if f.prefix != own.prefix && f.hyperdisk == own.hyperdisk {
				try = append(try, f)
			}
		}
	}
	for _, f := range try {
		if gb := f.memoryGB[cores]; gb > 0 && gb*1024 == mib {
			return f.prefix + strconv.Itoa(cores), nil
		}
	}
	return "", app.UsageErrf("%s %s is not a size of the Enterprise Plus edition: those are %s", arg, text, try[0].sizes())
}

// askSQLTier chooses one of the tiers ids on a terminal, or takes another
// size or tier typed, which check accepts. arg names it in messages; the
// list starts at first, at its top when that is "". note, when there is
// one, is what the list says about a tier beside it.
func askSQLTier(rt *app.Runtime, title, arg string, ids []string, first string, note func(id string) string, check func(string) error) (string, error) {
	var opts []prompt.Option
	for _, id := range ids {
		t, _ := sqlTierOf(id)
		cells := []string{t.size(), sqlEditionTitle[t.edition], id}
		if note != nil {
			cells = append(cells, note(id))
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(cells...), Value: id})
	}
	return rt.Choose(app.Choice{Title: title, Arg: arg, Options: opts, Default: first, Required: true, What: "tier",
		CreateLabel: "Another size...", CreateAsks: true, Create: func() (string, error) {
			return rt.AskInput(arg, "Size, such as 4H16G, or the exact name of a tier", "", func(s string) error { return plainUsage(check(s)) })
		}})
}
