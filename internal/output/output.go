// Package output renders command results as table, json or yaml.
package output

import (
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

// Format is an output format.
type Format string

const (
	Table Format = "table"
	JSON  Format = "json"
	YAML  Format = "yaml"
)

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "", "table":
		return Table, nil
	case "json":
		return JSON, nil
	case "yaml", "yml":
		return YAML, nil
	}
	return "", fmt.Errorf("unknown output format %q (expected table, json or yaml)", s)
}

// Grid is a tabular view of a result: a list of objects, one per row.
//
// A table shows what differs between its rows. The command declares which
// of its columns are context and which may be empty; Fold takes out the
// ones that say nothing in this output and returns the words that say the
// folded values once, for the heading line above the table. See "Writing
// tables" in docs/development.md.
type Grid struct {
	Headers []string
	Rows    [][]string
	// Empty is printed instead of the grid when there are no rows.
	Empty string
	// Context names, by header, the columns that say where a row comes
	// from and not what it is: its kind, platform, profile, account,
	// project, region, zone. A context column whose value is the same on
	// every row leaves the table, and the heading says the value once.
	Context []string
	// Optional names, by header, the columns that leave the table when
	// they are blank ("" or "-") on every row.
	Optional []string
	// Under names, by header, the context column a context column is a
	// part of (the account of a profile, the zone of a region). When
	// each value of the outer column has one value of the inner one on
	// the rows of this output, the inner column only repeats the outer
	// one and leaves the table.
	Under map[string]string
	// Said names, by header, the context columns whose shared value the
	// heading need not say: the title of the table says it already ("3
	// networks in project p1"), or it answers nothing the reader asks and
	// the column is only there to tell rows apart (KIND in domain list).
	// Such a column leaves the table like any other, without a word in
	// the heading.
	Said []string
	// Wide names, by header, the columns that leave the table when a
	// terminal has no room for them, the first one first: the id of a
	// record, which its name, type and value stand for. A note then says
	// so. In a file or a pipe they are always there.
	Wide []string
}

// Headers of the two context columns that the heading joins into
// "via <platform>/<profile>".
const (
	HeaderPlatform = "PLATFORM"
	HeaderProfile  = "PROFILE"
)

// Count is "1 zone" or "3 zones": the start of the title of a table.
func Count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// CountOrNo is Count for the title of a list that says what there is none
// of: "no VPC networks".
func CountOrNo(n int, one, many, none string) string {
	if n == 0 {
		return "no " + none
	}
	return Count(n, one, many)
}

// CacheNote marks the status line of an answer of the local inventory.
func CacheNote(cached bool) string {
	if cached {
		return " (local inventory)"
	}
	return ""
}

// blank reports whether a cell says nothing.
func blank(s string) bool { return s == "" || s == "-" }

// Fold returns the grid to print and the folded context values in words
// ("" for none), which Heading puts after the title of the table:
//
//	2 resource sets synced, via cf/default
//
// Context columns that have one value on every row and Optional columns
// that are blank on every row are taken out. A folded column is named by
// its header in lower case and plain words ("resource group rg-1" for
// RESOURCE_GROUP), except PLATFORM and PROFILE, which read "via
// <platform>/<profile>" ("via <platform>" or "profile <profile>" when only
// one of them folds). A context column that is blank on every row, or
// that is named in Said, leaves without a word. A grid
// without rows is returned as it is, and the last column never leaves.
func (g Grid) Fold() (Grid, string) {
	if len(g.Rows) == 0 {
		return g, ""
	}
	cell := func(r []string, i int) string {
		if i < len(r) {
			return r[i]
		}
		return ""
	}
	drop := make([]bool, len(g.Headers))
	var parts []string
	var plat, prof string
	left := len(g.Headers)
	for i, h := range g.Headers {
		first := cell(g.Rows[0], i)
		uniform, empty := true, true
		for _, r := range g.Rows {
			c := cell(r, i)
			uniform = uniform && c == first
			empty = empty && blank(c)
		}
		switch {
		case left == 1:
		case empty && (contains(g.Optional, h) || contains(g.Context, h)):
			drop[i] = true
		case uniform && contains(g.Context, h):
			drop[i] = true
			switch {
			case contains(g.Said, h):
			case h == HeaderPlatform:
				plat = first
			case h == HeaderProfile:
				prof = first
			default:
				parts = append(parts, strings.ToLower(strings.ReplaceAll(h, "_", " "))+" "+first)
			}
		case contains(g.Context, h) && g.repeats(i):
			drop[i] = true
		}
		if drop[i] {
			left--
		}
	}
	switch {
	case plat != "" && prof != "":
		parts = append(parts, "via "+plat+"/"+prof)
	case plat != "":
		parts = append(parts, "via "+plat)
	case prof != "":
		parts = append(parts, "profile "+prof)
	}
	if left == len(g.Headers) {
		return g, strings.Join(parts, ", ")
	}
	out := g
	out.Headers = keep(g.Headers, drop)
	out.Rows = make([][]string, len(g.Rows))
	for i, r := range g.Rows {
		out.Rows[i] = keep(r, drop)
	}
	return out, strings.Join(parts, ", ")
}

// repeats reports whether column i is under another column (see Under)
// and has one value for each value of that column.
func (g Grid) repeats(i int) bool {
	outer := -1
	for j, h := range g.Headers {
		if name, ok := g.Under[g.Headers[i]]; ok && h == name {
			outer = j
		}
	}
	if outer < 0 {
		return false
	}
	seen := map[string]string{}
	for _, r := range g.Rows {
		if i >= len(r) || outer >= len(r) {
			return false
		}
		if v, ok := seen[r[outer]]; ok && v != r[i] {
			return false
		}
		seen[r[outer]] = r[i]
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// keep returns the cells of r whose column is not dropped.
func keep(r []string, drop []bool) []string {
	out := make([]string, 0, len(r))
	for i, c := range r {
		if i >= len(drop) || !drop[i] {
			out = append(out, c)
		}
	}
	return out
}

// untitled is the grid of a table that has no title: its context columns
// stay in the table when they say something, as a heading line of folded
// values alone ("az us-east-1a") would not say what it is about. They
// still leave when they are blank on every row.
func (g Grid) untitled() Grid {
	g.Optional = append(append([]string(nil), g.Optional...), g.Context...)
	g.Context = nil
	return g
}

// Heading is the heading line of a table: its title, then what Fold took
// out of it. Either may be "".
func Heading(title, folded string) string {
	if title == "" || folded == "" {
		return title + folded
	}
	return title + ", " + folded
}

// Render writes value in the requested format to w. For Table, grid() is
// called to build the rows, which are folded (see Grid.Fold); for json/yaml
// the value itself is encoded, with every field, and grid is not called.
//
// The heading line goes to head, which is not where the result goes
// (stderr): title in every format, followed in a table by the context
// values folded out of it. Nothing is written for an empty title, and the
// table then keeps its context columns: folded values need the title to
// say what they are about.
func Render(w, head io.Writer, f Format, title string, value any, grid func() Grid) error {
	value = nonNilSlice(value)
	var g Grid
	heading := title
	if f != JSON && f != YAML {
		g = grid()
		if title == "" {
			g = g.untitled()
		}
		var folded string
		g, folded = g.Fold()
		heading = Heading(title, folded)
		if len(g.Rows) == 0 && strings.HasPrefix(title, "no ") {
			// The title says there is none, and where (CountOrNo).
			g.Empty, g.Headers = "", nil
		}
	}
	if heading != "" {
		if _, err := fmt.Fprintln(head, Clean(heading)); err != nil {
			return err
		}
	}
	switch f {
	case JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(value)
	case YAML:
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		defer enc.Close()
		return enc.Encode(value)
	default:
		left, err := renderRows(w, g)
		if err == nil && len(left) > 0 {
			_, err = fmt.Fprintln(head, leftOut(left))
		}
		return err
	}
}

// nonNilSlice returns v with every nil slice turned into an empty one, at
// the top level and inside structs (embedded ones included), pointers,
// interfaces, maps, arrays and slices, so JSON prints [] not null. v itself
// is not modified: what holds a nil slice is copied. Values that marshal
// themselves (json, yaml or text marshalers) and byte slices are left
// alone.
func nonNilSlice(v any) any {
	if v == nil {
		return nil
	}
	rv, changed := fillSlices(reflect.ValueOf(v), 0)
	if !changed {
		return v
	}
	return rv.Interface()
}

var (
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	yamlMarshaler = reflect.TypeFor[yaml.Marshaler]()
	textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()
)

// marshalsItself reports whether values of t encode themselves.
func marshalsItself(t reflect.Type) bool {
	for _, m := range []reflect.Type{jsonMarshaler, yamlMarshaler, textMarshaler} {
		if t.Implements(m) || reflect.PointerTo(t).Implements(m) {
			return true
		}
	}
	return false
}

// maxFillDepth bounds the recursion of fillSlices (a cyclic value).
const maxFillDepth = 64

// fillSlices returns v with its nil slices made empty, and whether
// anything changed; v is returned as is when nothing did.
func fillSlices(v reflect.Value, depth int) (reflect.Value, bool) {
	if !v.IsValid() || depth > maxFillDepth {
		return v, false
	}
	t := v.Type()
	if t.Kind() != reflect.Interface && t.Kind() != reflect.Pointer && marshalsItself(t) {
		return v, false
	}
	switch t.Kind() {
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return v, false
		}
		if v.IsNil() {
			return reflect.MakeSlice(t, 0, 0), true
		}
		var out reflect.Value
		for i := 0; i < v.Len(); i++ {
			e, ok := fillSlices(v.Index(i), depth+1)
			if !ok {
				continue
			}
			if !out.IsValid() {
				out = reflect.MakeSlice(t, v.Len(), v.Len())
				reflect.Copy(out, v)
			}
			out.Index(i).Set(e)
		}
		if out.IsValid() {
			return out, true
		}
	case reflect.Array:
		var out reflect.Value
		for i := 0; i < v.Len(); i++ {
			e, ok := fillSlices(v.Index(i), depth+1)
			if !ok {
				continue
			}
			if !out.IsValid() {
				out = reflect.New(t).Elem()
				out.Set(v)
			}
			out.Index(i).Set(e)
		}
		if out.IsValid() {
			return out, true
		}
	case reflect.Pointer:
		if v.IsNil() || marshalsItself(t.Elem()) {
			return v, false
		}
		e, ok := fillSlices(v.Elem(), depth+1)
		if ok {
			p := reflect.New(t.Elem())
			p.Elem().Set(e)
			return p, true
		}
	case reflect.Interface:
		if v.IsNil() {
			return v, false
		}
		e, ok := fillSlices(v.Elem(), depth+1)
		if ok {
			out := reflect.New(t).Elem()
			out.Set(e)
			return out, true
		}
	case reflect.Map:
		if v.IsNil() {
			return v, false
		}
		var out reflect.Value
		iter := v.MapRange()
		for iter.Next() {
			e, ok := fillSlices(iter.Value(), depth+1)
			if !ok {
				continue
			}
			if !out.IsValid() {
				out = reflect.MakeMapWithSize(t, v.Len())
				all := v.MapRange()
				for all.Next() {
					out.SetMapIndex(all.Key(), all.Value())
				}
			}
			out.SetMapIndex(iter.Key(), e)
		}
		if out.IsValid() {
			return out, true
		}
	case reflect.Struct:
		var out reflect.Value
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				// An unexported field cannot be set; its exported fields
				// promoted by embedding are left as they are.
				continue
			}
			if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == "-" {
				continue
			}
			e, ok := fillSlices(v.Field(i), depth+1)
			if !ok {
				continue
			}
			if !out.IsValid() {
				out = reflect.New(t).Elem()
				out.Set(v)
			}
			out.Field(i).Set(e)
		}
		if out.IsValid() {
			return out, true
		}
	}
	return v, false
}

// RenderGrid folds a grid (see Grid.Fold) and prints it to w: for a table
// that is shown beside a question, on stderr. Results go through Render.
// No column is left out for its width (Wide): the question may be answered
// with it. title says what the rows are ("2 records"); it is printed, followed by
// the folded values, only when something was folded ("2 records, line
// default"), as the text around the table says the rest. Without a title
// the context columns stay in the table.
func RenderGrid(w io.Writer, title string, g Grid) error {
	if title == "" {
		g = g.untitled()
	}
	g, folded := g.Fold()
	if folded != "" {
		if _, err := fmt.Fprintln(w, Clean(Heading(title, folded))); err != nil {
			return err
		}
	}
	g.Wide = nil
	_, err := renderRows(w, g)
	return err
}

// renderRows prints a grid with aligned columns; control characters of the
// cells are escaped (see Clean). On a terminal the table is fitted to its
// width (Grid.fit); the columns left out for that are returned.
func renderRows(w io.Writer, g Grid) (left []string, err error) {
	if len(g.Rows) == 0 {
		if g.Empty != "" {
			_, err := fmt.Fprintln(w, Clean(g.Empty))
			return nil, err
		}
		if len(g.Headers) == 0 {
			return nil, nil
		}
	}
	rows := make([][]string, len(g.Rows))
	for i, r := range g.Rows {
		rows[i] = make([]string, len(r))
		for j, c := range r {
			rows[i][j] = Clean(strings.ReplaceAll(strings.ReplaceAll(c, "\t", " "), "\n", " "))
		}
	}
	g.Rows = rows
	if columns := columnsOf(w); columns > 0 {
		fitted, l, left := g.fit(columns)
		return left, l.write(w, fitted)
	}
	tw := tabwriter.NewWriter(w, 0, 0, gap, ' ', 0)
	if len(g.Headers) > 0 {
		fmt.Fprintln(tw, strings.Join(g.Headers, "\t"))
	}
	for _, r := range g.Rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return nil, tw.Flush()
}

// KV renders a two-column key/value grid (used for single-object views).
func KV(pairs ...string) Grid {
	g := Grid{}
	for i := 0; i+1 < len(pairs); i += 2 {
		g.Rows = append(g.Rows, []string{pairs[i], pairs[i+1]})
	}
	return g
}

// Str formats a scalar, or a list of them, for a table cell.
func Str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case *bool:
		if x == nil {
			return ""
		}
		return fmt.Sprint(*x)
	case *int:
		if x == nil {
			return ""
		}
		return fmt.Sprint(*x)
	case []string:
		return strings.Join(x, ",")
	case []any:
		// A list that was read back from the inventory.
		cells := make([]string, len(x))
		for i, e := range x {
			cells[i] = Str(e)
		}
		return strings.Join(cells, ",")
	default:
		return fmt.Sprint(v)
	}
}
