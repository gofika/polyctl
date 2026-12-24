package output

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

// Screen is a writer that is a terminal of a known width, as a *os.File
// that is one: the tables written to it are fitted to that width.
type Screen struct {
	io.Writer
	Columns int
}

// columnsOf is the width of the terminal w writes to, 0 for anything else:
// what goes to a file or a pipe is never fitted.
func columnsOf(w io.Writer) int {
	switch o := w.(type) {
	case Screen:
		return o.Columns
	case *os.File:
		if n, _, err := term.GetSize(int(o.Fd())); err == nil {
			return n
		}
	}
	return 0
}

// gap is the space between two columns.
const gap = 2

// layout is how a grid is printed on a terminal: the width of each column.
// A cell that is longer than its column is printed in full, and pushes what
// follows it in its row; the other rows stay aligned.
type layout struct {
	widths []int
	// long is how many rows are wider than the terminal.
	long int
}

// lay fits g to a terminal of columns: when the table is wider, its widest
// column gets the space the others leave, so that one long value (the TXT
// record of a DKIM key) wraps its own row and not every row.
func (g Grid) lay(columns int) layout {
	var l layout
	for _, r := range append([][]string{g.Headers}, g.Rows...) {
		for i, c := range r {
			if i == len(l.widths) {
				l.widths = append(l.widths, 0)
			}
			l.widths[i] = max(l.widths[i], ansi.StringWidth(c))
		}
	}
	total := -gap
	widest := 0
	for i, w := range l.widths {
		total += w + gap
		if w > l.widths[widest] {
			widest = i
		}
	}
	if total <= columns {
		return l
	}
	room := l.widths[widest] - (total - columns)
	// The column is as wide as its longest cell that has room, and not
	// narrower than its header.
	fits := 0
	if widest < len(g.Headers) {
		fits = ansi.StringWidth(g.Headers[widest])
	}
	if room < fits {
		// The other columns alone are too wide.
		l.long = len(g.Rows)
		return l
	}
	for _, r := range g.Rows {
		if widest >= len(r) {
			continue
		}
		if w := ansi.StringWidth(r[widest]); w <= room {
			fits = max(fits, w)
		} else {
			l.long++
		}
	}
	l.widths[widest] = fits
	return l
}

// fit is the layout of g on a terminal of columns, after leaving out as
// many of its Wide columns, in their order, as make fewer rows wrap. It
// returns the columns left out.
func (g Grid) fit(columns int) (Grid, layout, []string) {
	best, l := g, g.lay(columns)
	var left []string
	var out []string
	for _, h := range g.Wide {
		i := slices.Index(g.Headers, h)
		if l.long == 0 {
			break
		}
		if i < 0 || len(g.Headers) == 1 {
			continue
		}
		drop := make([]bool, len(g.Headers))
		drop[i] = true
		g.Headers = keep(g.Headers, drop)
		rows := make([][]string, len(g.Rows))
		for j, r := range g.Rows {
			rows[j] = keep(r, drop)
		}
		g.Rows = rows
		out = append(out, h)
		if n := g.lay(columns); n.long < l.long {
			best, l, left = g, n, slices.Clone(out)
		}
	}
	return best, l, left
}

// write prints the rows of g with the widths of l.
func (l layout) write(w io.Writer, g Grid) error {
	var b strings.Builder
	line := func(cells []string) {
		end := 0
		for i, c := range cells {
			if c != "" {
				end = i + 1
			}
		}
		for i, c := range cells[:end] {
			b.WriteString(c)
			if i < end-1 {
				b.WriteString(strings.Repeat(" ", max(0, l.widths[i]-ansi.StringWidth(c))+gap))
			}
		}
		b.WriteByte('\n')
	}
	if len(g.Headers) > 0 {
		line(g.Headers)
	}
	for _, r := range g.Rows {
		line(r)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// leftOut is the note about the columns a narrow terminal left out.
func leftOut(columns []string) string {
	if len(columns) == 1 {
		return fmt.Sprintf("note: the column %s has no room on this terminal; -o json shows it", columns[0])
	}
	return fmt.Sprintf("note: the columns %s have no room on this terminal; -o json shows them", strings.Join(columns, ", "))
}
