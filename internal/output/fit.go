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
	// columns is the width of the terminal.
	columns int
}

// minBroken is the least room the last cell of a row is broken into. With
// less beside the other cells, a cell that is longer goes under its row,
// indented by under, when the other cells fit the terminal and its column
// starts where the layout has it; a row that is wider than the terminal
// without it, or that a long cell has pushed, is left to the terminal.
const (
	minBroken = 20
	under     = 4
)

// lay fits g to a terminal of columns: when the table is wider, its widest
// column gets the space the others leave, so that one long value (the TXT
// record of a DKIM key) wraps its own row and not every row.
func (g Grid) lay(columns int) layout {
	l := layout{columns: columns}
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
		at, start, row := 0, 0, ""
		for i, c := range cells[:end] {
			if i == end-1 {
				if room := l.columns - at; i > 0 && at == start && l.columns > under+minBroken && room >= 0 && room < minBroken && ansi.StringWidth(c) > room && !strings.Contains(c, "\x1b") {
					// No room beside the other cells: under the row.
					row = strings.TrimRight(row, " ") + "\n" + strings.Repeat(" ", under) + l.broken(c, under)
					break
				}
				row += l.broken(c, at)
				break
			}
			pad := max(0, l.widths[i]-ansi.StringWidth(c)) + gap
			row += c + strings.Repeat(" ", pad)
			at += ansi.StringWidth(c) + pad
			start += l.widths[i] + gap
		}
		b.WriteString(row + "\n")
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

// broken is the last cell of a row, which starts at the column at. One
// that is longer than the room the terminal has left is broken between its
// words and goes on under its column, so that a list of values is not cut
// in the middle of one. A cell without a space, or with colours, stays as
// it is.
func (l layout) broken(cell string, at int) string {
	room := l.columns - at
	if ansi.StringWidth(cell) <= room || room < minBroken || !strings.Contains(cell, " ") || strings.Contains(cell, "\x1b") {
		return cell
	}
	var b strings.Builder
	used := 0
	for i, word := range strings.Split(cell, " ") {
		w := ansi.StringWidth(word)
		switch {
		case i == 0:
		case used+1+w > room:
			b.WriteString("\n" + strings.Repeat(" ", at))
			used = 0
		default:
			b.WriteByte(' ')
			used++
		}
		b.WriteString(word)
		used += w
	}
	return b.String()
}

// leftOut is the note about the columns a narrow terminal left out.
func leftOut(columns []string) string {
	if len(columns) == 1 {
		return fmt.Sprintf("note: the column %s has no room on this terminal; -o json shows it", columns[0])
	}
	return fmt.Sprintf("note: the columns %s have no room on this terminal; -o json shows them", strings.Join(columns, ", "))
}
