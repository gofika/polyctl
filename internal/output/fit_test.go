package output

import (
	"strings"
	"testing"
)

func screen(t *testing.T, columns int, g Grid) (stdout, stderr string) {
	t.Helper()
	var out, errb strings.Builder
	if err := Render(Screen{&out, columns}, &errb, Table, "records", nil, func() Grid { return g }); err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String()
}

func recordsOf(values ...string) Grid {
	g := Grid{Headers: []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}, Wide: []string{"ID"}}
	for _, v := range values {
		g.Rows = append(g.Rows, []string{"www", "A", v, "300", "0123456789abcdef"})
	}
	return g
}

// A table wider than the terminal leaves out its Wide columns when fewer
// rows wrap then, and says so; in a file and on a wide terminal they are
// there.
func TestTableFitsTheTerminal(t *testing.T) {
	g := recordsOf("203.0.113.1", "203.0.113.10")
	full := "NAME  TYPE  VALUE         TTL  ID\n" +
		"www   A     203.0.113.1   300  0123456789abcdef\n" +
		"www   A     203.0.113.10  300  0123456789abcdef\n"
	if out, note := screen(t, 47, g); out != full || note != "records\n" {
		t.Errorf("wide enough:\n%s%s", out, note)
	}
	out, note := screen(t, 46, g)
	if out != "NAME  TYPE  VALUE         TTL\nwww   A     203.0.113.1   300\nwww   A     203.0.113.10  300\n" ||
		note != "records\nnote: the column ID has no room on this terminal; -o json shows it\n" {
		t.Errorf("one column less:\n%s%s", out, note)
	}
	var b, errb strings.Builder
	if err := Render(&b, &errb, Table, "records", nil, func() Grid { return g }); err != nil || b.String() != full || errb.String() != "records\n" {
		t.Errorf("a pipe: %v\n%s%s", err, b.String(), errb.String())
	}
	// Beside a question nothing is left out: the id may be the answer.
	b.Reset()
	if err := RenderGrid(Screen{&b, 30}, "", g); err != nil || !strings.Contains(b.String(), "0123456789abcdef") {
		t.Errorf("beside a question: %v\n%s", err, b.String())
	}
}

// One long value is printed in full and wraps its own row; it does not
// push the columns of the other rows off the screen, and no column is left
// out for it alone.
func TestLongValueWrapsOnlyItsRow(t *testing.T) {
	key := strings.Repeat("k", 400)
	out, note := screen(t, 60, recordsOf("203.0.113.1", key, "203.0.113.10"))
	want := "NAME  TYPE  VALUE         TTL  ID\n" +
		"www   A     203.0.113.1   300  0123456789abcdef\n" +
		"www   A     " + key + "  300  0123456789abcdef\n" +
		"www   A     203.0.113.10  300  0123456789abcdef\n"
	if out != want || note != "records\n" {
		t.Errorf("long value:\n%s%s", out, note)
	}
	if out, note = screen(t, 60, recordsOf(key)); out != "NAME  TYPE  VALUE  TTL  ID\nwww   A     "+key+"  300  0123456789abcdef\n" || note != "records\n" {
		t.Errorf("the long value alone:\n%s%s", out, note)
	}
	// Two rules at once: the id leaves, the long value stays whole.
	out, note = screen(t, 40, recordsOf("203.0.113.1", key))
	if out != "NAME  TYPE  VALUE        TTL\nwww   A     203.0.113.1  300\nwww   A     "+key+"  300\n" || !strings.Contains(note, "the column ID") {
		t.Errorf("both:\n%s%s", out, note)
	}
}

// Columns leave in the order of Wide, no more than needed; a terminal too
// narrow for anything gets the table as it is.
func TestWideColumnsLeaveInOrder(t *testing.T) {
	g := Grid{Headers: []string{"NAME", "ID", "UPDATED"}, Wide: []string{"ID", "UPDATED"}, Rows: [][]string{{"example.com", "aaaaaaaaaaaaaaaaaaaa", "2026-12-25 05:00"}, {"example.net", "bbbbbbbbbbbbbbbbbbbb", "2026-12-25 05:00"}}}
	if out, note := screen(t, 30, g); !strings.HasPrefix(out, "NAME         UPDATED\n") || !strings.Contains(note, "note: the column ID has") {
		t.Errorf("30 columns:\n%s%s", out, note)
	}
	if out, note := screen(t, 20, g); out != "NAME\nexample.com\nexample.net\n" || !strings.Contains(note, "note: the columns ID, UPDATED have no room on this terminal; -o json shows them") {
		t.Errorf("20 columns:\n%s%s", out, note)
	}
	if out, note := screen(t, 5, g); !strings.HasPrefix(out, "NAME         ID                    UPDATED\n") || strings.Contains(note, "note") {
		t.Errorf("5 columns:\n%s%s", out, note)
	}
}

// Widths are counted as a terminal shows them: a Chinese character is two
// columns wide.
func TestFitCountsWideCharacters(t *testing.T) {
	g := Grid{Headers: []string{"LINE", "VALUE", "ID"}, Wide: []string{"ID"}, Rows: [][]string{{"默认", "203.0.113.1", "1"}, {"b", "203.0.113.2", "2"}}}
	if out, _ := screen(t, 80, g); out != "LINE  VALUE        ID\n默认  203.0.113.1  1\nb     203.0.113.2  2\n" {
		t.Errorf("table:\n%s", out)
	}
}

// The last cell of a row that is longer than the terminal has room for is
// broken between its words and goes on under its column: a list of values
// is not cut in the middle of one.
func TestLastCellBreaksBetweenWords(t *testing.T) {
	g := Grid{Headers: []string{"NAME", "VALUE", "TAKES"}, Rows: [][]string{
		{"sql_mode", "default", "one or more of ALLOW_INVALID_DATES, ANSI_QUOTES, ERROR_FOR_DIVISION_BY_ZERO, HIGH_NOT_PRECEDENCE"},
		{"wait_timeout", "600s", "1 to 31536000s"},
	}}
	out, _ := screen(t, 60, g)
	want := "NAME          VALUE    TAKES\n" +
		"sql_mode      default  one or more of ALLOW_INVALID_DATES,\n" +
		"                       ANSI_QUOTES,\n" +
		"                       ERROR_FOR_DIVISION_BY_ZERO,\n" +
		"                       HIGH_NOT_PRECEDENCE\n" +
		"wait_timeout  600s     1 to 31536000s\n"
	if out != want {
		t.Errorf("broken:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 60 {
			t.Errorf("%q is %d wide", line, len(line))
		}
	}
	// Wide enough, in a file, or without a space, the cell is as it is.
	whole := g.Rows[0][2]
	if out, _ = screen(t, 200, g); !strings.Contains(out, whole) {
		t.Errorf("wide:\n%s", out)
	}
	var b, errb strings.Builder
	if err := Render(&b, &errb, Table, "flags", nil, func() Grid { return g }); err != nil || !strings.Contains(b.String(), whole) {
		t.Errorf("a file: %v\n%s", err, b.String())
	}
	// With too little room beside the other cells, a cell that does not
	// fit there goes under its row, where it is broken between its words:
	// the terminal would break every row after a letter or two.
	want = "NAME          VALUE    TAKES\n" +
		"sql_mode      default\n" +
		"    one or more of\n" +
		"    ALLOW_INVALID_DATES,\n" +
		"    ANSI_QUOTES,\n" +
		"    ERROR_FOR_DIVISION_BY_ZERO,\n" +
		"    HIGH_NOT_PRECEDENCE\n" +
		"wait_timeout  600s\n" +
		"    1 to 31536000s\n"
	if out, _ = screen(t, 30, g); out != want {
		t.Errorf("little room:\n%s", out)
	}
	// One that fits beside them stays there, and so does the heading.
	short := Grid{Headers: g.Headers, Rows: [][]string{g.Rows[0], {"wait_timeout", "600s", "1 to 9"}}}
	if out, _ = screen(t, 30, short); !strings.Contains(out, "wait_timeout  600s     1 to 9\n") || !strings.HasPrefix(out, "NAME          VALUE    TAKES\n") {
		t.Errorf("a short cell with little room:\n%s", out)
	}
	// A heading without room goes under too, as the cells of its column.
	if out, _ = screen(t, 27, g); !strings.HasPrefix(out, "NAME          VALUE\n    TAKES\nsql_mode      default\n    one or more of\n") {
		t.Errorf("a heading without room:\n%s", out)
	}
	// A row whose other cells are wider than the terminal is left to it.
	wide := Grid{Headers: []string{"NAME", "PROJECT", "VERSION", "TIER"}, Rows: [][]string{{"db-1", "acme-prod", "POSTGRES_17", "db-custom-4-15360"}}}
	if out, _ = screen(t, 26, wide); out != "NAME  PROJECT    VERSION      TIER\ndb-1  acme-prod  POSTGRES_17  db-custom-4-15360\n" {
		t.Errorf("wider than the terminal without its last cell:\n%s", out)
	}
	// A terminal too narrow to break a cell under its row gets it as it is.
	if out, _ = screen(t, 20, g); !strings.Contains(out, whole) {
		t.Errorf("a very narrow terminal:\n%s", out)
	}
	key := strings.Repeat("k", 80)
	if out, _ = screen(t, 60, Grid{Headers: []string{"NAME", "VALUE"}, Rows: [][]string{{"a", key}}}); !strings.Contains(out, key) {
		t.Errorf("no space:\n%s", out)
	}
}
