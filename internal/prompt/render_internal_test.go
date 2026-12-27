package prompt

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
)

func numbered(n int) []Option {
	var opts []Option
	for i := 0; i < n; i++ {
		opts = append(opts, Option{Label: fmt.Sprintf("option-%d.", i), Value: fmt.Sprint(i)})
	}
	return opts
}

// Every option of a short multi-select must be visible, on a narrow terminal
// too and also after Enter on an unticked list replaced the description: the
// explicit height has to leave room for the title and description rows,
// however many rows they wrap to.
func TestMultiSelectShowsEveryOption(t *testing.T) {
	for _, cols := range []int{80, 40, 30, 24} {
		for n := 1; n <= 5; n++ {
			opts := numbered(n)
			var values []string
			field, ticks := multiSelectField("Pick the rows to delete", huhOptions(opts, 80), &values, cols, 24)
			form := huh.NewForm(huh.NewGroup(field))
			form.Init()
			for _, reminded := range []bool{false, true} {
				if reminded && ticks.confirm() {
					t.Fatal("an unticked list must not confirm")
				}
				form.Update(tea.WindowSizeMsg{Width: cols, Height: 24})
				view := form.View()
				for _, o := range opts {
					if !strings.Contains(view, o.Label) {
						t.Errorf("%d columns, %d options, reminded=%v: %q is not rendered:\n%s", cols, n, reminded, o.Label, view)
					}
				}
				if want := map[bool]string{false: "then", true: "Nothing"}[reminded]; !strings.Contains(view, want) {
					t.Errorf("%d columns, reminded=%v: description is missing:\n%s", cols, reminded, view)
				}
			}
		}
	}
}

// A prompt must not be taller than the terminal: the rows that do not fit
// scroll off at the top, and the first row is the title and filter input.
func TestLongListsFitShortTerminals(t *testing.T) {
	opts := numbered(40)
	for _, termRows := range []int{24, 14, 10, 8} {
		var values []string
		multi, ticks := multiSelectField("Pick many", huhOptions(opts, 80), &values, 80, termRows)
		ticks.confirm()

		var value string
		single := selectField("Pick one", huhOptions(opts, 80), &value, 80, termRows)

		for name, field := range map[string]huh.Field{"multi-select": multi, "select": single} {
			form := huh.NewForm(huh.NewGroup(field))
			form.Init()
			form.Update(tea.WindowSizeMsg{Width: 80, Height: termRows})
			view := form.View()
			if got := strings.Count(view, "\n") + 1; got >= termRows {
				t.Errorf("%s on %d rows takes %d rows:\n%s", name, termRows, got, view)
			}
			if !strings.Contains(view, "Pick") {
				t.Errorf("%s on %d rows: the title is not rendered:\n%s", name, termRows, view)
			}
		}
	}
}

// The title and the line below it are indented to the label column. The rows
// they are counted as must be the rows they are drawn in at every width, or a
// capped list is one row taller than the terminal; and a row they wrap to
// starts in the label column too.
func TestIndentedHeadFitsShortTerminals(t *testing.T) {
	opts := numbered(12)
	titles := []string{
		"Pick",
		"Instance to connect to (profile work, region us-east-1)",
		strings.Repeat("word ", 15) + "end.",
	}
	for cols := 20; cols <= 100; cols++ {
		for _, termRows := range []int{12, 14, 16} {
			for _, title := range titles {
				var values []string
				multi, ticks := multiSelectField(title, huhOptions(opts, cols), &values, cols, termRows)
				ticks.confirm()
				var value string
				single := selectField(title, huhOptions(opts, cols), &value, cols, termRows)
				for name, c := range map[string]struct {
					field  huh.Field
					indent string
					head   int
				}{
					"multi-select": {multi, multiSelectIndent, textRows(title, multiSelectIndent, cols) + textRows(tickReminder, multiSelectIndent, cols)},
					"select":       {single, selectIndent, textRows(title, selectIndent, cols)},
				} {
					form := huh.NewForm(huh.NewGroup(c.field))
					form.Init()
					form.Update(tea.WindowSizeMsg{Width: cols, Height: termRows})
					view := ansi.Strip(form.View())
					lines := strings.Split(view, "\n")
					// Below this the list keeps its three rows and the
					// prompt is taller than the terminal by design.
					if termRows-c.head >= 6 && len(lines) >= termRows {
						t.Errorf("%s on %dx%d, title %q, takes %d rows:\n%s", name, cols, termRows, title, len(lines), view)
					}
					for i, line := range lines[:min(c.head, len(lines))] {
						if !strings.HasPrefix(line, "┃ "+c.indent) {
							t.Errorf("%s on %dx%d, title %q: head row %d does not start in the label column: %q", name, cols, termRows, title, i, line)
						}
					}
				}
			}
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate = %q", got)
	}
	if got := truncate("abcdefghij", 5); got != "abcd…" {
		t.Errorf("truncate = %q", got)
	}
	// Wide characters take two columns each: the limit is columns, not runes.
	wide := strings.Repeat("示例科技有限公司", 10)
	for _, n := range []int{20, 5, 4} {
		got := truncate(wide, n)
		if w := ansi.StringWidth(got); w > n || !strings.HasSuffix(got, "…") {
			t.Errorf("truncate(wide, %d) = %q (%d columns), want at most %d columns ending in an ellipsis", n, got, w, n)
		}
	}
}

// A label cut to labelWidth must stay on one row, with wide characters and on
// a narrow terminal too: a wrapped row pushes other options out of the list.
func TestLabelsStayOnOneRow(t *testing.T) {
	long := strings.Repeat("示例科技有限公司", 12)
	for _, cols := range []int{80, 26, 22, 12} {
		opts := []Option{{Label: long + "1", Value: "1"}, {Label: long + "2", Value: "2"}, {Label: strings.Repeat("x", 200), Value: "3"}}
		var value string
		var values []string
		single := huh.NewSelect[string]().Title("One").Options(huhOptions(opts, max(cols-selectPrefix-1, 4))...).Value(&value)
		multi, _ := multiSelectField("Many", huhOptions(opts, max(cols-multiSelectPrefix-1, 4)), &values, cols, 40)
		for name, field := range map[string]huh.Field{"select": single, "multi-select": multi} {
			form := huh.NewForm(huh.NewGroup(field))
			form.Init()
			form.Update(tea.WindowSizeMsg{Width: cols, Height: 40})
			view := form.View()
			// The field's rows start with its border; the key hints below
			// are not part of it.
			cut := 0
			for _, line := range strings.Split(view, "\n") {
				if !strings.Contains(line, "┃") {
					continue
				}
				if strings.Contains(line, "…") {
					cut++
				}
				if w := ansi.StringWidth(line); w > cols {
					t.Errorf("%s on %d columns: a row takes %d columns: %q", name, cols, w, line)
				}
			}
			if cut != len(opts) {
				t.Errorf("%s on %d columns: %d of %d options are on one row with an ellipsis:\n%s", name, cols, cut, len(opts), view)
			}
		}
	}
}

// press sends a key to the form the way the picker's key filter leaves it:
// the keys that close the filter input go through leaveFilterInput's path.
func press(form *huh.Form, cols int, keys ...tea.KeyPressMsg) string {
	for _, k := range keys {
		form.Update(k)
	}
	form.Update(tea.WindowSizeMsg{Width: cols, Height: 24})
	return ansi.Strip(form.View())
}

// hintLine is the row of key hints: the last row of the view.
func hintLine(view string) string {
	lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
	return lines[len(lines)-1]
}

func runeKey(r rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: r, Text: string(r)} }

// The hint line must say how to confirm and how to leave on a narrow
// terminal too, and must never be wider than the terminal.
func TestHintsFitNarrowTerminals(t *testing.T) {
	for _, cols := range []int{120, 80, 60, 40, 30} {
		fields := map[string]func() huh.Field{
			"select": func() huh.Field {
				var v string
				return huh.NewSelect[string]().Title("One").Options(huhOptions(abc, 20)...).Value(&v)
			},
			"multi-select": func() huh.Field {
				var v []string
				f, _ := multiSelectField("Many", huhOptions(abc, 20), &v, cols, 24)
				return f
			},
			"confirm": func() huh.Field {
				var v bool
				return huh.NewConfirm().Title("Sure?").Value(&v)
			},
			"input": func() huh.Field {
				var v string
				return huh.NewInput().Title("Name").Value(&v)
			},
		}
		for name, build := range fields {
			field := build()
			km := keyMap()
			form := newForm(field, km)
			form.Init()
			hint := hintLine(press(form, cols))
			if w := ansi.StringWidth(hint); w >= cols {
				t.Errorf("%s on %d columns: the hint line takes %d columns: %q", name, cols, w, hint)
			}
			for _, want := range []string{"enter confirm", "esc cancel"} {
				if !strings.Contains(hint, want) {
					t.Errorf("%s on %d columns: hint lacks %q: %q", name, cols, want, hint)
				}
			}
			if cols >= 80 && strings.Contains(hint, "…") {
				t.Errorf("%s on %d columns: the hint line is cut: %q", name, cols, hint)
			}
			if _, ok := field.(filterer); !ok {
				continue
			}
			// While the filter is typed Esc belongs to it.
			syncFilterHint(field, km, false, false, false, false)
			hint = hintLine(press(form, cols, runeKey('/'), runeKey('a')))
			if w := ansi.StringWidth(hint); w >= cols {
				t.Errorf("%s on %d columns, filtering: the hint line takes %d columns: %q", name, cols, w, hint)
			}
			// Below 40 columns not even the two filter hints of a select fit.
			if cols >= 40 && !strings.Contains(hint, "esc set filter") || strings.Contains(hint, "esc cancel") {
				t.Errorf("%s on %d columns, filtering: hint = %q", name, cols, hint)
			}
		}
	}
}

// With a filter applied to a multi-select the hints are those of the list
// again: Enter confirms, Esc clears the filter, and the keys that move
// between the fields of a form stay off (Tab would confirm the list without
// the check for a ticked row).
func TestHintsAfterApplyingAFilter(t *testing.T) {
	for _, closing := range []tea.KeyPressMsg{{Code: tea.KeyEnter}, {Code: tea.KeyEscape}} {
		var v []string
		field, _ := multiSelectField("Many", huhOptions(abc, 20), &v, 80, 24)
		km := keyMap()
		form := newForm(field, km)
		form.Init()
		syncFilterHint(field, km, false, false, false, false)
		press(form, 80, runeKey('/'), runeKey('a'))
		// What leaveFilterInput does with the key that closes the input.
		field.Update(closing)
		if !filterApplied(field, km) {
			t.Fatalf("%s: the filter is not applied", closing)
		}
		syncFilterHint(field, km, false, true, false, false)
		hint := hintLine(press(form, 80))
		for _, want := range []string{"enter confirm", "esc clear filter"} {
			if !strings.Contains(hint, want) {
				t.Errorf("%s: hint lacks %q: %q", closing, want, hint)
			}
		}
		for _, bad := range []string{"shift+tab", "esc cancel"} {
			if strings.Contains(hint, bad) {
				t.Errorf("%s: hint shows %q: %q", closing, bad, hint)
			}
		}
	}
}

// The selected answer of a yes/no question must be told apart without
// colours: Yes-selected and No-selected have to differ once a terminal
// profile without colours has dropped them.
func TestConfirmSelectionVisibleWithoutColour(t *testing.T) {
	views := map[bool]string{}
	for _, yes := range []bool{true, false} {
		v := yes
		form := newForm(huh.NewConfirm().Title("Sure?").Value(&v), keyMap())
		form.Init()
		form.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
		var out bytes.Buffer
		w := colorprofile.Writer{Forward: &out, Profile: colorprofile.Ascii}
		if _, err := w.WriteString(form.View()); err != nil {
			t.Fatal(err)
		}
		views[yes] = out.String()
		if strings.Contains(views[yes], "[38;") || strings.Contains(views[yes], "[48;") {
			t.Fatalf("colours survived the Ascii profile: %q", views[yes])
		}
	}
	if views[true] == views[false] {
		t.Errorf("Yes-selected and No-selected look the same without colours: %q", views[true])
	}
	if !strings.Contains(views[true], "\x1b[4") {
		t.Errorf("the selected button is not underlined: %q", views[true])
	}
}

// The hint line must not advertise a key that does something else in the
// filter input: space and ctrl+a go to the text, and while the text matches
// nothing Enter and the arrow keys are dropped.
func TestHintsInTheFilterInput(t *testing.T) {
	const cols = 100
	var many []string
	multi, _ := multiSelectField("Many", huhOptions(abc, 20), &many, cols, 24)
	var one string
	single := huh.NewSelect[string]().Title("One").Options(huhOptions(abc, 20)...).Value(&one)
	for name, field := range map[string]huh.Field{"multi-select": multi, "select": single} {
		km := keyMap()
		form := newForm(field, km)
		form.Init()
		before := hintLine(press(form, cols))
		for _, want := range []string{"enter confirm", "↑/↓ move"} {
			if !strings.Contains(before, want) {
				t.Fatalf("%s: hint lacks %q: %q", name, want, before)
			}
		}
		syncFilterHint(field, km, false, false, false, true)
		hint := hintLine(press(form, cols, runeKey('/'), runeKey('a')))
		for _, bad := range []string{"space", "ctrl+a"} {
			if strings.Contains(hint, bad) {
				t.Errorf("%s, filter with matches: hint shows %q: %q", name, bad, hint)
			}
		}
		for _, want := range []string{"esc set filter", "↑/↓ move"} {
			if !strings.Contains(hint, want) {
				t.Errorf("%s, filter with matches: hint lacks %q: %q", name, want, hint)
			}
		}
		view := press(form, cols, runeKey('z'), runeKey('z'))
		if !strings.Contains(ansi.Strip(view), noMatchText) {
			t.Errorf("%s, filter without a match: the empty list says nothing:\n%s", name, view)
		}
		hint = hintLine(view)
		for _, bad := range []string{"enter", "move", "space", "ctrl+a"} {
			if strings.Contains(hint, bad) {
				t.Errorf("%s, filter without a match: hint shows %q: %q", name, bad, hint)
			}
		}
		if !strings.Contains(hint, "esc show all") {
			t.Errorf("%s, filter without a match: hint = %q", name, hint)
		}
		// What leaveFilterInput does with the key that closes the input.
		field.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
		syncFilterHint(field, km, false, filterApplied(field, km), true, false)
		if after := hintLine(press(form, cols)); after != before {
			t.Errorf("%s: hint after the filter input was closed = %q, want %q", name, after, before)
		}
	}
}

// The search is drawn where the title was: the title goes to the end of
// that row, so that what the list is of stays in view, and the row keeps
// its width whatever is typed.
func TestSearchKeepsTheTitle(t *testing.T) {
	const title = "Database flag of shop-db in project acme-staging to set"
	first := func(view string) string {
		row, _, _ := strings.Cut(ansi.Strip(view), "\n")
		return row
	}
	for name, form := range map[string]func(cols int) *huh.Form{
		"select": func(cols int) *huh.Form {
			var v string
			return newTitledForm(selectField(title, huhOptions(abc, 20), &v, cols, 24), keyMap(), nil, title)
		},
		"multi-select": func(cols int) *huh.Form {
			var v []string
			field, _ := multiSelectField(title, huhOptions(abc, 20), &v, cols, 24)
			return newTitledForm(field, keyMap(), nil, title)
		},
	} {
		f := form(80)
		f.Init()
		before := press(f, 80)
		if strings.Contains(first(before), "/") || !strings.Contains(ansi.Strip(before), title) {
			t.Fatalf("%s: before a search:\n%s", name, before)
		}
		view := press(f, 80, runeKey('/'), runeKey('b'), runeKey('e'))
		row := first(view)
		if !strings.Contains(row, "/be") || !strings.HasSuffix(row, title) || ansi.StringWidth(row) != ansi.StringWidth(first(before)) {
			t.Errorf("%s: the row of the search = %q", name, row)
		}
		if strings.Count(view, "\n") != strings.Count(before, "\n") {
			t.Errorf("%s: the list is %d rows high with a search and %d without", name, strings.Count(view, "\n")+1, strings.Count(before, "\n")+1)
		}
		// A title with no room is cut at its start, and keeps its end.
		f = form(50)
		f.Init()
		row = first(press(f, 50, runeKey('/'), runeKey('b'), runeKey('e')))
		if !strings.Contains(row, "/be") || !strings.Contains(row, "...") || !strings.HasSuffix(row, "in project acme-staging to set") || ansi.StringWidth(row) > 50 {
			t.Errorf("%s, 50 columns: the row of the search = %q", name, row)
		}
		// Too little room for any of it: the row is the search alone.
		f = form(24)
		f.Init()
		row = first(press(f, 24, runeKey('/'), runeKey('b'), runeKey('e')))
		if !strings.Contains(row, "/be") || strings.Contains(row, "set") || ansi.StringWidth(row) > 24 {
			t.Errorf("%s, 24 columns: the row of the search = %q", name, row)
		}
	}
	// A list without a title has the row as the library draws it.
	var v string
	f := newForm(selectField("Pick", huhOptions(abc, 20), &v, 80, 24), keyMap())
	f.Init()
	if row := first(press(f, 80, runeKey('/'), runeKey('b'))); strings.TrimRight(row, " ") != "┃ /b" {
		t.Errorf("without a title: %q", row)
	}
}

// While a search is typed space is a character of it: the description must
// not tell to tick with space then, and the one that was there comes back
// when the search ends.
func TestTickHintWhileSearching(t *testing.T) {
	var values []string
	field, ticks := multiSelectField("Pick", huhOptions(abc, 20), &values, 80, 24)
	form := newForm(field, keyMap())
	form.Init()
	if view := press(form, 80); !strings.Contains(view, tickHint) {
		t.Fatalf("no hint to begin with:\n%s", view)
	}
	ticks.search(true)
	if view := press(form, 80, runeKey('/'), runeKey('b')); !strings.Contains(view, tickSearchHint) || strings.Contains(view, tickHint) || strings.Contains(view, tickReminder) {
		t.Errorf("while a search is typed:\n%s", view)
	}
	field.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	ticks.search(false)
	if view := press(form, 80); !strings.Contains(view, tickHint) || strings.Contains(view, tickSearchHint) {
		t.Errorf("after the search:\n%s", view)
	}
	// The reminder that was there comes back too.
	ticks.confirm()
	ticks.search(true)
	ticks.search(false)
	if view := press(form, 80); !strings.Contains(view, tickReminder) || !ticks.reminding {
		t.Errorf("the reminder after a search:\n%s", view)
	}
	// Every option stays in view with the longest of the three.
	for _, text := range []string{tickHint, tickReminder, tickSearchHint} {
		if textRows(text, multiSelectIndent, 40) > max(textRows(tickHint, multiSelectIndent, 40), textRows(tickReminder, multiSelectIndent, 40), textRows(tickSearchHint, multiSelectIndent, 40)) {
			t.Errorf("%q takes more rows than the list leaves for it", text)
		}
	}
}

// The reminder that nothing is ticked must go once a row is ticked, and not
// stay next to the tick until the next Enter.
func TestTickReminderGoesWithTheFirstTick(t *testing.T) {
	var values []string
	field, ticks := multiSelectField("Pick", huhOptions(abc, 20), &values, 80, 24)
	form := newForm(field, keyMap())
	form.Init()
	if ticks.confirm() {
		t.Fatal("an unticked list must not confirm")
	}
	if view := press(form, 80); !strings.Contains(view, tickReminder) || !ticks.reminding {
		t.Fatalf("no reminder after Enter on an unticked list:\n%s", view)
	}
	// A key that ticks nothing leaves it in place.
	field.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	ticks.refresh()
	if view := press(form, 80); !strings.Contains(view, tickReminder) {
		t.Errorf("the reminder left without a tick:\n%s", view)
	}
	field.Update(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	ticks.refresh()
	view := press(form, 80)
	if strings.Contains(view, tickReminder) || !strings.Contains(view, tickHint) || ticks.reminding {
		t.Errorf("the reminder stays next to a ticked row:\n%s", view)
	}
	if !strings.Contains(view, "✓") {
		t.Errorf("no row is ticked:\n%s", view)
	}
}

// Option labels of the picker are escaped like every other remote text.
func TestHuhOptionsEscapeControls(t *testing.T) {
	opts := huhOptions([]Option{{Label: "web-1\r\x1b[Kprod", Value: "i-1"}}, 80)
	if len(opts) != 1 || opts[0].Key != `web-1\x0d\x1b[Kprod` || opts[0].Value != "i-1" {
		t.Errorf("options %+v", opts)
	}
}

func TestOptionColumnsAlign(t *testing.T) {
	opts := huhOptions([]Option{
		{Label: "acme-lab-2041  AcmeLabDemo", Value: "a"},
		{Label: "lantern-310482  lantern  default", Value: "b"},
		{Label: "kite-520713  kite", Value: "c"},
		{Label: "plain", Value: "d"},
	}, 80)
	want := []string{
		"acme-lab-2041   AcmeLabDemo",
		"lantern-310482  lantern      default",
		"kite-520713     kite",
		"plain",
	}
	for i, o := range opts {
		if o.Key != want[i] {
			t.Errorf("label %d = %q, want %q", i, o.Key, want[i])
		}
	}

	// Labels of one column, and rows that would not fit, stay as they are.
	for _, labels := range [][]string{
		{"one", "two words", "three"},
		{"a  " + strings.Repeat("x", 30), strings.Repeat("y", 30) + "  b"},
	} {
		got := alignColumns(labels, 40)
		for i := range labels {
			if got[i] != labels[i] {
				t.Errorf("alignColumns(%q)[%d] = %q, want it unchanged", labels, i, got[i])
			}
		}
	}

	// Wide characters count as the columns they take.
	got := alignColumns([]string{"\u65e5\u672c  x", "ab  y"}, 40)
	if got[0] != "\u65e5\u672c  x" || got[1] != "ab    y" {
		t.Errorf("wide characters: %q", got)
	}
}

// Cells keeps every fact of a label in its position: an empty cell before a
// later one is "-", empty cells at the end are dropped, and no cell holds
// two spaces in a row.
func TestCells(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{[]string{"web", "i-1", "RUNNING"}, "web  i-1  RUNNING"},
		{[]string{"web", "", "RUNNING"}, "web  -  RUNNING"},
		{[]string{"", "i-1", ""}, "-  i-1"},
		{[]string{"web", "", ""}, "web"},
		{[]string{" web ", "expires  2026-01-01   (30 days)", "\tx "}, "web  expires 2026-01-01 (30 days)  x"},
		{[]string{"web", "   ", "x"}, "web  -  x"},
		{[]string{"", ""}, ""},
		{nil, ""},
	} {
		if got := Cells(tc.in...); got != tc.want {
			t.Errorf("Cells(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A label of one cell does not widen the first column of the other rows,
// and a column that is "-" in every row is not shown.
func TestOptionColumnsSkipSpecialRowsAndEmptyColumns(t *testing.T) {
	got := alignColumns([]string{
		Cells("web", "", "ed25519", "", "aws/acme"),
		Cells("database-1", "", "rsa", "", "aws/beta"),
		"Import a new key pair from a public key file...",
	}, 80)
	want := []string{
		"web         ed25519  aws/acme",
		"database-1  rsa      aws/beta",
		"Import a new key pair from a public key file...",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %q, want %q", i, got[i], want[i])
		}
	}

	// The shortcut of a menu entry stays next to it.
	got = alignColumns([]string{"Remove accounts or profiles", "Quit  (q)"}, 80)
	if got[1] != "Quit  (q)" {
		t.Errorf("menu: %q", got)
	}

	// A column that holds a value in one row stays, "-" in the others.
	got = alignColumns([]string{Cells("a", "", "x"), Cells("bb", "1", "y"), "Other..."}, 80)
	if got[0] != "a   -  x" || got[1] != "bb  1  y" || got[2] != "Other..." {
		t.Errorf("kept column: %q", got)
	}

	// Rows that do not fit lose the padding, not the dropped column.
	got = alignColumns([]string{Cells("a", "", strings.Repeat("x", 30)), Cells(strings.Repeat("y", 30), "", "b")}, 40)
	if got[0] != "a  "+strings.Repeat("x", 30) || got[1] != strings.Repeat("y", 30)+"  b" {
		t.Errorf("too wide: %q", got)
	}

	// Rows that do not fit first lose the columns that tell none of them
	// apart, and only as many as needed.
	wide := []string{
		Cells("web-1", "1001", "RUNNING", "e2-small", "us-central1-a", "10.128.0.10", "project acme-prod", "gcp/default"),
		Cells("web-1", "1004", "RUNNING", "e2-small", "us-central1-a", "10.128.0.11", "project acme-staging", "gcp/default"),
	}
	got = alignColumns(wide, 76)
	if got[0] != "web-1  1001  RUNNING  e2-small  10.128.0.10  project acme-prod" || got[1] != "web-1  1004  RUNNING  e2-small  10.128.0.11  project acme-staging" {
		t.Errorf("constant columns of a narrow list: %q", got)
	}
	if got = alignColumns(wide[:1], 76); got[0] != wide[0] {
		t.Errorf("one row: %q, want it whole", got)
	}
}

// The title of a list, and the line below it, start in the column of the
// option labels.
func TestTitlesStartWhereLabelsStart(t *testing.T) {
	opts := huhOptions([]Option{{Label: "alpha", Value: "1"}, {Label: "beta", Value: "2"}}, 60)
	var one string
	var many []string
	single := huh.NewSelect[string]().Title(selectIndent + "Pick one").Options(opts...).Value(&one)
	multi, _ := multiSelectField("Pick many", opts, &many, 80, 24)
	for name, tc := range map[string]struct {
		field huh.Field
		heads []string
	}{
		"select":       {single, []string{"Pick one"}},
		"multi-select": {multi, []string{"Pick many", tickHint}},
	} {
		form := huh.NewForm(huh.NewGroup(tc.field)).WithTheme(huh.ThemeFunc(theme))
		form.Init()
		form.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
		view := ansi.Strip(form.View())
		col := func(text string) int {
			for _, line := range strings.Split(view, "\n") {
				if i := strings.Index(line, text); i >= 0 {
					return ansi.StringWidth(line[:i])
				}
			}
			t.Fatalf("%s: %q is not in the view:\n%s", name, text, view)
			return -1
		}
		want := col("beta")
		for _, h := range tc.heads {
			if got := col(h); got != want {
				t.Errorf("%s: %q starts in column %d, the labels in column %d:\n%s", name, h, got, want, view)
			}
		}
	}
}

// A question that tells credentials apart in its title, as the login does
// for credentials found in the environment, shows all of it on a terminal
// of 80 and of 60 columns: the title wraps, and the short options are not
// cut.
func TestLongTitleWrapsAndShortOptionsStayWhole(t *testing.T) {
	titles := []string{
		"ALIBABA_CLOUD_ACCESS_KEY_ID is set (LTAI5tAbCdEfGhIjKlMnOpQr, account 1234567890123456). How do you want to log in?",
		"ALIBABA_CLOUD_ACCESS_KEY_ID is set (LTAI5tAbCdEfGhIjKlMnOpQr), but the AccessKey is not valid: InvalidAccessKeyId.NotFound. How do you want to log in?",
		"AWS_ACCESS_KEY_ID is set (AKIAIOSFODNN7EXAMPLE), but the access key could not be verified: dial tcp 192.0.2.1:443: connect: connection refused. How do you want to log in?",
	}
	opts := []Option{{Label: "Use the AccessKey from ALIBABA_CLOUD_ACCESS_KEY_ID", Value: "env"}, {Label: "Log in with the browser", Value: "browser"}, {Label: "Enter another AccessKey", Value: "another"}}
	for _, cols := range []int{80, 60} {
		for _, title := range titles {
			var value string
			field := selectField(title, huhOptions(opts, max(cols-selectPrefix-1, 4)), &value, cols, 24)
			form := huh.NewForm(huh.NewGroup(field))
			form.Init()
			form.Update(tea.WindowSizeMsg{Width: cols, Height: 24})
			view := ansi.Strip(form.View())
			var rows []string
			for _, line := range strings.Split(view, "\n") {
				if w := ansi.StringWidth(line); w > cols {
					t.Errorf("%d columns: a row takes %d columns: %q", cols, w, line)
				}
				rows = append(rows, strings.Trim(line, "┃> "))
			}
			// A wrap may fall inside a word (an address), so the spaces do
			// not count.
			flat := strings.Join(strings.Fields(strings.Join(rows, "")), "")
			if !strings.Contains(flat, strings.Join(strings.Fields(title), "")) {
				t.Errorf("%d columns: the title is not shown in full:\n%s", cols, view)
			}
			for _, o := range opts {
				if !strings.Contains(view, o.Label) {
					t.Errorf("%d columns: the option %q is cut:\n%s", cols, o.Label, view)
				}
			}
		}
	}
}
