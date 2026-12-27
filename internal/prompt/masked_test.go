package prompt

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/term"
)

// chunks is a terminal input that arrives in pieces: what a person types, or
// pastes, at a time.
type chunks []string

func (c *chunks) Read(b []byte) (int, error) {
	if len(*c) == 0 {
		return 0, io.EOF
	}
	n := copy(b, (*c)[0])
	if (*c)[0] = (*c)[0][n:]; (*c)[0] == "" {
		*c = (*c)[1:]
	}
	return n, nil
}

// screen is what a terminal line shows after out was written to it.
func screen(t *testing.T, out string) string {
	t.Helper()
	var line []rune
	pos := 0
	for out != "" {
		if rest, ok := strings.CutPrefix(out, "\x1b[K"); ok {
			line, out = line[:pos], rest
			continue
		}
		r := []rune(out)[0]
		out = out[len(string(r)):]
		switch {
		case r == '\b':
			if pos--; pos < 0 {
				t.Fatal("the cursor went left of the label")
			}
		case r < ' ':
			t.Fatalf("control character %q on the line", r)
		default:
			line = append(line[:pos], append([]rune{r}, line[min(pos+1, len(line)):]...)...)
			pos++
		}
	}
	return string(line)
}

func TestMaskedLine(t *testing.T) {
	long := strings.Repeat("s3cret", 200)
	for _, c := range []struct {
		name  string
		in    chunks
		want  string
		shown string
	}{
		{"typed", chunks{"a", "b", "c", "\r"}, "abc", "*** (3 characters)"},
		{"one character", chunks{"a", "\r"}, "a", "* (1 character)"},
		{"pasted with its newline", chunks{"abcdef\r"}, "abcdef", "****** (6 characters)"},
		{"longer than the stars", chunks{long, "\r"}, long, strings.Repeat("*", maskMax) + " (1200 characters)"},
		{"nothing", chunks{"\r"}, "", ""},
		{"backspace", chunks{"abc", "\x7f", "\b", "z\r"}, "az", "** (2 characters)"},
		{"backspace over a wide character", chunks{"aパ", "\x7f", "\r"}, "a", "* (1 character)"},
		{"backspace on nothing", chunks{"\x7f", "a\r"}, "a", "* (1 character)"},
		{"a character in two reads", chunks{"\xe3\x83", "\x91\r"}, "パ", "* (1 character)"},
		{"all taken back", chunks{"wrong", "\x15", "right\r"}, "right", "***** (5 characters)"},
		{"all taken back and left empty", chunks{"wrong", "\x17", "\r"}, "", ""},
		{"arrows", chunks{"ab", "\x1b[D", "\x1b[1;3C", "\x1bOA", "c\r"}, "abc", "*** (3 characters)"},
		{"escape alone", chunks{"ab", "\x1b", "c\r"}, "abc", "*** (3 characters)"},
		{"marks of a paste", chunks{"\x1b[200~abc\x1b[201~", "\r"}, "abc", "*** (3 characters)"},
		{"tab and other controls", chunks{"a\tb\x01\r"}, "ab", "** (2 characters)"},
		{"ctrl-d after something", chunks{"ab", "\x04", "\r"}, "ab", "** (2 characters)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var w bytes.Buffer
			got, err := newMaskedLine(&lineInput{r: &c.in}, &w, "Key: ", 80).read()
			if err != nil || got != c.want {
				t.Errorf("read = %q, %v; want %q", got, err, c.want)
			}
			if s := screen(t, w.String()); s != c.shown {
				t.Errorf("shown %q, want %q", s, c.shown)
			}
		})
	}
	for name, in := range map[string]chunks{"ctrl-c": {"abc", "\x03"}, "ctrl-d": {"\x04"}, "end": {"abc"}} {
		var w bytes.Buffer
		if got, err := newMaskedLine(&lineInput{r: &in}, &w, "Key: ", 80).read(); got != "" || !errors.Is(err, io.EOF) {
			t.Errorf("%s: read = %q, %v; want io.EOF", name, got, err)
		}
	}
}

// Nothing of the value is written at any time, whatever the width, and the
// line never reaches the right edge, where the terminal would wrap it.
func TestMaskNeverShowsTheValue(t *testing.T) {
	const label = "API key: "
	for cols := range 90 {
		var w bytes.Buffer
		in := chunks{"SECRET", "VALUE", strings.Repeat("X", 100), "\r"}
		if _, err := newMaskedLine(&lineInput{r: &in}, &w, label, cols).read(); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(w.String(), "SECRTVALUX") {
			t.Fatalf("%d columns: the value is shown: %q", cols, w.String())
		}
		if s := screen(t, w.String()); cols > 0 && len(label)%cols+len(s) >= cols && s != "" {
			t.Errorf("%d columns: %q after the label fills the line", cols, s)
		}
	}
	for room, want := range map[int]string{
		-1: "", 0: "", 2: "", 4: "(23)", 5: "(23)", 6: "* (23)", 15: "********** (23)", 16: "*********** (23)",
		17: "* (23 characters)", 39: strings.Repeat("*", 23) + " (23 characters)", 90: strings.Repeat("*", 23) + " (23 characters)",
	} {
		if got := maskOf(23, room); got != want {
			t.Errorf("maskOf(23, %d) = %q, want %q", room, got, want)
		}
	}
	// Without a terminal to draw on nothing is.
	in := chunks{"abc\r"}
	if got, err := newMaskedLine(&lineInput{r: &in}, nil, label, 80).read(); got != "abc" || err != nil {
		t.Errorf("read without a screen = %q, %v", got, err)
	}
}

// Lines pasted at once answer one prompt each, hidden and visible ones in
// any order.
func TestPastedLinesAnswerSeveralPrompts(t *testing.T) {
	for _, nl := range []string{"\r", "\n", "\r\n"} {
		for _, whole := range []bool{true, false} {
			lines := []string{"user", "key", "secret", "region", "last"}
			in := chunks{strings.Join(lines, nl) + nl}
			if !whole {
				// The CR and the LF of a line may come in two reads.
				in = strings.Split(in[0], "")
			}
			typed := &lineInput{r: &in}
			ed := term.NewTerminal(struct {
				io.Reader
				io.Writer
			}{typed, io.Discard}, "")
			var got []string
			for i := range lines {
				read := ed.ReadLine
				if i == 1 || i == 2 || i == 4 {
					read = newMaskedLine(typed, io.Discard, "x: ", 80).read
				}
				s, err := read()
				if err != nil {
					t.Fatalf("%q, whole %v: line %d: %v", nl, whole, i, err)
				}
				got = append(got, s)
			}
			if !slices.Equal(got, lines) {
				t.Errorf("%q, whole %v: read %q, want %q", nl, whole, got, lines)
			}
		}
	}
}

// Escape alone leaves a line that says so, as Ctrl-C does; a key that
// starts with it, an arrow, is the key, and elsewhere Escape is a byte like
// another.
func TestLineInputEscape(t *testing.T) {
	read := func(l *lineInput) (string, error) {
		var b [64]byte
		n, err := l.Read(b[:])
		return string(b[:n]), err
	}
	in := chunks{"\x1b", "y\r"}
	l := &lineInput{r: &in, escEnds: true}
	if s, err := read(l); s != "" || !errors.Is(err, io.EOF) {
		t.Errorf("Escape = %q, %v", s, err)
	}
	// What is typed after it is for the next question.
	if s, err := read(l); s != "y\r" || err != nil {
		t.Errorf("after Escape = %q, %v", s, err)
	}
	in = chunks{"\x1b[A", "n\r"}
	l = &lineInput{r: &in, escEnds: true}
	if s, err := read(l); s != "\x1b[A" || err != nil {
		t.Errorf("an arrow = %q, %v", s, err)
	}
	in = chunks{"\x1b", "y\r"}
	l = &lineInput{r: &in}
	if s, err := read(l); s != "\x1b" || err != nil {
		t.Errorf("Escape where it does not leave = %q, %v", s, err)
	}
}
