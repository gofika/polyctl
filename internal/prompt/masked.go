package prompt

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"github.com/gofika/polyctl/internal/output"
)

// lineInput hands out what is typed on a terminal at most one line at a
// time, so that what was pasted after the end of a line is left for the next
// prompt, whichever way that one reads.
type lineInput struct {
	r    io.Reader
	rest []byte
	err  error
	// skipLF drops the line feed of a CR LF whose CR was handed out already.
	skipLF bool
	// escEnds makes Escape end the input as Ctrl-C does: a question that is
	// answered with one key is left with it, as a list is.
	escEnds bool
	buf     [1024]byte
}

// Read implements io.Reader. It ends after the first CR or LF it meets.
func (l *lineInput) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if l.skipLF && len(l.rest) > 0 {
			if l.skipLF = false; l.rest[0] == '\n' {
				l.rest = l.rest[1:]
			}
		}
		if len(l.rest) > 0 {
			break
		}
		if l.err != nil {
			err := l.err
			l.err = nil
			return 0, err
		}
		var n int
		n, l.err = l.r.Read(l.buf[:])
		l.rest = l.buf[:n]
		// Escape itself arrives alone, a key that starts with it whole.
		if l.escEnds && n == 1 && l.buf[0] == escKey {
			l.rest = nil
			return 0, io.EOF
		}
	}
	n := min(len(b), len(l.rest))
	for i, c := range l.rest[:n] {
		if c == '\r' || c == '\n' {
			n, l.skipLF = i+1, c == '\r'
			break
		}
	}
	copy(b, l.rest[:n])
	l.rest = l.rest[n:]
	return n, nil
}

// The keys of a hidden line, as a terminal in raw mode sends them.
const (
	ctrlC  = 0x03
	ctrlD  = 0x04
	ctrlH  = 0x08
	ctrlU  = 0x15
	ctrlW  = 0x17
	escKey = 0x1b
	delKey = 0x7f
)

// maskMax is the most characters of a hidden value that are shown as stars;
// the count after them is exact.
const maskMax = 40

// maskedLine reads one line whose value is not shown: a star stands for each
// character, and their number follows, which tells whether a paste arrived
// whole. Nothing is drawn when w is nil.
type maskedLine struct {
	in io.Reader
	w  io.Writer
	// room is the number of columns between the label and the right edge.
	room int

	value []byte
	// drawn is the width of what is shown after the label.
	drawn int
	// seq is how far into an escape sequence the input is.
	seq escapeState
}

type escapeState int

const (
	noEscape escapeState = iota
	afterEscape
	inSequence // after ESC [
	lastOfKey  // after ESC O: one more byte
)

// newMaskedLine reads from in and draws on w after a label, on a terminal of
// cols columns.
func newMaskedLine(in io.Reader, w io.Writer, label string, cols int) *maskedLine {
	m := &maskedLine{in: in, w: w}
	if cols > 0 {
		// The last column stays free: a terminal wraps once it is written.
		m.room = cols - 1 - ansi.StringWidth(label)%cols
	}
	return m
}

// read returns the line. Ctrl-C, Ctrl-D on an empty line and the end of the
// input are io.EOF.
func (m *maskedLine) read() (string, error) {
	var buf [256]byte
	for {
		n, err := m.in.Read(buf[:])
		for i, c := range buf[:n] {
			done, kerr := m.key(c, i == n-1)
			if done || kerr != nil {
				m.draw()
				return string(m.value), kerr
			}
		}
		m.draw()
		if err != nil {
			return "", err
		}
	}
}

// key takes one byte of the input, the last one of what a read returned when
// last is set. done says that it ended the line.
func (m *maskedLine) key(c byte, last bool) (done bool, err error) {
	switch m.seq {
	case afterEscape:
		m.seq = noEscape
		switch c {
		case '[':
			m.seq = inSequence
			return false, nil
		case 'O':
			m.seq = lastOfKey
			return false, nil
		}
		if c >= ' ' {
			return false, nil // Alt and a key
		}
	case inSequence:
		if c >= 0x40 && c <= 0x7e {
			m.seq = noEscape
		}
		if c >= ' ' {
			return false, nil
		}
		m.seq = noEscape
	case lastOfKey:
		m.seq = noEscape
		return false, nil
	}
	switch c {
	case '\r', '\n':
		return true, nil
	case ctrlC:
		m.value = nil
		return false, io.EOF
	case ctrlD:
		if len(m.value) == 0 {
			return false, io.EOF
		}
	case ctrlH, delKey:
		_, size := utf8.DecodeLastRune(m.value)
		m.value = m.value[:len(m.value)-size]
	case ctrlU, ctrlW:
		m.value = m.value[:0]
	case escKey:
		// Escape itself arrives alone, a key that starts with it whole.
		if !last {
			m.seq = afterEscape
		}
	default:
		if c >= ' ' {
			m.value = append(m.value, c)
		}
	}
	return false, nil
}

// draw replaces what is shown after the label.
func (m *maskedLine) draw() {
	if m.w == nil {
		return
	}
	s := maskOf(utf8.RuneCount(m.value), m.room)
	if m.drawn == 0 && s == "" {
		return
	}
	_, _ = io.WriteString(m.w, strings.Repeat("\b", m.drawn)+s+"\x1b[K")
	m.drawn = len(s)
}

// maskOf stands for a hidden value of n characters in at most room columns:
// "******** (8 characters)", and "*** (8)" or "(8)" where that does not fit.
func maskOf(n, room int) string {
	if n == 0 {
		return ""
	}
	count := hiddenCount(n)
	if len(count)+2 > room {
		count = fmt.Sprintf("(%d)", n)
	}
	if stars := min(n, maskMax, room-len(count)-1); stars > 0 {
		return strings.Repeat("*", stars) + " " + count
	}
	if len(count) <= room {
		return count
	}
	return ""
}

// hiddenCount says how long a hidden value is.
func hiddenCount(n int) string { return "(" + output.Count(n, "character", "characters") + ")" }
