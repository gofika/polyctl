package app

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/prompt"
)

// Progress shows on one line of the terminal how a long wait goes: each Set
// writes over the line before it, and Clear takes the line away. Where
// stderr is not a terminal (a script, a log) nothing is written. A nil
// Progress is silent too.
type Progress struct {
	out   io.Writer
	width func() int
	shown bool
}

// Progress returns the progress line of the runtime's stderr.
func (rt *Runtime) Progress() *Progress {
	if !prompt.IsTerminal(rt.Stderr) {
		return nil
	}
	return NewProgress(rt.Stderr, func() int {
		if f, ok := rt.Stderr.(*os.File); ok {
			if w, _, err := term.GetSize(int(f.Fd())); err == nil {
				return w
			}
		}
		return 0
	})
}

// NewProgress is a progress line on out, a terminal of width columns (0:
// not known).
func NewProgress(out io.Writer, width func() int) *Progress {
	return &Progress{out: out, width: width}
}

// Set shows text in place of the line before.
func (p *Progress) Set(text string) {
	if p == nil {
		return
	}
	text = output.Clean(text)
	// A line that wraps could not be written over.
	if w := p.width(); w > 1 {
		if r := []rune(text); len(r) >= w {
			text = string(r[:w-1])
		}
	}
	p.shown = true
	fmt.Fprint(p.out, "\r\x1b[K"+text)
}

// Clear takes the line away, for what is printed next.
func (p *Progress) Clear() {
	if p == nil || !p.shown {
		return
	}
	p.shown = false
	fmt.Fprint(p.out, "\r\x1b[K")
}
