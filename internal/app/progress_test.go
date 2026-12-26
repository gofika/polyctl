package app

import (
	"bytes"
	"testing"
)

// The line of a wait is written over in place, cut to the terminal, and
// gone at the end; a log gets none of it.
func TestProgress(t *testing.T) {
	var out bytes.Buffer
	p := NewProgress(&out, func() int { return 12 })
	p.Clear()
	p.Set("RUNNING 5s")
	p.Set("RUNNING for a long time")
	p.Clear()
	p.Clear()
	if got, want := out.String(), "\r\x1b[KRUNNING 5s\r\x1b[KRUNNING for\r\x1b[K"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}
	var log bytes.Buffer
	quiet := (&Runtime{Stderr: &log}).Progress()
	quiet.Set("RUNNING")
	quiet.Clear()
	if log.Len() != 0 {
		t.Errorf("a log got %q", log.String())
	}
}
