package gcp

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
)

// fakeConsole is a serial port of an instance in the fake: what it holds
// (buf, after dropped bytes it no longer keeps), and what each read adds.
type fakeConsole struct {
	dropped int64
	buf     string
	// feed is added to buf, one entry per read; with stopWhenFed, the
	// read after the last one stops the instance and fails.
	feed        []string
	stopWhenFed bool
	reads       int
	// onRead runs at each read (f.mu held).
	onRead func(n int)
}

// consoleOf returns the serial port of an instance in the fake.
func (f *fakeCompute) consoleOf(zone, name string, port int) *fakeConsole {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.consoleLocked(f.instances["proj/"+zone+"/"+name], strconv.Itoa(port))
}

func (f *fakeCompute) consoleLocked(in *compute.Instance, port string) *fakeConsole {
	if f.console == nil {
		f.console = map[string]*fakeConsole{}
	}
	key := in.SelfLink + "#" + port
	if f.console[key] == nil {
		f.console[key] = &fakeConsole{}
	}
	return f.console[key]
}

// handleConsole answers getSerialPortOutput of a port other than the
// agent's, as Compute Engine does: a negative start counts back from the
// end, a start before what the port keeps is moved to its oldest byte,
// and a stopped instance has no output to read; f.mu is held.
func (f *fakeCompute) handleConsole(w http.ResponseWriter, r *http.Request, in *compute.Instance, port string) {
	c := f.consoleLocked(in, port)
	c.reads++
	if c.onRead != nil {
		c.onRead(c.reads)
	}
	if len(c.feed) == 0 && c.stopWhenFed {
		in.Status = statusTerminated
	}
	if in.Status != statusRunning {
		apiError(w, fakeErr{400, "resourceNotReady", "The resource '" + in.SelfLink + "' is not ready"})
		return
	}
	if len(c.feed) > 0 {
		c.buf += c.feed[0]
		c.feed = c.feed[1:]
	}
	end := c.dropped + int64(len(c.buf))
	start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
	if start < 0 {
		start += end
	}
	start = max(start, c.dropped)
	contents := ""
	if start < end {
		contents = c.buf[start-c.dropped:]
	}
	writeJSONStatus(w, 200, &compute.SerialPortOutput{Contents: contents, Start: start, Next: end})
}

func TestSerialOutput(t *testing.T) {
	h := diskHarness(t, app.Flags{Output: "table"})
	c := h.gce.consoleOf("us-central1-a", "app-prod", 1)
	c.buf = "\x1b[0;32m  OK  \x1b[0m Started ssh.service.\r\nstartup-script exit status 0\n"
	if err := h.run("compute", "instance", "serial-output", "app-prod"); err != nil {
		t.Fatal(err)
	}
	// A buffer is no terminal: the output is kept as it is.
	if got := h.stdout.String(); got != c.buf {
		t.Errorf("stdout = %q", got)
	}
	errs := h.stderr.String()
	if !strings.Contains(errs, "serial port 1 of instance app-prod via gcp/lab, project proj, zone us-central1-a") ||
		!strings.Contains(errs, "note: `--start 69` reads on from here") {
		t.Errorf("stderr: %s", errs)
	}

	// From a byte, from the end, and after output that is gone.
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--start", "40"); err != nil || h.stdout.String() != "startup-script exit status 0\n" {
		t.Errorf("--start 40: %v %q", err, h.stdout.String())
	}
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--start", "-2"); err != nil || h.stdout.String() != "0\n" {
		t.Errorf("--start -2: %v %q", err, h.stdout.String())
	}
	c.dropped = 1 << 20
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--start", "10"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "note: the output before byte 1048576 is gone: the serial port keeps the last 1 MB") {
		t.Errorf("gone: %s", h.stderr.String())
	}
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--start", "2000000"); err != nil || h.stdout.String() != "" ||
		!strings.Contains(h.stderr.String(), "note: nothing after byte 2000000") {
		t.Errorf("past the end: %v %q %s", err, h.stdout.String(), h.stderr.String())
	}
	c.dropped = 0

	// Another port; a port that is none; a stopped instance.
	h.gce.consoleOf("us-central1-a", "app-prod", 2).buf = "port two\n"
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--port", "2"); err != nil || h.stdout.String() != "port two\n" {
		t.Errorf("--port 2: %v %q", err, h.stdout.String())
	}
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--port", "5"); exitClass(err) != "usage" {
		t.Errorf("--port 5: %v", err)
	}
	h.gce.setStatus("us-central1-a", "app-prod", statusTerminated)
	err := h.run("compute", "instance", "serial-output", "app-prod")
	if err == nil || !strings.Contains(err.Error(), "instance app-prod is TERMINATED: ") {
		t.Errorf("stopped: %v", err)
	}
	h.gce.setStatus("us-central1-a", "app-prod", statusRunning)

	// JSON is the read; --follow is text only.
	h.rt.Flags.Output = "json"
	if err := h.rt.Init(); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--start", "40"); err != nil {
		t.Fatal(err)
	}
	var v serialOutput
	h.jsonOut(&v)
	if v.Instance != "app-prod" || v.Project != "proj" || v.Port != 1 || v.Start != 40 || v.Next != 69 || v.Contents != "startup-script exit status 0\n" {
		t.Errorf("json = %+v", v)
	}
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--follow"); exitClass(err) != "usage" {
		t.Errorf("--follow -o json: %v", err)
	}
}

// --follow prints what comes until the instance stops, or until Ctrl-C;
// both are exit code 0.
func TestSerialOutputFollow(t *testing.T) {
	h := diskHarness(t, app.Flags{Output: "table"})
	c := h.gce.consoleOf("us-central1-a", "app-prod", 1)
	c.buf = "boot\n"
	c.feed = []string{"", "installing dante\n", "startup-script exit status 0\n"}
	c.stopWhenFed = true
	if err := h.run("compute", "instance", "serial-output", "app-prod", "--follow"); err != nil {
		t.Fatal(err)
	}
	if got := h.stdout.String(); got != "boot\ninstalling dante\nstartup-script exit status 0\n" {
		t.Errorf("stdout = %q", got)
	}
	if errs := h.stderr.String(); !strings.Contains(errs, "Ctrl-C stops") || !strings.Contains(errs, "note: instance app-prod is TERMINATED; `--start 51` reads on once it runs") {
		t.Errorf("stderr: %s", errs)
	}

	h.gce.setStatus("us-central1-a", "app-prod", statusRunning)
	c.stopWhenFed, c.reads = false, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.onRead = func(n int) {
		if n == 3 {
			cancel()
		}
	}
	if err := h.runContext(ctx, "compute", "instance", "serial-output", "app-prod", "--follow", "--start", "22"); err != nil {
		t.Fatalf("Ctrl-C: %v", err)
	}
	if got := h.stdout.String(); got != "startup-script exit status 0\n" {
		t.Errorf("stdout = %q", got)
	}
}

// On a terminal the console's colours and carriage returns are left out
// and other control characters escaped.
func TestConsoleText(t *testing.T) {
	got := consoleText("\x1b[0;32m  OK  \x1b[0m Started.\r\n\x1b]0;title\x07x\n")
	if got != `  OK   Started.`+"\n"+`\x1b]0;title\x07x`+"\n" {
		t.Errorf("consoleText = %q", got)
	}
}
