package gcp

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/prompt"
)

// serialPollInterval is how often serial-output --follow reads the port.
var serialPollInterval = 2 * time.Second

// serialOutput is a read of serial-output, as -o json prints it.
type serialOutput struct {
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	Zone     string `json:"zone" yaml:"zone"`
	Instance string `json:"instance" yaml:"instance"`
	Port     int64  `json:"port" yaml:"port"`
	// Start is where the contents start: the --start asked for, or the
	// oldest byte kept when the port wrote more than it keeps.
	Start int64 `json:"start" yaml:"start"`
	// Next is the --start of the read that goes on from here.
	Next     int64  `json:"next" yaml:"next"`
	Contents string `json:"contents" yaml:"contents"`
}

// csiRe matches the terminal control sequences of a console: colours and
// cursor moves (ESC [ ... final byte).
var csiRe = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")

// consoleText makes the output of a serial port safe for a terminal: the
// colours and cursor moves of the console are dropped, carriage returns
// too, and what control characters are left are escaped (output.Clean).
func consoleText(s string) string {
	return output.Clean(strings.ReplaceAll(csiRe.ReplaceAllString(s, ""), "\r", ""))
}

func computeSerialOutputCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var port, start int64
	var follow bool
	cmd := &cobra.Command{
		Use:   "serial-output <name|id>",
		Short: "Print the serial port output of an instance",
		Long: help(docSerial,
			`Print what an instance wrote to a serial port: port 1 is its console,
with the boot and the startup script, so you can see whether the script
ran without logging in. --follow reads on until Ctrl-C, or until the
instance stops.`,
			`The port keeps the last 1 MB. --start <byte> starts from a byte of the
output (a negative one counts back from the end), and a note says where
the next read goes on. -o json prints the read with start and next.`,
			instanceArgHelp,
			`On a terminal, colours and control characters of the console are left
out; redirected to a file, the output is kept as it is.`),
		Example: `  polyctl gcp compute instance serial-output lua-work

  # follow the console while the startup script runs
  polyctl gcp compute instance serial-output lua-work --follow

  # the last 4 KB
  polyctl gcp compute instance serial-output lua-work --start -4096`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if port < 1 || port > 4 {
				return app.UsageErrf("--port %d: a serial port is 1, 2, 3 or 4", port)
			}
			text := rt.Format() == output.Table || rt.Format() == ""
			if follow && !text {
				return app.UsageErrf("--follow prints text as it comes; -o %s is one read", rt.Format())
			}
			l, err := metadataInstance(ctx, rt, args, zone)
			if err != nil {
				return err
			}
			w := consoleWriter(rt)
			if follow {
				return followSerial(ctx, rt, l, port, start, w)
			}
			out, err := l.readSerial(ctx, port, start)
			if err != nil {
				return err
			}
			v := serialOutput{Profile: l.profile, Project: l.c.project, Zone: l.zone, Instance: l.name(), Port: port,
				Start: out.Start, Next: out.Next, Contents: out.Contents}
			if !text {
				return rt.Render(v, func() output.Grid { return output.Grid{} })
			}
			rt.Infof("serial port %d of instance %s %s", port, l.name(), l.target().Via())
			serialGone(rt, start, out)
			if out.Contents == "" {
				rt.Infof("note: nothing after byte %d", out.Start)
				return nil
			}
			if err := w(out.Contents); err != nil {
				return err
			}
			rt.Infof("note: `--start %d` reads on from here", out.Next)
			return nil
		},
	}
	f := cmd.Flags()
	f.Int64Var(&port, "port", 1, "serial port, 1 to 4; port 1 is the console")
	f.Int64Var(&start, "start", 0, "byte of the output to start from; a negative one counts back from the end")
	app.FlagValue(f, "start", "byte")
	f.BoolVar(&follow, "follow", false, "keep reading and printing what comes, until Ctrl-C or the instance stops")
	f.StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}

// consoleWriter writes serial port output to stdout: as consoleText on a
// terminal, as it is when redirected.
func consoleWriter(rt *app.Runtime) func(string) error {
	terminal := prompt.IsTerminal(rt.Stdout)
	return func(s string) error {
		if terminal {
			s = consoleText(s)
		}
		_, err := io.WriteString(rt.Stdout, s)
		return err
	}
}

// serialGone notes that output before the read was overwritten.
func serialGone(rt *app.Runtime, asked int64, out *compute.SerialPortOutput) {
	if asked >= 0 && out.Start > asked {
		rt.Infof("note: the output before byte %d is gone: the serial port keeps the last 1 MB", out.Start)
	}
}

// readSerial reads a serial port of the instance; a failure on an
// instance that is not running says so.
func (l *locatedInstance) readSerial(ctx context.Context, port, start int64) (*compute.SerialPortOutput, error) {
	out, err := l.c.serialPortOutput(ctx, l.zone, l.name(), port, start)
	if err == nil || ctx.Err() != nil {
		return out, err
	}
	if in, gerr := l.c.getInstance(ctx, l.zone, l.name()); gerr == nil && in.Status != statusRunning {
		return nil, fmt.Errorf("instance %s is %s: %w", l.name(), in.Status, err)
	}
	return nil, err
}

// followSerial prints the output of a serial port as it comes, until the
// context ends (Ctrl-C) or the instance stops, both exit code 0.
func followSerial(ctx context.Context, rt *app.Runtime, l *locatedInstance, port, start int64, w func(string) error) error {
	rt.Infof("serial port %d of instance %s %s; Ctrl-C stops", port, l.name(), l.target().Via())
	next := start
	for {
		out, err := l.c.serialPortOutput(ctx, l.zone, l.name(), port, next)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			in, gerr := l.c.getInstance(ctx, l.zone, l.name())
			if ctx.Err() != nil {
				return nil
			}
			if gerr == nil && in.Status != statusRunning {
				rt.Infof("note: instance %s is %s; `--start %d` reads on once it runs", l.name(), in.Status, next)
				return nil
			}
			return err
		}
		serialGone(rt, next, out)
		if out.Contents != "" {
			if err := w(out.Contents); err != nil {
				return err
			}
		}
		next = out.Next
		if instanceClock.Sleep(ctx, serialPollInterval) != nil {
			return nil
		}
	}
}
