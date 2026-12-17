package gcp

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// `instance ssh --iap` hands ssh a ProxyCommand that runs polyctl itself:
// iap-stdio opens the IAP tunnel and carries ssh's connection over its
// stdin and stdout, the way `gcloud compute start-iap-tunnel
// --listen-on-stdin` does. No local port is opened, which another process
// could connect to first, and the tunnel lives as long as the ssh that
// uses it, a ControlMaster or a backgrounded ssh (-f) included.

// envIAPStatus names the file iap-stdio leaves the error of its tunnel in,
// for the `instance ssh` that ran ssh: ssh itself only says that the
// connection closed. The kind of the error comes first, on a line of its
// own, so that the exit code stays that of the error.
const envIAPStatus = "POLYCTL_IAP_STATUS"

// iapKinds are the kinds of error a status file names, by name; any other
// is the general one.
var iapKinds = []struct {
	name string
	err  error
}{
	{"unauthorized", platform.ErrUnauthorized},
	{"forbidden", platform.ErrForbidden},
}

func computeIAPStdioCmd(rt *app.Runtime) *cobra.Command {
	t := iapTarget{Interface: "nic0"}
	cmd := &cobra.Command{
		Use:    "iap-stdio <name> --zone <zone> --project <id>",
		Short:  "Carry stdin and stdout over an IAP tunnel to a port of an instance",
		Long:   "The ProxyCommand of `instance ssh --iap`, which ssh runs: it is not meant to be run by hand.",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t.Instance, t.Project = args[0], pinnedProject(rt)
			return reportIAPStatus(runIAPStdio(cmd.Context(), rt, t))
		},
	}
	f := cmd.Flags()
	f.StringVar(&t.Zone, "zone", "", "zone of the instance")
	f.IntVar(&t.Port, "port", 22, "port of the instance")
	return cmd
}

func runIAPStdio(ctx context.Context, rt *app.Runtime, t iapTarget) error {
	if t.Project == "" || t.Zone == "" {
		return app.UsageErrf("iap-stdio needs --project and --zone")
	}
	c, _, err := openClient(ctx, rt)
	if err != nil {
		return err
	}
	tn, err := dialIAP(ctx, c.ts, t)
	if err != nil {
		return err
	}
	return tn.serve(ctx, rt.Stdin, rt.Stdout)
}

// reportIAPStatus leaves err in the status file when there is one, and
// then ends the run without it: `instance ssh` reports it once ssh is done.
// Without a status file, or when it cannot be written, err is returned and
// printed as usual.
func reportIAPStatus(err error) error {
	path := os.Getenv(envIAPStatus)
	if err == nil || path == "" {
		return err
	}
	kind := "error"
	for _, k := range iapKinds {
		if errors.Is(err, k.err) {
			kind = k.name
			break
		}
	}
	if werr := os.WriteFile(path, []byte(kind+"\n"+err.Error()), 0o600); werr != nil {
		return err
	}
	return nil
}

// tunnelError is the error iap-stdio left in a status file: its message,
// and the sentinel of its kind for the exit code.
type tunnelError struct {
	msg  string
	kind error
}

func (e *tunnelError) Error() string { return e.msg }
func (e *tunnelError) Unwrap() error { return e.kind }

// readIAPStatus is the error iap-stdio left at path, nil when it left none.
func readIAPStatus(path string) error {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	name, msg, _ := strings.Cut(string(b), "\n")
	e := &tunnelError{msg: msg}
	for _, k := range iapKinds {
		if k.name == name {
			e.kind = k.err
		}
	}
	return e
}

// proxyCommand is the ProxyCommand of ssh that runs args. ssh runs it with
// the shell of the user (`$SHELL -c 'exec ...'`), except the ssh of
// Windows, which hands it to CreateProcess as it is: its words are quoted
// for a POSIX shell, or on Windows for the C runtime's split of a command
// line, the program always in double quotes (a line that starts with one
// is not changed by Windows ssh). A % is doubled, which ssh would expand.
func proxyCommand(goos string, args []string) string {
	words := make([]string, len(args))
	for i, a := range args {
		if goos == "windows" {
			words[i] = windowsArg(a, i == 0)
		} else {
			words[i] = shellquote.Arg(a)
		}
	}
	return strings.ReplaceAll(strings.Join(words, " "), "%", "%%")
}

// windowsArg is s as one word of a Windows command line, split the way
// the C runtime (and Go) splits one: in double quotes when it holds a
// space, a tab or a quote, or when always is set, with a quote escaped and
// the backslashes before a quote doubled.
func windowsArg(s string, always bool) string {
	if s != "" && !always && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(s[i])
	}
	b.WriteString(strings.Repeat(`\`, slashes))
	b.WriteByte('"')
	return b.String()
}
