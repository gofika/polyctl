package gcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// A new system has new host keys, and ssh refuses a host whose key is not
// one known_hosts holds for it. polyctl removes the old entries of an
// instance with the tools of OpenSSH, in the files ssh reads: ssh -G names
// the files (UserKnownHostsFile, GlobalKnownHostsFile), ssh-keygen -F
// finds the entries of a name, hashed ones included, and ssh-keygen -R
// removes them.

// runSSHTool runs ssh or ssh-keygen with args, without a terminal, and
// returns what it printed and its exit status; tests replace it.
var runSSHTool = func(ctx context.Context, name string, args ...string) (stdout, stderr string, code int, err error) {
	path, err := lookPath(name)
	if err != nil {
		return "", "", 0, &toolMissingError{name: name}
	}
	var out, errOut bytes.Buffer
	c := exec.CommandContext(ctx, path, args...)
	c.Stdout, c.Stderr = &out, &errOut
	err = c.Run()
	if ctx.Err() != nil {
		return "", "", 0, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), errOut.String(), ee.ExitCode(), nil
	}
	return out.String(), errOut.String(), 0, err
}

// toolMissingError is a program of OpenSSH that is not on PATH.
type toolMissingError struct{ name string }

func (e *toolMissingError) Error() string {
	return e.name + " is not installed (not found on PATH): install the OpenSSH client"
}

// sshTool runs a program of OpenSSH; an exit status other than those of ok
// is an error with the last line the program printed on stderr.
func sshTool(ctx context.Context, ok []int, name string, args ...string) (string, int, error) {
	out, errOut, code, err := runSSHTool(ctx, name, args...)
	if err != nil || slices.Contains(ok, code) {
		return out, code, err
	}
	msg := strings.TrimSpace(errOut)
	if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
		msg = strings.TrimSpace(msg[i+1:])
	}
	if msg == "" {
		msg = "exit status " + strconv.Itoa(code)
	}
	return out, code, fmt.Errorf("%s: %s", shellquote.Join(append([]string{name}, args...)...), msg)
}

// knownHostsFiles are the known_hosts files ssh reads for names, as ssh -G
// with the options opts prints them: the user's, then the system's; those
// that exist, each once.
func knownHostsFiles(ctx context.Context, names, opts []string) (user, global []string, err error) {
	for _, name := range names {
		args := append(append([]string{"-G"}, opts...), "--", name)
		out, _, err := sshTool(ctx, []int{0}, "ssh", args...)
		if err != nil {
			return nil, nil, err
		}
		for _, line := range strings.Split(out, "\n") {
			key, value, _ := strings.Cut(strings.TrimRight(line, "\r"), " ")
			switch strings.ToLower(key) {
			case "userknownhostsfile":
				user = addKnownHostsFiles(user, value)
			case "globalknownhostsfile":
				global = addKnownHostsFiles(global, value)
			}
		}
	}
	return user, global, nil
}

// addKnownHostsFiles adds the files of a line of ssh -G that exist.
func addKnownHostsFiles(files []string, value string) []string {
	for _, p := range splitPaths(value) {
		if p == "none" {
			continue
		}
		p = expandSSHPath(p)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && !slices.Contains(files, p) {
			files = append(files, p)
		}
	}
	return files
}

// splitPaths splits the files of a line of ssh -G, which joins them with
// spaces and quotes none: a word that does not start a path (/, ~, a drive
// letter, \\, __PROGRAMDATA__) belongs to the path before it, so that
// C:\Users\Jane Doe/.ssh/known_hosts stays one path.
func splitPaths(value string) []string {
	var out []string
	for _, w := range strings.Split(strings.TrimSpace(value), " ") {
		switch {
		case len(out) == 0:
			if w != "" {
				out = append(out, w)
			}
		case w != "" && startsPath(w):
			out = append(out, w)
		default:
			out[len(out)-1] += " " + w
		}
	}
	return out
}

func startsPath(w string) bool {
	for _, p := range []string{"/", "~", `\\`, "__PROGRAMDATA__"} {
		if strings.HasPrefix(w, p) {
			return true
		}
	}
	if len(w) < 2 || w[1] != ':' {
		return false
	}
	c := w[0] | 0x20
	return 'a' <= c && c <= 'z'
}

// expandSSHPath expands what ssh -G may leave in a path: ~ (older
// versions) and __PROGRAMDATA__ (OpenSSH for Windows).
func expandSSHPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "__PROGRAMDATA__"); ok {
		if dir := os.Getenv("ProgramData"); dir != "" {
			p = dir + rest
		}
	}
	return filepath.Clean(platform.ExpandHome(p))
}

// knownHost is an entry of a known_hosts file.
type knownHost struct {
	line int
	// marker is cert-authority or revoked on a line with such a marker.
	marker string
	// hosts are the names of the line: one hashed name on a hashed line.
	hosts []string
	// key is nil for a key polyctl cannot read; keyType names it then.
	key     ssh.PublicKey
	keyType string
}

// pattern says the line names hosts with a pattern (* or ?): one that
// covers other hosts too.
func (e knownHost) pattern() bool {
	return slices.ContainsFunc(e.hosts, func(h string) bool { return strings.ContainsAny(h, "*?") })
}

// text describes the entry, found under name: "line 2 ED25519
// SHA256:...", and "for <names> too" when its line names other hosts.
func (e knownHost) text(name string) string {
	s := "line " + strconv.Itoa(e.line)
	switch {
	case e.key != nil:
		s += " " + strings.ToUpper((&platform.PublicKey{Key: e.key}).Algorithm()) + " " + ssh.FingerprintSHA256(e.key)
	case e.keyType != "":
		s += " " + e.keyType
	}
	var others []string
	for _, h := range e.hosts {
		if h != name && !strings.HasPrefix(h, "|") {
			others = append(others, h)
		}
	}
	if len(others) > 0 {
		s += " for " + strings.Join(others, ", ") + " too"
	}
	return s
}

var foundLine = regexp.MustCompile(`^# Host .* found: line ([0-9]+)`)

// findKnownHosts are the entries file holds for name, as ssh-keygen -F
// finds them: each line it prints after a "# Host ... found: line N".
func findKnownHosts(ctx context.Context, name, file string) ([]knownHost, error) {
	out, code, err := sshTool(ctx, []int{0, 1}, "ssh-keygen", "-F", name, "-f", file)
	if err != nil || code == 1 {
		return nil, err
	}
	var found []knownHost
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	for i := 0; i+1 < len(lines); i++ {
		m := foundLine.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		e := parseKnownHost(lines[i+1])
		e.line, _ = strconv.Atoi(m[1])
		found = append(found, e)
		i++
	}
	return found, nil
}

// parseKnownHost reads a line of known_hosts; one with a key polyctl
// cannot read keeps its marker, names and key type.
func parseKnownHost(line string) knownHost {
	if marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line)); err == nil {
		return knownHost{marker: marker, hosts: hosts, key: key}
	}
	var e knownHost
	f := strings.Fields(line)
	if len(f) > 0 && strings.HasPrefix(f[0], "@") {
		e.marker, f = strings.TrimPrefix(f[0], "@"), f[1:]
	}
	if len(f) > 0 {
		e.hosts = strings.Split(f[0], ",")
	}
	if len(f) > 1 {
		e.keyType = f[1]
	}
	return e
}

// hostKeyRemoval removes the entries a known_hosts file holds for a name,
// as ssh-keygen -R does: whole lines, without those of @cert-authority and
// @revoked, which it keeps.
type hostKeyRemoval struct {
	name, file string
	entries    []knownHost
}

// what names the keys: "the host key of compute.123", "the 2 host keys
// of compute.123".
func (h *hostKeyRemoval) what() string {
	if len(h.entries) == 1 {
		return "the host key of " + h.name
	}
	return fmt.Sprintf("the %d host keys of %s", len(h.entries), h.name)
}

// detail names the file and the entries: "~/.ssh/known_hosts: line 2
// ED25519 SHA256:...".
func (h *hostKeyRemoval) detail() string {
	return app.HomeRelative(h.file) + ": " + entriesText(h.name, h.entries)
}

func (h *hostKeyRemoval) apply(ctx context.Context) error {
	_, _, err := sshTool(ctx, []int{0}, "ssh-keygen", "-R", h.name, "-f", h.file)
	return err
}

func entriesText(name string, es []knownHost) string {
	parts := make([]string, 0, len(es))
	for _, e := range es {
		parts = append(parts, e.text(name))
	}
	return strings.Join(parts, ", ")
}

// hostKeyNames are the names under which known_hosts may hold the host
// keys of an instance: compute.<id> (instance ssh keeps them there), the
// external IP, then the internal IP. own counts the names of the
// instance itself: an internal IP can also be that of a machine of
// another network.
func hostKeyNames(in *compute.Instance) (names []string, own int) {
	internal, external := ips(in)
	names = []string{"compute." + strconv.FormatUint(in.Id, 10)}
	if external != "" {
		names = append(names, external)
	}
	own = len(names)
	if internal != "" && internal != external {
		names = append(names, internal)
	}
	return names, own
}

// oldHostKeys plans the removal of the host keys the user's known_hosts
// files hold for an instance: the entries of compute.<id> and of the
// external IP, and those of the internal IP when their keys are among
// them. What stays is a warning: an entry of the internal IP with another
// key, a line with a pattern (ssh-keygen -R would remove it, and it
// covers other hosts too), an entry in a file of the system. opts are
// options of ssh, for ssh -G.
func oldHostKeys(ctx context.Context, rt *app.Runtime, in *compute.Instance, opts []string) ([]*hostKeyRemoval, error) {
	names, own := hostKeyNames(in)
	user, global, err := knownHostsFiles(ctx, names, opts)
	if err != nil {
		return nil, err
	}
	files := append(slices.Clone(user), global...)
	// found[i][j] are the entries of names[i] in files[j], without the
	// lines of a marker, which ssh-keygen -R keeps.
	found := make([][][]knownHost, len(names))
	var keys []ssh.PublicKey
	for i, name := range names {
		found[i] = make([][]knownHost, len(files))
		for j, f := range files {
			es, err := findKnownHosts(ctx, name, f)
			if err != nil {
				return nil, err
			}
			es = slices.DeleteFunc(es, func(e knownHost) bool { return e.marker != "" })
			found[i][j] = es
			for _, e := range es {
				if i < own && e.key != nil {
					keys = append(keys, e.key)
				}
			}
		}
	}
	known := func(e knownHost) bool {
		return e.key != nil && slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), e.key.Marshal()) })
	}
	var out []*hostKeyRemoval
	// taken are the lines (file and number) a removal before takes.
	taken := map[string]bool{}
	at := func(f string, e knownHost) string { return f + "\x00" + strconv.Itoa(e.line) }
	for i, name := range names {
		for j, f := range files {
			es := slices.DeleteFunc(slices.Clone(found[i][j]), func(e knownHost) bool { return taken[at(f, e)] })
			if len(es) == 0 {
				continue
			}
			rm := &hostKeyRemoval{name: name, file: f, entries: es}
			cmd := shellquote.Join("ssh-keygen", "-R", name, "-f", f)
			it := "it"
			if len(es) > 1 {
				it = "them"
			}
			switch {
			case i >= own && !allOf(es, known):
				if j < len(user) {
					why := "its key is not one of"
					if len(es) > 1 {
						why = "not all its keys are those of"
					}
					rt.Infof("warning: %s keeps %s (%s): it is the internal IP of instance %s, but %s %s, so it may be another machine's; `%s` removes %s",
						app.HomeRelative(f), rm.what(), entriesText(name, es), in.Name, why, strings.Join(names[:own], " or "), cmd, it)
				}
			case slices.ContainsFunc(es, knownHost.pattern):
				rt.Infof("warning: %s keeps %s (%s): ssh-keygen -R would also remove a line with a pattern, which covers other hosts; remove %s by hand",
					app.HomeRelative(f), rm.what(), entriesText(name, es), it)
			case j >= len(user):
				rt.Infof("warning: the system file %s keeps %s (%s), as polyctl leaves the files of the system: `%s` removes %s",
					f, rm.what(), entriesText(name, es), cmd, it)
			default:
				out = append(out, rm)
				for _, e := range es {
					taken[at(f, e)] = true
				}
			}
		}
	}
	return out, nil
}

func allOf[T any](s []T, f func(T) bool) bool {
	for _, v := range s {
		if !f(v) {
			return false
		}
	}
	return true
}

// hostKeyCommands are the commands that remove the host keys of an
// instance from ~/.ssh/known_hosts by hand, for when polyctl cannot look:
// those of its own names (hostKeyNames).
func hostKeyCommands(in *compute.Instance) string {
	names, own := hostKeyNames(in)
	cmds := make([]string, 0, own)
	for _, n := range names[:own] {
		cmds = append(cmds, "ssh-keygen -R "+n)
	}
	return strings.Join(cmds, "; ")
}

// forgetHostKeys removes the host keys the user's known_hosts files hold
// for an instance (oldHostKeys), before ssh runs; a dry run names them.
func forgetHostKeys(ctx context.Context, rt *app.Runtime, l *locatedInstance, opts []string) error {
	rms, err := oldHostKeys(ctx, rt, l.inst, opts)
	if err != nil {
		return fmt.Errorf("cannot look for the host keys of instance %s in known_hosts: %w", l.name(), err)
	}
	if len(rms) == 0 {
		rt.Infof("note: known_hosts holds no host key of instance %s", l.name())
		return nil
	}
	for _, rm := range rms {
		if rt.DryRun() {
			rt.Infof("would remove %s from %s", rm.what(), rm.detail())
			continue
		}
		if err := rm.apply(ctx); err != nil {
			return err
		}
		rt.Infof("removed %s from %s", rm.what(), rm.detail())
	}
	return nil
}
