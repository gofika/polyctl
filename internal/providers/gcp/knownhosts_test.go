package gcp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
)

// realSSHTool runs the programs of OpenSSH: TestOldHostKeysSSHKeygen runs
// ssh-keygen with it. Every other test gets a fake: the real ssh -G reads
// the ~/.ssh of the account (not $HOME), and ssh-keygen -R would change
// its known_hosts.
var realSSHTool = runSSHTool

// Without a fake of its own, a test sees OpenSSH without known_hosts files.
func init() {
	runSSHTool = func(ctx context.Context, name string, args ...string) (string, string, int, error) {
		if name == "ssh" {
			return "userknownhostsfile none\nglobalknownhostsfile none\n", "", 0, nil
		}
		return "", "", 1, nil
	}
}

// fakeOpenSSH replaces runSSHTool: ssh -G names user and global as the
// known_hosts files, and ssh-keygen -F and -R find and remove the lines
// that name a host as it is, as ssh-keygen does (TestOldHostKeysSSHKeygen
// runs the real one, with hashed lines and patterns). A call whose
// program and first argument fail holds makes it exit 255 with that
// message.
type fakeOpenSSH struct {
	user, global []string
	calls        [][]string
	fail         map[string]string
}

func newFakeOpenSSH(t *testing.T, user, global []string) *fakeOpenSSH {
	t.Helper()
	f := &fakeOpenSSH{user: user, global: global, fail: map[string]string{}}
	old := runSSHTool
	runSSHTool = f.run
	t.Cleanup(func() { runSSHTool = old })
	return f
}

func (f *fakeOpenSSH) run(ctx context.Context, name string, args ...string) (string, string, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if msg, ok := f.fail[name+" "+args[0]]; ok {
		return "", msg + "\n", 255, nil
	}
	if name == "ssh" {
		files := func(fs []string) string {
			if len(fs) == 0 {
				return "none"
			}
			return strings.Join(fs, " ") // as ssh does: no quotes
		}
		return "hostname x\nuserknownhostsfile " + files(f.user) + "\nglobalknownhostsfile " + files(f.global) + "\n", "", 0, nil
	}
	op, host, file := args[0], args[1], args[3]
	data, err := os.ReadFile(file)
	if err != nil {
		return "", "Cannot stat " + file + ": No such file or directory\n", 255, nil
	}
	var out strings.Builder
	var keep []string
	found := false
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		words := strings.Fields(line)
		marker := ""
		if len(words) > 0 && strings.HasPrefix(words[0], "@") {
			marker, words = words[0], words[1:]
		}
		match := len(words) > 0 && !strings.HasPrefix(line, "#") && slices.Contains(strings.Split(words[0], ","), host)
		if match {
			found = true
			fmt.Fprintf(&out, "# Host %s found: line %d %s\n", host, i+1, map[string]string{"@cert-authority": "CA", "@revoked": "REVOKED"}[marker])
			if op == "-F" {
				out.WriteString(line + "\n")
			}
		}
		if !match || marker != "" {
			keep = append(keep, line)
		}
	}
	switch {
	case op == "-F" && !found:
		return "", "", 1, nil
	case op == "-F":
		return out.String(), "", 0, nil
	case !found:
		return "", "Host " + host + " not found in " + file + "\n", 0, nil
	}
	if err := os.WriteFile(file, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		return "", err.Error(), 255, nil
	}
	return out.String() + file + " updated.\n", "", 0, nil
}

// keygenCalls are the ssh-keygen commands of the fake with op, as
// "<host> <file base>".
func (f *fakeOpenSSH) keygenCalls(op string) []string {
	var out []string
	for _, c := range f.calls {
		if c[0] == "ssh-keygen" && c[1] == op {
			out = append(out, c[2]+" "+filepath.Base(c[4]))
		}
	}
	return out
}

// hostKey is a host key for known_hosts lines: "ssh-ed25519 AAAA...", with
// the fingerprint polyctl prints for it.
func hostKey(t *testing.T) (line, text string) {
	t.Helper()
	line = testPublicKey(t, "")
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return line, "ED25519 " + ssh.FingerprintSHA256(k)
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// ssh -G joins the files with spaces and quotes none: a path with a space
// stays whole as long as its next word does not start a path.
func TestSplitPaths(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"/home/u/.ssh/known_hosts /home/u/.ssh/known_hosts2", []string{"/home/u/.ssh/known_hosts", "/home/u/.ssh/known_hosts2"}},
		{`C:\Users\Jane Doe/.ssh/known_hosts C:\Users\Jane Doe/.ssh/known_hosts2`, []string{`C:\Users\Jane Doe/.ssh/known_hosts`, `C:\Users\Jane Doe/.ssh/known_hosts2`}},
		{`__PROGRAMDATA__\ssh/ssh_known_hosts __PROGRAMDATA__\ssh/ssh_known_hosts2`, []string{`__PROGRAMDATA__\ssh/ssh_known_hosts`, `__PROGRAMDATA__\ssh/ssh_known_hosts2`}},
		{"/tmp/win\\Users dir é/kh ~/.ssh/known_hosts", []string{"/tmp/win\\Users dir é/kh", "~/.ssh/known_hosts"}},
		{"/tmp/two  spaces", []string{"/tmp/two  spaces"}},
		{"none", []string{"none"}},
		{"", nil},
	} {
		if got := splitPaths(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("splitPaths(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The entries of ssh-keygen -F are the lines after its "# Host ... found"
// comments, markers, hashed names and unknown key types included.
func TestFindKnownHosts(t *testing.T) {
	key, text := hostKey(t)
	hashed := knownhosts.HashHostname("34.1.0.5")
	out := "# Host 34.1.0.5 found: line 4 \n" + hashed + " " + key + "\n" +
		"# Host 34.1.0.5 found: line 7 REVOKED\n@revoked 34.1.0.5," + "web " + key + "\n" +
		"# Host 34.1.0.5 found: line 9 \n34.1.0.5 ssh-future AAAAfuture\n"
	old := runSSHTool
	runSSHTool = func(ctx context.Context, name string, args ...string) (string, string, int, error) {
		if !slices.Equal(args, []string{"-F", "34.1.0.5", "-f", "kh"}) {
			t.Errorf("args %q", args)
		}
		return out, "", 0, nil
	}
	t.Cleanup(func() { runSSHTool = old })
	got, err := findKnownHosts(context.Background(), "34.1.0.5", "kh")
	if err != nil || len(got) != 3 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if got[0].line != 4 || got[0].marker != "" || !slices.Equal(got[0].hosts, []string{hashed}) || got[0].text("34.1.0.5") != "line 4 "+text {
		t.Errorf("hashed entry %+v: %s", got[0], got[0].text("34.1.0.5"))
	}
	if got[1].line != 7 || got[1].marker != "revoked" || got[1].text("34.1.0.5") != "line 7 "+text+" for web too" {
		t.Errorf("revoked entry %+v: %s", got[1], got[1].text("34.1.0.5"))
	}
	if got[2].line != 9 || got[2].key != nil || got[2].text("34.1.0.5") != "line 9 ssh-future" {
		t.Errorf("unknown key %+v: %s", got[2], got[2].text("34.1.0.5"))
	}
}

// With the real ssh-keygen: compute.<id> and the external IP go, hashed or
// not; the internal IP goes with a key of theirs, its line with another
// name; @cert-authority and @revoked lines stay, as do a pattern line and
// the entries of the system's file, each a warning.
func TestOldHostKeysSSHKeygen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("OpenSSH for Windows is not checked before a push; the fake covers the logic")
	}
	if _, err := lookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	dir := t.TempDir()
	user, user2, global := filepath.Join(dir, "known_hosts"), filepath.Join(dir, "known_hosts2"), filepath.Join(dir, "ssh_known_hosts")
	k1, t1 := hostKey(t)
	k2, t2 := hostKey(t)
	writeLines(t, user,
		"# polyctl test",
		"compute.123 "+k1,
		"compute.123 "+k2,
		knownhosts.HashHostname("34.1.0.5")+" "+k1,
		"10.128.0.5,myhost "+k1,
		"@cert-authority compute.123 "+k2,
		"@revoked 34.1.0.5 "+k2,
		"other.host "+k2)
	writeLines(t, user2, "10.128.* "+k1, "10.128.0.5 "+k1)
	writeLines(t, global, "compute.123 "+k1)
	old := runSSHTool
	runSSHTool = func(ctx context.Context, name string, args ...string) (string, string, int, error) {
		if name == "ssh" {
			return "userknownhostsfile " + user + " " + user2 + " " + filepath.Join(dir, "missing") + "\nglobalknownhostsfile " + global + "\n", "", 0, nil
		}
		return realSSHTool(ctx, name, args...)
	}
	t.Cleanup(func() { runSSHTool = old })
	var stderr strings.Builder
	rt := app.New(app.Flags{Output: "json"}, strings.NewReader(""), &strings.Builder{}, &stderr)
	in := &compute.Instance{Name: "lua-work", Id: 123, NetworkInterfaces: []*compute.NetworkInterface{{NetworkIP: "10.128.0.5", AccessConfigs: []*compute.AccessConfig{{NatIP: "34.1.0.5"}}}}}
	rms, err := oldHostKeys(context.Background(), rt, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rm := range rms {
		got = append(got, rm.name+" "+filepath.Base(rm.file)+" "+entriesText(rm.name, rm.entries))
	}
	want := []string{
		"compute.123 known_hosts line 2 " + t1 + ", line 3 " + t2,
		"34.1.0.5 known_hosts line 4 " + t1,
		"10.128.0.5 known_hosts line 5 " + t1 + " for myhost too",
	}
	if !slices.Equal(got, want) {
		t.Errorf("removals:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	errOut := stderr.String()
	for _, s := range []string{
		"warning: " + user2 + " keeps the 2 host keys of 10.128.0.5 (line 1 " + t1 + " for 10.128.* too, line 2 " + t1 + "): ssh-keygen -R would also remove a line with a pattern",
		"warning: the system file " + global + " keeps the host key of compute.123 (line 1 " + t1 + "), as polyctl leaves the files of the system: `ssh-keygen -R compute.123 -f ",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q:\n%s", s, errOut)
		}
	}
	for _, rm := range rms {
		if err := rm.apply(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := readLines(t, user), []string{"# polyctl test", "@cert-authority compute.123 " + k2, "@revoked 34.1.0.5 " + k2, "other.host " + k2}; !slices.Equal(got, want) {
		t.Errorf("known_hosts:\n%s", strings.Join(got, "\n"))
	}
	if got := readLines(t, user2); len(got) != 2 {
		t.Errorf("known_hosts2 changed:\n%s", strings.Join(got, "\n"))
	}
}

// hostKeysHome is a home with ~/.ssh/known_hosts and known_hosts2 holding
// the host keys of lua-work as reinstallHarness has it: compute.<id>, the
// external IP and the internal IP with its key (removed), and the internal
// IP with another key in known_hosts2 (a warning); the system's file
// holds compute.<id>. It returns the fake, the files and the text of the
// key.
func hostKeysHome(t *testing.T, h *gcpHarness) (f *fakeOpenSSH, user, user2, global, text string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
	k1, text := hostKey(t)
	k2, _ := hostKey(t)
	user, user2 = filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "known_hosts2")
	global = filepath.Join(t.TempDir(), "ssh_known_hosts")
	writeLines(t, user, "compute."+id+" "+k1, "203.0.113.3 "+k1, "10.128.0.3 "+k1, "other.host "+k2, "@cert-authority compute."+id+" "+k2)
	writeLines(t, user2, "10.128.0.3 "+k2)
	writeLines(t, global, "compute."+id+" "+k1)
	return newFakeOpenSSH(t, []string{user, user2}, []string{global}), user, user2, global, text
}

func knownHostRows(rep []string) []string {
	return slices.DeleteFunc(rep, func(r string) bool { return !strings.HasPrefix(r, "known-host/") })
}

// After the swap the reinstall removes the old host keys of the instance:
// a dry run lists them, --keep-host-keys leaves them, and one that cannot
// be removed is a warning.
func TestReinstallHostKeys(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	f, user, user2, global, text := hostKeysHome(t, h)
	id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
	before := readLines(t, user)

	if err := h.runDry("compute", "instance", "reinstall", "lua-work", "--os", "debian"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	want := []string{
		"known-host/compute." + id + " would_delete ~/.ssh/known_hosts: line 1 " + text,
		"known-host/203.0.113.3 would_delete ~/.ssh/known_hosts: line 2 " + text,
		"known-host/10.128.0.3 would_delete ~/.ssh/known_hosts: line 3 " + text,
	}
	if got := knownHostRows(rows(h.report())); !slices.Equal(got, want) {
		t.Errorf("dry run rows:\n%s", strings.Join(got, "\n"))
	}
	if got := readLines(t, user); !slices.Equal(got, before) || len(f.keygenCalls("-R")) != 0 {
		t.Errorf("a dry run changed known_hosts: %q, -R %q", got, f.keygenCalls("-R"))
	}
	errOut := h.stderr.String()
	for _, s := range []string{
		"  host keys      the old ones of compute." + id + ", 203.0.113.3, 10.128.0.3 leave ~/.ssh/known_hosts",
		"warning: ~/.ssh/known_hosts2 keeps the host key of 10.128.0.3 (line 1 ED25519 ",
		"): it is the internal IP of instance lua-work, but its key is not one of compute." + id + " or 203.0.113.3, so it may be another machine's; `ssh-keygen -R 10.128.0.3 -f ",
		"warning: the system file " + global + " keeps the host key of compute." + id + " (line 1 " + text + ")",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q:\n%s", s, errOut)
		}
	}

	if err := h.run("compute", "instance", "reinstall", "lua-work", "--os", "debian", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	for i := range want {
		want[i] = strings.Replace(want[i], " would_delete ", " deleted ", 1)
	}
	if got := knownHostRows(rows(h.report())); !slices.Equal(got, want) {
		t.Errorf("rows:\n%s", strings.Join(got, "\n"))
	}
	if got := readLines(t, user); !slices.Equal(got, before[3:]) {
		t.Errorf("known_hosts:\n%s", strings.Join(got, "\n"))
	}
	if got := readLines(t, user2); len(got) != 1 {
		t.Errorf("known_hosts2: %q", got)
	}
	if want := []string{"compute." + id + " known_hosts", "203.0.113.3 known_hosts", "10.128.0.3 known_hosts"}; !slices.Equal(f.keygenCalls("-R"), want) {
		t.Errorf("ssh-keygen -R %q", f.keygenCalls("-R"))
	}
	if strings.Contains(h.stderr.String(), "note: the new system has new SSH host keys") {
		t.Errorf("stderr:\n%s", h.stderr.String())
	}
}

func TestReinstallHostKeysKept(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		setup func(f *fakeOpenSSH, user string)
		rows  []string
		note  string
	}{
		{name: "--keep-host-keys", args: []string{"--keep-host-keys"}},
		{name: "a removal fails", setup: func(f *fakeOpenSSH, user string) { f.fail["ssh-keygen -R"] = "mkstemp: Permission denied" },
			rows: []string{"skipped not removed: ssh-keygen -R compute.", "skipped not removed: ssh-keygen -R 203.0.113.3", "skipped not removed: ssh-keygen -R 10.128.0.3"},
			note: "warning: the host key of 203.0.113.3 stays in ~/.ssh/known_hosts: ssh-keygen -R 203.0.113.3 -f "},
		{name: "ssh -G fails", setup: func(f *fakeOpenSSH, user string) {
			f.fail["ssh -G"] = "/home/u/.ssh/config line 3: Bad configuration option: foo"
		},
			note: "warning: cannot look for the host keys of the old system in known_hosts (ssh -G -- compute."},
		{name: "no OpenSSH", setup: func(f *fakeOpenSSH, user string) {
			runSSHTool = func(ctx context.Context, name string, args ...string) (string, string, int, error) {
				return "", "", 0, &toolMissingError{name: name}
			}
		}, note: "(ssh is not installed (not found on PATH): install the OpenSSH client): remove them by hand (`ssh-keygen -R compute."},
		{name: "no OpenSSH, no known_hosts", setup: func(f *fakeOpenSSH, user string) {
			runSSHTool = func(ctx context.Context, name string, args ...string) (string, string, int, error) {
				return "", "", 0, &toolMissingError{name: name}
			}
			_ = os.Remove(user)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := reinstallHarness(t, app.Flags{})
			f, user, _, _, _ := hostKeysHome(t, h)
			if tc.setup != nil {
				tc.setup(f, user)
			}
			args := append([]string{"compute", "instance", "reinstall", "lua-work", "--os", "debian", "--yes"}, tc.args...)
			if err := h.run(args...); err != nil {
				t.Fatalf("%v\n%s", err, h.stderr.String())
			}
			got := knownHostRows(rows(h.report()))
			if len(got) != len(tc.rows) {
				t.Fatalf("rows:\n%s", strings.Join(got, "\n"))
			}
			for i, r := range tc.rows {
				if !strings.Contains(got[i], r) {
					t.Errorf("row %q lacks %q", got[i], r)
				}
			}
			errOut := h.stderr.String()
			if tc.note != "" && !strings.Contains(errOut, tc.note) || tc.note == "" && strings.Contains(errOut, "known_hosts") {
				t.Errorf("stderr, want %q:\n%s", tc.note, errOut)
			}
			if tc.name == "--keep-host-keys" && len(f.calls) != 0 {
				t.Errorf("--keep-host-keys looked: %q", f.calls)
			}
		})
	}
}

// --forget-host-key removes the host keys of the instance before ssh runs,
// with the options of ssh given to ssh -G; a dry run names them, and a
// removal that fails ends the run before ssh.
func TestSSHForgetHostKey(t *testing.T) {
	h := sshHarness(t)
	calls := fakeSSH(t, h, nil, 0)
	id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
	k1, text := hostKey(t)
	home, _ := os.UserHomeDir()
	user := filepath.Join(home, ".ssh", "known_hosts")
	writeLines(t, user, "compute."+id+" "+k1, "other.host "+k1)
	f := newFakeOpenSSH(t, []string{user}, nil)

	if err := h.runDry("compute", "instance", "ssh", "lua-work", "--forget-host-key", "--ssh-flag=-F/tmp/cfg"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	errOut := h.stderr.String()
	if !strings.Contains(errOut, "would remove the host key of compute."+id+" from ~/.ssh/known_hosts: line 1 "+text+"\n") || !strings.Contains(errOut, "would run: ssh ") || len(*calls) != 0 {
		t.Errorf("dry run, ssh calls %d:\n%s", len(*calls), errOut)
	}
	if len(readLines(t, user)) != 2 || len(f.keygenCalls("-R")) != 0 {
		t.Errorf("a dry run changed known_hosts")
	}
	if c := f.calls[0]; !slices.Equal(c, []string{"ssh", "-G", "-F/tmp/cfg", "--", "compute." + id}) {
		t.Errorf("ssh -G call %q", c)
	}

	if err := h.run("compute", "instance", "ssh", "lua-work", "--forget-host-key", "--accept-new-host-key"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "removed the host key of compute."+id+" from ~/.ssh/known_hosts: line 1 "+text) || len(*calls) != 1 {
		t.Errorf("ssh calls %d:\n%s", len(*calls), h.stderr.String())
	}
	if got := readLines(t, user); !slices.Equal(got, []string{"other.host " + k1}) {
		t.Errorf("known_hosts: %q", got)
	}

	if err := h.run("compute", "instance", "ssh", "lua-work", "--forget-host-key"); err != nil || !strings.Contains(h.stderr.String(), "note: known_hosts holds no host key of instance lua-work") || len(*calls) != 2 {
		t.Errorf("err %v, ssh calls %d:\n%s", err, len(*calls), h.stderr.String())
	}

	writeLines(t, user, "203.0.113.3 "+k1)
	f.fail["ssh-keygen -R"] = "mkstemp: Permission denied"
	err := h.run("compute", "instance", "ssh", "lua-work", "--forget-host-key")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "ssh-keygen -R 203.0.113.3 -f ") || !strings.Contains(err.Error(), ": mkstemp: Permission denied") || len(*calls) != 2 {
		t.Errorf("err = %v, ssh calls %d", err, len(*calls))
	}
	delete(f.fail, "ssh-keygen -R")
	f.fail["ssh -G"] = "bad config"
	err = h.run("compute", "instance", "ssh", "lua-work", "--forget-host-key")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "cannot look for the host keys of instance lua-work in known_hosts: ssh -G -- compute."+id+": bad config") || len(*calls) != 2 {
		t.Errorf("err = %v, ssh calls %d", err, len(*calls))
	}
}
