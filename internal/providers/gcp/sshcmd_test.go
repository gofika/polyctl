package gcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

const fakeBanner = "SSH-2.0-fake\r\n"

// fakeIAP is the TCP forwarding of IAP in front of a fake sshd, which
// writes a banner and then echoes what it reads. It answers the DATA of
// the client with ACKs, sends ACKs of its own, and closes a tunnel with
// closeCode when that is set. With bundle, the banner comes in the message
// of the session id.
type fakeIAP struct {
	srv     *httptest.Server
	backend net.Listener

	mu          sync.Mutex
	closeCode   websocket.StatusCode
	closeReason string
	bundle      bool
	// hangup ends the connection of the instance after its banner.
	hangup      bool
	queries     []url.Values
	headers     []http.Header
	subprotos   []string
	maxData     int    // the largest DATA payload of the client
	clientAcked uint64 // the last ACK of the client
	problems    []string
}

func newFakeIAP(t *testing.T) *fakeIAP {
	t.Helper()
	f := &fakeIAP{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.backend = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write([]byte(fakeBanner))
				f.mu.Lock()
				hangup := f.hangup
				f.mu.Unlock()
				if !hangup {
					_, _ = io.Copy(conn, conn)
				}
			}()
		}
	}()
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	oldURL, oldClient := iapURL, iapHTTPClient
	iapURL, iapHTTPClient = "ws"+strings.TrimPrefix(f.srv.URL, "http")+"/v4/connect", f.srv.Client()
	t.Cleanup(func() {
		iapURL, iapHTTPClient = oldURL, oldClient
		f.srv.Close()
		_ = ln.Close()
	})
	return f
}

func (f *fakeIAP) problem(s string) {
	f.mu.Lock()
	f.problems = append(f.problems, s)
	f.mu.Unlock()
}

func (f *fakeIAP) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.queries = append(f.queries, r.URL.Query())
	f.headers = append(f.headers, r.Header.Clone())
	code, reason, bundle := f.closeCode, f.closeReason, f.bundle
	f.mu.Unlock()
	// The Origin of a tunnel client, bot:iap-tunneler, is no URL: the
	// fake leaves the origin check of the WebSocket out.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{iapSubprotocol}, InsecureSkipVerify: true})
	if err != nil {
		f.problem("accept: " + err.Error())
		return
	}
	defer ws.CloseNow()
	f.mu.Lock()
	f.subprotos = append(f.subprotos, ws.Subprotocol())
	f.mu.Unlock()
	if code != 0 {
		_ = ws.Close(code, reason)
		return
	}
	ctx := r.Context()
	backend, err := net.Dial("tcp", f.backend.Addr().String())
	if err != nil {
		_ = ws.Close(iapCloseBackend, "failed to connect to backend")
		return
	}
	defer backend.Close()
	sid := []byte("sid-1")
	hello := make([]byte, 6+len(sid))
	binary.BigEndian.PutUint16(hello, iapConnectSuccessSID)
	binary.BigEndian.PutUint32(hello[2:], uint32(len(sid)))
	copy(hello[6:], sid)
	if bundle {
		banner := make([]byte, len(fakeBanner))
		if _, err := io.ReadFull(backend, banner); err != nil {
			f.problem("banner: " + err.Error())
			return
		}
		hello = append(hello, iapDataFrame(banner)...)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, hello); err != nil {
		return
	}
	go func() {
		buf := make([]byte, iapMaxData)
		var sent uint64
		for {
			n, err := backend.Read(buf)
			if n > 0 {
				// An ACK of what the client sent travels with the data now
				// and then, as a frame of its own.
				if err := ws.Write(ctx, websocket.MessageBinary, iapDataFrame(buf[:n])); err != nil {
					return
				}
				sent += uint64(n)
			}
			if err != nil {
				_ = ws.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}()
	var recv uint64
	for {
		_, msg, err := ws.Read(ctx)
		if err != nil {
			return
		}
		tag, rest, ok := iapTag(msg)
		switch {
		case !ok:
			f.problem("a message without a tag")
		case tag == iapData:
			data, more, ok := iapBytes(rest)
			if !ok || len(more) != 0 {
				f.problem("a bad DATA frame")
				return
			}
			f.mu.Lock()
			f.maxData = max(f.maxData, len(data))
			f.mu.Unlock()
			if _, err := backend.Write(data); err != nil {
				return
			}
			recv += uint64(len(data))
			if err := ws.Write(ctx, websocket.MessageBinary, iapAckFrame(recv)); err != nil {
				return
			}
		case tag == iapAck && len(rest) == 8:
			f.mu.Lock()
			f.clientAcked = binary.BigEndian.Uint64(rest)
			f.mu.Unlock()
		default:
			f.problem("an unexpected frame " + strconv.Itoa(int(tag)))
		}
	}
}

// sshCall is what the fake ssh was run with.
type sshCall struct {
	args, env []string
	// echoed says the payload came back through the tunnel.
	echoed bool
	err    string
}

// fakeSSH replaces runSSH: it records the arguments and, for a
// ProxyCommand, does what ssh does with one, in this process: it runs
// iap-stdio with the environment ssh was given, and through its stdin and
// stdout reads the banner and sends payload to the instance and back. It
// exits with code, or 255 when the proxy ends before the banner, like ssh.
func fakeSSH(t *testing.T, h *gcpHarness, payload []byte, code int) *[]sshCall {
	t.Helper()
	var calls []sshCall
	old := runSSH
	runSSH = func(ctx context.Context, rt *app.Runtime, args, env []string) (int, error) {
		c := sshCall{args: args, env: env}
		defer func() { calls = append(calls, c) }()
		i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "ProxyCommand=") })
		if i < 0 {
			return code, nil
		}
		proxyIn, proxyOut, done := runProxy(t, h, strings.TrimPrefix(args[i], "ProxyCommand="), env)
		defer func() { _ = proxyIn.Close(); <-done }()
		r := bufio.NewReader(proxyOut)
		banner, err := r.ReadString('\n')
		if err != nil || banner != fakeBanner {
			c.err = "banner " + strconv.Quote(banner)
			return 255, nil
		}
		go func() { _, _ = proxyIn.Write(payload) }()
		back := make([]byte, len(payload))
		if _, err := io.ReadFull(r, back); err != nil {
			c.err = "echo: " + err.Error()
			return 255, nil
		}
		c.echoed = bytes.Equal(back, payload)
		return code, nil
	}
	t.Cleanup(func() { runSSH = old })
	return &calls
}

// proxyWords are the words of the ProxyCommand of lua-work.
func proxyWords(t *testing.T, port string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return []string{exe, "gcp", "compute", "instance", "iap-stdio", "lua-work", "--zone", "us-central1-a", "--port", port, "--project", "proj", "--profile", "lab"}
}

// runProxy runs the ProxyCommand line as ssh would, with env, in this
// process: the line must be that of proxyWords. It returns the stdin and
// stdout of the proxy, and its end.
func runProxy(t *testing.T, h *gcpHarness, line string, env []string) (io.WriteCloser, io.Reader, chan error) {
	t.Helper()
	words := proxyWords(t, "22")
	if want := proxyCommand(runtime.GOOS, words); line != want {
		t.Errorf("ProxyCommand = %s, want %s", line, want)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	prt := app.New(app.Flags{ConfigDir: h.dir, Profile: "lab", Output: "json"}, inR, outW, h.stderr)
	done := make(chan error, 1)
	restore := setEnv(env)
	if err := prt.Init(); err != nil {
		t.Fatal(err)
	}
	cmd := Command(prt)
	cmd.SetArgs(words[2 : len(words)-2]) // without the program, gcp and --profile
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	go func() {
		err := cmd.ExecuteContext(context.Background())
		_ = outW.Close()
		restore()
		done <- err
	}()
	return inW, outR, done
}

// setEnv sets the KEY=value pairs and returns what puts the old values back.
func setEnv(env []string) func() {
	var undo []func()
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		old, had := os.LookupEnv(k)
		_ = os.Setenv(k, v)
		undo = append(undo, func() {
			if had {
				_ = os.Setenv(k, old)
			} else {
				_ = os.Unsetenv(k)
			}
		})
	}
	return func() {
		for _, u := range undo {
			u()
		}
	}
}

// sshHarness is diskHarness with the SSH keys of ops on lua-work, and a
// home without ~/.ssh.
func sshHarness(t *testing.T) *gcpHarness {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	h := diskHarness(t, app.Flags{})
	h.setSSHKeys(t, "ops:"+testPublicKey(t, "ops@laptop"))
	return h
}

// setSSHKeys sets the ssh-keys metadata of lua-work.
func (h *gcpHarness) setSSHKeys(t *testing.T, lines ...string) {
	t.Helper()
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	in := h.gce.instances["proj/us-central1-a/lua-work"]
	if in.Metadata == nil {
		in.Metadata = &compute.Metadata{Fingerprint: "md-1"}
	}
	setMetadataItem(in.Metadata, sshKeysItem, strings.Join(lines, "\n"))
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// --iap tunnels ssh through IAP with a ProxyCommand that runs iap-stdio:
// the handshake names the instance, the bytes go both ways in frames of at
// most 16 KiB, and both sides ACK.
func TestSSHIAP(t *testing.T) {
	for _, bundle := range []bool{false, true} {
		t.Run("bundle="+strconv.FormatBool(bundle), func(t *testing.T) {
			h := sshHarness(t)
			f := newFakeIAP(t)
			f.bundle = bundle
			payload := randomBytes(t, 100_000)
			calls := fakeSSH(t, h, payload, 0)
			if err := h.run("compute", "instance", "ssh", "lua-work", "--iap", "--", "systemctl", "status", "danted"); err != nil {
				t.Fatalf("%v\n%s", err, h.stderr.String())
			}
			if len(*calls) != 1 {
				t.Fatalf("ssh calls = %+v", *calls)
			}
			c := (*calls)[0]
			id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
			want := []string{"-o", "HostKeyAlias=compute." + id, "-o", "ProxyCommand=" + proxyCommand(runtime.GOOS, proxyWords(t, "22")),
				"-p", "22", "--", "ops@compute." + id, "systemctl", "status", "danted"}
			if !slices.Equal(c.args, want) || !c.echoed || c.err != "" {
				t.Errorf("ssh call = %+v, want args %q", c, want)
			}
			// The proxy reads the same configuration, asks nothing, and
			// leaves its error in a file that is gone after the run.
			if len(c.env) != 3 || !strings.HasPrefix(c.env[0], envIAPStatus+"=") || c.env[1] != "POLYCTL_CONFIG_DIR="+h.dir || c.env[2] != "POLYCTL_NON_INTERACTIVE=1" {
				t.Errorf("env = %q", c.env)
			} else if _, err := os.Stat(filepath.Dir(strings.TrimPrefix(c.env[0], envIAPStatus+"="))); !os.IsNotExist(err) {
				t.Errorf("status directory left: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.queries) != 1 {
				t.Fatalf("tunnels = %v", f.queries)
			}
			q, hd := f.queries[0], f.headers[0]
			if q.Get("project") != "proj" || q.Get("zone") != "us-central1-a" || q.Get("instance") != "lua-work" || q.Get("interface") != "nic0" || q.Get("port") != "22" {
				t.Errorf("query = %v", q)
			}
			if hd.Get("Authorization") != "Bearer sa-token" || hd.Get("Origin") != iapOrigin || f.subprotos[0] != iapSubprotocol {
				t.Errorf("headers = %v, subprotocol %q", hd, f.subprotos[0])
			}
			if f.maxData == 0 || f.maxData > iapMaxData || f.clientAcked == 0 || len(f.problems) != 0 {
				t.Errorf("largest DATA %d, client ACK %d, problems %v", f.maxData, f.clientAcked, f.problems)
			}
			if !strings.Contains(h.stderr.String(), "ssh ops@lua-work through IAP (tunnel to port 22 of instance lua-work") {
				t.Errorf("stderr:\n%s", h.stderr.String())
			}
		})
	}
}

// Without --iap ssh goes to the external IP, with the flags passed on;
// an instance without one names --iap.
func TestSSHDirect(t *testing.T) {
	h := sshHarness(t)
	calls := fakeSSH(t, h, nil, 0)
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "ssh", "lua-work", "--accept-new-host-key", "--identity-file", key, "--ssh-flag=-v", "--port", "2222"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
	want := []string{"-o", "HostKeyAlias=compute." + id, "-o", "StrictHostKeyChecking=accept-new", "-i", key, "-v", "-p", "2222", "--", "ops@203.0.113.3"}
	if len(*calls) != 1 || !slices.Equal((*calls)[0].args, want) || (*calls)[0].env != nil {
		t.Errorf("ssh calls = %+v, want %q", *calls, want)
	}

	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].NetworkInterfaces[0].AccessConfigs = nil
	h.gce.mu.Unlock()
	err := h.run("compute", "instance", "ssh", "lua-work", "--zone", "us-central1-a")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "has no external IP: pass --iap") || len(*calls) != 1 {
		t.Errorf("err = %v, calls %d", err, len(*calls))
	}
}

// The user is the one of the instance's keys that a local key matches,
// else the only one; several are exit code 5 in scripts, OS Login and no
// keys need --user.
func TestSSHUser(t *testing.T) {
	mine := testPublicKey(t, "me@laptop")
	for _, tc := range []struct {
		name  string
		keys  []string
		local string
		setup func(h *gcpHarness)
		args  []string
		user  string
		class string
		want  string
	}{
		{name: "only user", keys: []string{"ops:" + testPublicKey(t, ""), "ops:" + testPublicKey(t, "")}, user: "ops"},
		{name: "local key", keys: []string{"ops:" + testPublicKey(t, ""), "deploy:" + mine}, local: mine, user: "deploy"},
		{name: "several", keys: []string{"ops:" + testPublicKey(t, ""), "deploy:" + testPublicKey(t, "")}, class: "ambiguous", want: "several users (ops, deploy): pass --user"},
		{name: "flag", keys: []string{"ops:" + testPublicKey(t, ""), "deploy:" + testPublicKey(t, "")}, args: []string{"--user", "root"}, user: "root"},
		{name: "no keys", setup: func(h *gcpHarness) { delete(h.gce.projectMeta, "proj") }, class: "usage", want: "has no SSH keys"},
		{name: "blocked project keys", keys: []string{"deploy:" + testPublicKey(t, "")}, setup: func(h *gcpHarness) {
			setMetadataItem(h.gce.instances["proj/us-central1-a/lua-work"].Metadata, blockProjectKeys, "TRUE")
		}, user: "deploy"},
		{name: "project key", setup: func(h *gcpHarness) {
			md := &compute.Metadata{}
			setMetadataItem(md, sshKeysItem, "admin:"+testPublicKey(t, ""))
			h.gce.projectMeta["proj"] = md
		}, user: "admin"},
		{name: "os login", keys: []string{"ops:" + testPublicKey(t, "")}, setup: func(h *gcpHarness) {
			setMetadataItem(h.gce.instances["proj/us-central1-a/lua-work"].Metadata, osLoginItem, "TRUE")
		}, class: "usage", want: "uses OS Login"},
		{name: "bad user", args: []string{"--user", "-oProxyCommand=x"}, class: "usage", want: "not a valid user name"},
		{name: "not a user name", keys: []string{"ops:" + testPublicKey(t, ""), "-oProxyCommand=x:" + testPublicKey(t, "")}, user: "ops"},
		{name: "expired key", keys: []string{"ops:" + testPublicKey(t, ""),
			"old:" + testPublicKey(t, `google-ssh {"userName":"old@example.com","expireOn":"2025-01-01T00:00:00+0000"}`)}, user: "ops"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := sshHarness(t)
			h.setSSHKeys(t, tc.keys...)
			if tc.local != "" {
				dir := filepath.Join(os.Getenv("HOME"), ".ssh")
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte(tc.local+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setup != nil {
				h.gce.mu.Lock()
				tc.setup(h)
				h.gce.mu.Unlock()
			}
			calls := fakeSSH(t, h, nil, 0)
			err := h.run(append([]string{"compute", "instance", "ssh", "lua-work"}, tc.args...)...)
			if tc.class != "" {
				if exitClass(err) != tc.class || !strings.Contains(err.Error(), tc.want) || len(*calls) != 0 {
					t.Errorf("err = %v (%s), calls %d", err, exitClass(err), len(*calls))
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, h.stderr.String())
			}
			if len(*calls) != 1 || !slices.Contains((*calls)[0].args, tc.user+"@203.0.113.3") {
				t.Errorf("ssh calls = %+v, want user %s", *calls, tc.user)
			}
		})
	}
}

// A tunnel IAP refuses ends ssh, and the error is the one of the tunnel:
// 4003 names the firewall, 4033 the IAM permission (exit code 3).
func TestSSHIAPRefused(t *testing.T) {
	for _, tc := range []struct {
		code         websocket.StatusCode
		reason       string
		class, wants string
	}{
		{iapCloseBackend, "failed to connect to backend", "general", "or no firewall rule lets IAP (35.235.240.0/20) reach it"},
		{iapCloseUnauthorized, "not authorized", "auth", "iap.tunnelInstances.accessViaIAP"},
		{4047, "failed to lookup instance", "general", "(4047: failed to lookup instance)"},
	} {
		t.Run(strconv.Itoa(int(tc.code)), func(t *testing.T) {
			h := sshHarness(t)
			f := newFakeIAP(t)
			f.closeCode, f.closeReason = tc.code, tc.reason
			calls := fakeSSH(t, h, nil, 0)
			err := h.run("compute", "instance", "ssh", "lua-work", "--iap")
			if exitClass(err) != tc.class || !strings.Contains(err.Error(), tc.wants) || len(*calls) != 1 || (*calls)[0].err == "" {
				t.Errorf("err = %v (%s), calls %+v", err, exitClass(err), *calls)
			}
		})
	}
}

// iap-stdio run by hand (no status file) returns its error; without
// --zone it is a usage error. A tunnel the instance ends returns, even
// though stdin is still open.
func TestIAPStdio(t *testing.T) {
	h := sshHarness(t)
	f := newFakeIAP(t)
	h.rt.Flags.Profile = "lab"
	t.Cleanup(func() { h.rt.Flags.Profile = "" })
	if err := h.run("compute", "instance", "iap-stdio", "lua-work", "--project", "proj"); exitClass(err) != "usage" {
		t.Errorf("without --zone: %v", err)
	}
	f.closeCode, f.closeReason = iapCloseUnauthorized, "not authorized"
	if err := h.run("compute", "instance", "iap-stdio", "lua-work", "--zone", "us-central1-a", "--project", "proj"); exitClass(err) != "auth" {
		t.Errorf("refused: %v", err)
	}

	f.closeCode, f.hangup = 0, true
	stdin, _ := io.Pipe() // never written nor closed
	out := &bytes.Buffer{}
	h.rt.Stdin, h.rt.Stdout = stdin, out
	t.Cleanup(func() { h.rt.Stdin, h.rt.Stdout = strings.NewReader(""), h.stdout })
	done := make(chan error, 1)
	go func() {
		done <- h.run("compute", "instance", "iap-stdio", "lua-work", "--zone", "us-central1-a", "--project", "proj")
	}()
	select {
	case err := <-done:
		if err != nil || out.String() != fakeBanner {
			t.Errorf("err = %v, stdout %q", err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("iap-stdio waits for stdin after the tunnel closed")
	}
}

// The error of a run: ssh that ran and succeeded is no error, whatever the
// tunnel says; ssh that failed reports the tunnel first.
func TestSSHResult(t *testing.T) {
	terr := &tunnelError{msg: "IAP closed the tunnel", kind: platform.ErrForbidden}
	ctx := context.Background()
	for _, tc := range []struct {
		code      int
		err, terr error
		want      string
	}{
		{0, nil, terr, ""},
		{255, nil, terr, "IAP closed the tunnel"},
		{255, nil, nil, "ssh failed (exit status 255)"},
		{3, nil, nil, "ssh exited with status 3"},
		{0, errors.New("ssh is not installed"), terr, "ssh is not installed"},
	} {
		got := sshResult(ctx, tc.code, tc.err, tc.terr)
		if (got == nil) != (tc.want == "") || got != nil && got.Error() != tc.want && !strings.HasPrefix(got.Error(), tc.want) {
			t.Errorf("sshResult(%d, %v, %v) = %v, want %q", tc.code, tc.err, tc.terr, got, tc.want)
		}
	}
	// A status file keeps the message and the exit code of the error.
	path := filepath.Join(t.TempDir(), "status")
	t.Setenv(envIAPStatus, path)
	if err := reportIAPStatus(fmt.Errorf("%w: IAP refused", platform.ErrForbidden)); err != nil {
		t.Fatal(err)
	}
	if err := readIAPStatus(path); exitClass(err) != "auth" || err.Error() != "forbidden: IAP refused" && !strings.HasSuffix(err.Error(), ": IAP refused") {
		t.Errorf("status = %v (%s)", err, exitClass(err))
	}
	if err := readIAPStatus(filepath.Join(t.TempDir(), "none")); err != nil {
		t.Errorf("no status = %v", err)
	}
}

// The ProxyCommand is a command line of the shell, or on Windows of
// CreateProcess with the program in double quotes; a % is doubled.
func TestProxyCommand(t *testing.T) {
	for _, tc := range []struct {
		goos string
		args []string
		want string
	}{
		{"linux", []string{"/usr/local/bin/polyctl", "iap-stdio", "--profile", "lab"}, "/usr/local/bin/polyctl iap-stdio --profile lab"},
		{"darwin", []string{"/Users/J Doe/bin/polyctl", "--profile", "it's 100%"}, `'/Users/J Doe/bin/polyctl' --profile 'it'\''s 100%%'`},
		{"windows", []string{`C:\Program Files\polyctl\polyctl.exe`, "iap-stdio", "--profile", "lab"}, `"C:\Program Files\polyctl\polyctl.exe" iap-stdio --profile lab`},
		{"windows", []string{`C:\bin\polyctl.exe`, "my lab", `a"b`, `dir\`, "50%"}, `"C:\bin\polyctl.exe" "my lab" "a\"b" dir\ 50%%`},
		{"windows", []string{`C:\bin\polyctl.exe`, `say \"hi\" `, ""}, `"C:\bin\polyctl.exe" "say \\\"hi\\\" " ""`},
	} {
		if got := proxyCommand(tc.goos, tc.args); got != tc.want {
			t.Errorf("proxyCommand(%s, %q) = %s, want %s", tc.goos, tc.args, got, tc.want)
		}
	}
}

// The exit status of ssh is exit code 1, with the status; a stopped
// instance and an argument without -- are refused before ssh runs, and a
// dry run only says what it would run.
func TestSSHStatus(t *testing.T) {
	h := sshHarness(t)
	fakeSSH(t, h, nil, 3)
	if err := h.run("compute", "instance", "ssh", "lua-work", "--", "false"); exitClass(err) != "general" || !strings.Contains(err.Error(), "ssh exited with status 3") {
		t.Errorf("err = %v", err)
	}
	fakeSSH(t, h, nil, 255)
	if err := h.run("compute", "instance", "ssh", "lua-work"); exitClass(err) != "general" || !strings.Contains(err.Error(), "ssh failed (exit status 255)") {
		t.Errorf("err = %v", err)
	}

	calls := fakeSSH(t, h, nil, 0)
	if err := h.run("compute", "instance", "ssh", "lua-work", "uptime"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "after --") {
		t.Errorf("err = %v", err)
	}
	if err := h.runDry("compute", "instance", "ssh", "lua-work", "--iap", "--", "uptime"); err != nil {
		t.Fatal(err)
	}
	if out := h.stderr.String(); !strings.Contains(out, "would run: ssh -o HostKeyAlias=compute.") ||
		!strings.Contains(out, "iap-stdio lua-work --zone us-central1-a --port 22 --project proj --profile lab") || !strings.Contains(out, " -p 22 -- ops@compute.") || !strings.HasSuffix(strings.TrimSpace(out), " uptime") {
		t.Errorf("stderr:\n%s", out)
	}
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Status = "TERMINATED"
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "ssh", "lua-work", "--zone", "us-central1-a"); exitClass(err) != "general" || !strings.Contains(err.Error(), "start it first") {
		t.Errorf("err = %v", err)
	}
	if len(*calls) != 0 {
		t.Errorf("ssh ran: %+v", *calls)
	}
}
