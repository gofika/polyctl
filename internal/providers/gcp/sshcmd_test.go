package gcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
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
				_, _ = io.Copy(conn, conn)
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
	args []string
	// echoed says the payload came back through the tunnel.
	echoed bool
	err    string
}

// fakeSSH replaces runSSH: it records the arguments and, for a tunnel
// (127.0.0.1), reads the banner and sends payload through it and back.
// It exits with code.
func fakeSSH(t *testing.T, payload []byte, code int) *[]sshCall {
	t.Helper()
	var calls []sshCall
	old := runSSH
	runSSH = func(ctx context.Context, rt *app.Runtime, args []string) (int, error) {
		c := sshCall{args: args}
		defer func() { calls = append(calls, c) }()
		i := slices.Index(args, "-p")
		if i < 0 || i+2 >= len(args) {
			c.err = "no -p <port> <destination>"
			return code, nil
		}
		port, dest := args[i+1], args[i+2]
		if !strings.HasSuffix(dest, "@127.0.0.1") {
			return code, nil
		}
		conn, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			c.err = err.Error()
			return 255, nil
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		banner, err := r.ReadString('\n')
		if err != nil || banner != fakeBanner {
			c.err = "banner " + strconv.Quote(banner)
			return 255, nil
		}
		go func() { _, _ = conn.Write(payload) }()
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

// --iap tunnels ssh through IAP: the handshake names the instance, the
// bytes go both ways in frames of at most 16 KiB, and both sides ACK.
func TestSSHIAP(t *testing.T) {
	for _, bundle := range []bool{false, true} {
		t.Run("bundle="+strconv.FormatBool(bundle), func(t *testing.T) {
			h := sshHarness(t)
			f := newFakeIAP(t)
			f.bundle = bundle
			payload := randomBytes(t, 100_000)
			calls := fakeSSH(t, payload, 0)
			if err := h.run("compute", "instance", "ssh", "lua-work", "--iap", "--", "systemctl", "status", "danted"); err != nil {
				t.Fatalf("%v\n%s", err, h.stderr.String())
			}
			if len(*calls) != 1 {
				t.Fatalf("ssh calls = %+v", *calls)
			}
			c := (*calls)[0]
			id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
			port := c.args[slices.Index(c.args, "-p")+1]
			want := []string{"-o", "HostKeyAlias=compute." + id, "-p", port, "ops@127.0.0.1", "systemctl", "status", "danted"}
			if !slices.Equal(c.args, want) || !c.echoed || c.err != "" {
				t.Errorf("ssh call = %+v, want args %q", c, want)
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
	calls := fakeSSH(t, nil, 0)
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "ssh", "lua-work", "--accept-new-host-key", "--identity-file", key, "--ssh-flag=-v", "--port", "2222"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	id := strconv.FormatUint(h.gce.instance("us-central1-a", "lua-work").Id, 10)
	want := []string{"-o", "HostKeyAlias=compute." + id, "-o", "StrictHostKeyChecking=accept-new", "-i", key, "-v", "-p", "2222", "ops@203.0.113.3"}
	if len(*calls) != 1 || !slices.Equal((*calls)[0].args, want) {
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
			calls := fakeSSH(t, nil, 0)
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

// A tunnel IAP refuses is an error before ssh runs: 4003 names the
// firewall, 4033 the IAM permission.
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
			calls := fakeSSH(t, nil, 0)
			err := h.run("compute", "instance", "ssh", "lua-work", "--iap")
			if exitClass(err) != tc.class || !strings.Contains(err.Error(), tc.wants) || len(*calls) != 0 {
				t.Errorf("err = %v (%s), calls %d", err, exitClass(err), len(*calls))
			}
		})
	}
}

// The exit status of ssh is exit code 1, with the status; a stopped
// instance and an argument without -- are refused before ssh runs, and a
// dry run only says what it would run.
func TestSSHStatus(t *testing.T) {
	h := sshHarness(t)
	fakeSSH(t, nil, 3)
	if err := h.run("compute", "instance", "ssh", "lua-work", "--", "false"); exitClass(err) != "general" || !strings.Contains(err.Error(), "ssh exited with status 3") {
		t.Errorf("err = %v", err)
	}
	fakeSSH(t, nil, 255)
	if err := h.run("compute", "instance", "ssh", "lua-work"); exitClass(err) != "general" || !strings.Contains(err.Error(), "ssh failed (exit status 255)") {
		t.Errorf("err = %v", err)
	}

	calls := fakeSSH(t, nil, 0)
	if err := h.run("compute", "instance", "ssh", "lua-work", "uptime"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "after --") {
		t.Errorf("err = %v", err)
	}
	h.stderr.Reset()
	if err := h.runDry("compute", "instance", "ssh", "lua-work", "--iap", "--", "uptime"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "would open an IAP tunnel to port 22 of instance lua-work") ||
		!strings.Contains(h.stderr.String(), "then run: ssh -o HostKeyAlias=compute.") || !strings.Contains(h.stderr.String(), "-p '<local port>' ops@127.0.0.1 uptime") {
		t.Errorf("stderr:\n%s", h.stderr.String())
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
