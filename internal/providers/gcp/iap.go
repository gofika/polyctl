package gcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/coder/websocket"
	"golang.org/x/oauth2"

	"github.com/gofika/polyctl/internal/httpx"
	"github.com/gofika/polyctl/internal/platform"
)

// IAP TCP forwarding carries one TCP connection to a port of an instance
// over a WebSocket to tunnel.cloudproxy.app, in the frames of the relay
// subprotocol that `gcloud compute start-iap-tunnel` speaks. A frame is a
// big-endian uint16 tag and its body:
//
//   - CONNECT_SUCCESS_SID: a uint32 length and the session id, first;
//   - RECONNECT_SUCCESS_ACK: a uint64, after a reconnect (not made here);
//   - DATA: a uint32 length and at most 16 KiB of the stream;
//   - ACK: a uint64, the bytes of DATA received so far.
//
// A tunnel that drops is not reconnected: the connection ends with it.
var (
	// iapURL is the endpoint of the tunnels; tests replace it.
	iapURL = "wss://tunnel.cloudproxy.app/v4/connect"
	// iapHTTPClient makes the WebSocket handshake; nil is
	// http.DefaultClient. Tests replace it.
	iapHTTPClient *http.Client
)

const (
	iapOrigin              = "bot:iap-tunneler"
	iapSubprotocol         = "relay.tunnel.cloudproxy.app"
	iapConnectSuccessSID   = 0x0001
	iapReconnectSuccessAck = 0x0002
	iapData                = 0x0004
	iapAck                 = 0x0007
	iapMaxData             = 16384
	// iapSourceRange is where IAP connects to instances from: a firewall
	// rule must let it reach the port.
	iapSourceRange = "35.235.240.0/20"
	// The close codes of a tunnel IAP cannot open: the port does not
	// answer, and the account may not use IAP on the instance.
	iapCloseBackend      = 4003
	iapCloseUnauthorized = 4033
)

// iapTarget is the port of an instance a tunnel reaches.
type iapTarget struct {
	Project, Zone, Instance, Interface string
	Port                               int
}

func (t iapTarget) String() string {
	return fmt.Sprintf("port %d of instance %s", t.Port, t.Instance)
}

// iapTunnel is an open tunnel.
type iapTunnel struct {
	ws     *websocket.Conn
	target iapTarget
	// first holds the frames that came with the session id.
	first []byte
	// recv counts the bytes of DATA received, acked those acknowledged.
	recv, acked uint64
}

// dialIAP opens a tunnel to the port of the instance, with an access token
// of ts. It returns once IAP has connected to the port.
func dialIAP(ctx context.Context, ts oauth2.TokenSource, t iapTarget) (*iapTunnel, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: the account has no access token for IAP", platform.ErrUnauthorized)
	}
	tok, err := ts.Token()
	if err != nil {
		return nil, mapErr(err)
	}
	q := url.Values{}
	q.Set("project", t.Project)
	q.Set("zone", t.Zone)
	q.Set("instance", t.Instance)
	q.Set("interface", t.Interface)
	q.Set("port", strconv.Itoa(t.Port))
	h := http.Header{}
	h.Set("Authorization", tok.Type()+" "+tok.AccessToken)
	h.Set("Origin", iapOrigin)
	if httpx.UserAgent != "" {
		h.Set("User-Agent", httpx.UserAgent)
	}
	ws, resp, err := websocket.Dial(ctx, iapURL+"?"+q.Encode(), &websocket.DialOptions{
		HTTPClient: iapHTTPClient, HTTPHeader: h, Subprotocols: []string{iapSubprotocol},
	})
	if err != nil {
		return nil, t.dialErr(err, resp)
	}
	ws.SetReadLimit(1 << 20)
	_, msg, err := ws.Read(ctx)
	if err != nil {
		_ = ws.CloseNow()
		return nil, t.closeErr(err)
	}
	tag, rest, ok := iapTag(msg)
	if ok && tag == iapConnectSuccessSID {
		_, rest, ok = iapBytes(rest)
	} else {
		ok = false
	}
	if !ok {
		_ = ws.Close(websocket.StatusProtocolError, "expected CONNECT_SUCCESS_SID")
		return nil, fmt.Errorf("IAP tunnel to %s: the first frame is not a session id", t)
	}
	return &iapTunnel{ws: ws, target: t, first: rest}, nil
}

// dialErr is the error of a handshake IAP refused.
func (t iapTarget) dialErr(err error, resp *http.Response) error {
	if resp != nil {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return fmt.Errorf("%w: IAP refused the access token (HTTP 401): %v", platform.ErrUnauthorized, err)
		case http.StatusForbidden:
			return fmt.Errorf("%w: IAP refused the tunnel to %s (HTTP 403): the account needs iap.tunnelInstances.accessViaIAP (roles/iap.tunnelResourceAccessor)", platform.ErrForbidden, t)
		}
		return fmt.Errorf("IAP tunnel to %s: HTTP %d: %v", t, resp.StatusCode, err)
	}
	return fmt.Errorf("IAP tunnel to %s: %w", t, err)
}

// closeErr is the error of a tunnel IAP closed.
func (t iapTarget) closeErr(err error) error {
	var ce websocket.CloseError
	if !errors.As(err, &ce) {
		return fmt.Errorf("IAP tunnel to %s: %w", t, err)
	}
	msg := fmt.Sprintf("IAP closed the tunnel to %s (%d", t, ce.Code)
	if ce.Reason != "" {
		msg += ": " + ce.Reason
	}
	msg += ")"
	switch ce.Code {
	case iapCloseBackend:
		return fmt.Errorf("%s: nothing accepts connections on port %d of the instance, or no firewall rule lets IAP (%s) reach it", msg, t.Port, iapSourceRange)
	case iapCloseUnauthorized:
		return fmt.Errorf("%w: %s: the account needs iap.tunnelInstances.accessViaIAP (roles/iap.tunnelResourceAccessor)", platform.ErrForbidden, msg)
	}
	return errors.New(msg)
}

// serve carries the bytes between the local side (r and w: the stdin and
// stdout of iap-stdio, which ssh runs) and the instance until one side
// ends. An end of either side is not an error; a tunnel that fails is, and
// so is one that IAP closes with a code. It does not wait for a read of r
// that is still blocked once the tunnel is closed: the process ends.
func (tn *iapTunnel) serve(ctx context.Context, r io.Reader, w io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sent := make(chan error, 1)
	go func() {
		err := tn.send(ctx, r)
		// The error is in sent before the tunnel closes, which ends
		// receive: serve finds it there.
		sent <- err
		if err != nil {
			_ = tn.ws.CloseNow()
		}
	}()
	err := tn.receive(ctx, w)
	_ = tn.ws.CloseNow()
	if err == nil {
		select {
		case err = <-sent:
		default:
		}
	}
	return err
}

// send sends what r reads as DATA frames. The end of r closes the tunnel;
// a write that fails is an error, unless the tunnel was closed already.
func (tn *iapTunnel) send(ctx context.Context, r io.Reader) error {
	buf := make([]byte, iapMaxData)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if werr := tn.ws.Write(ctx, websocket.MessageBinary, iapDataFrame(buf[:n])); werr != nil {
				if ctx.Err() != nil || errors.Is(werr, net.ErrClosed) {
					return nil
				}
				return fmt.Errorf("IAP tunnel to %s: %w", tn.target, werr)
			}
		}
		if err != nil {
			_ = tn.ws.Close(websocket.StatusNormalClosure, "")
			return nil
		}
	}
}

// receive writes the DATA frames of the tunnel to w, and acknowledges
// them, until the tunnel closes.
func (tn *iapTunnel) receive(ctx context.Context, w io.Writer) error {
	msg := tn.first
	tn.first = nil
	for {
		for len(msg) > 0 {
			tag, rest, ok := iapTag(msg)
			if !ok {
				return tn.protocolErr("a frame without a tag")
			}
			switch tag {
			case iapData:
				data, more, ok := iapBytes(rest)
				if !ok {
					return tn.protocolErr("a DATA frame shorter than its length")
				}
				if _, err := w.Write(data); err != nil {
					return nil // the local side went away
				}
				tn.recv += uint64(len(data))
				msg = more
			case iapAck, iapReconnectSuccessAck:
				if len(rest) < 8 {
					return tn.protocolErr("a short ACK frame")
				}
				msg = rest[8:]
			default:
				// A frame this client does not know: its length is unknown,
				// so the rest of the message is left out.
				msg = nil
			}
		}
		if tn.recv > tn.acked {
			if err := tn.ws.Write(ctx, websocket.MessageBinary, iapAckFrame(tn.recv)); err != nil {
				return tn.readEnd(ctx, err)
			}
			tn.acked = tn.recv
		}
		var err error
		if _, msg, err = tn.ws.Read(ctx); err != nil {
			return tn.readEnd(ctx, err)
		}
	}
}

// readEnd is how a read or write of the tunnel ended: nil for a normal
// close or a cancelled run, else the error.
func (tn *iapTunnel) readEnd(ctx context.Context, err error) error {
	if ctx.Err() != nil || websocket.CloseStatus(err) == websocket.StatusNormalClosure || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return tn.target.closeErr(err)
}

func (tn *iapTunnel) protocolErr(what string) error {
	_ = tn.ws.Close(websocket.StatusProtocolError, what)
	return fmt.Errorf("IAP tunnel to %s: %s", tn.target, what)
}

// iapTag splits the tag off a frame.
func iapTag(b []byte) (uint16, []byte, bool) {
	if len(b) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(b), b[2:], true
}

// iapBytes splits a uint32 length and that many bytes off b.
func iapBytes(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func iapDataFrame(data []byte) []byte {
	f := make([]byte, 6, 6+len(data))
	binary.BigEndian.PutUint16(f, iapData)
	binary.BigEndian.PutUint32(f[2:], uint32(len(data)))
	return append(f, data...)
}

func iapAckFrame(n uint64) []byte {
	f := make([]byte, 10)
	binary.BigEndian.PutUint16(f, iapAck)
	binary.BigEndian.PutUint64(f[2:], n)
	return f
}
