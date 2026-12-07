package aws

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/platform"
)

// fakeSignin is AWS Sign-In: the token endpoint of the authorization code
// and refresh grants, each request checked for its DPoP proof.
type fakeSignin struct {
	t   *testing.T
	srv *httptest.Server

	mu sync.Mutex
	// code is the authorization code the browser hands back; challenge the
	// PKCE challenge of the authorization request.
	code, challenge, redirect string
	homeRegion                string
	refresh                   string // the refresh token that is valid now
	jwk                       string // x.y of the key the login bound
	refreshErr                string // the error code a refresh gets
	tokenCalls                int
	issued                    int
}

func newFakeSignin(t *testing.T) *fakeSignin {
	f := &fakeSignin{t: t, code: "authcode-1"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	old := signinBaseURL
	signinBaseURL = func(context.Context, string) (string, error) { return f.srv.URL, nil }
	t.Cleanup(func() { signinBaseURL = old })
	return f
}

func (f *fakeSignin) fail(w http.ResponseWriter, status int, typ, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Amzn-Errortype", typ)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": "refused: " + code})
}

func (f *fakeSignin) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/v1/token" {
		http.NotFound(w, r)
		return
	}
	f.tokenCalls++
	jwk, err := checkDPoP(r.Header.Get("DPoP"), f.srv.URL+"/v1/token")
	if err != nil {
		f.t.Errorf("DPoP proof: %v", err)
		f.fail(w, 400, "ValidationException", "INVALID_REQUEST")
		return
	}
	if r.Header.Get("Authorization") != "" {
		f.t.Errorf("the token request is signed: %q", r.Header.Get("Authorization"))
	}
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.t.Errorf("token body: %v", err)
	}
	switch body["grantType"] {
	case "authorization_code":
		sum := sha256.Sum256([]byte(body["codeVerifier"]))
		switch {
		case body["code"] != f.code:
			f.fail(w, 400, "AccessDeniedException", "AUTHCODE_EXPIRED")
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge:
			f.t.Errorf("the code verifier does not match the challenge")
		case body["redirectUri"] != f.redirect:
			f.t.Errorf("redirectUri %q, want %q", body["redirectUri"], f.redirect)
		case body["clientId"] == "":
			f.t.Errorf("no clientId")
		}
		f.jwk = jwk
	case "refresh_token":
		if jwk != f.jwk {
			f.t.Errorf("the refresh is proven with another key than the login")
		}
		if f.refreshErr != "" {
			f.fail(w, 400, "AccessDeniedException", f.refreshErr)
			return
		}
		if body["refreshToken"] != f.refresh {
			f.fail(w, 400, "AccessDeniedException", "TOKEN_EXPIRED")
			return
		}
	default:
		f.t.Errorf("grant %q", body["grantType"])
	}
	f.issued++
	f.refresh = fmt.Sprintf("refresh-%d", f.issued)
	claims := map[string]string{"sub": "arn:aws:iam::111122223333:root"}
	if f.homeRegion != "" {
		claims["aws_home_region"] = f.homeRegion
	}
	payload, _ := json.Marshal(claims)
	idToken := "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accessToken": map[string]string{
			"accessKeyId": fmt.Sprintf("ASIA%d", f.issued), "secretAccessKey": "secret", "sessionToken": "session",
		},
		"expiresIn": 900, "refreshToken": f.refresh, "tokenType": "aws_sigv4", "idToken": idToken,
	})
}

// checkDPoP verifies a DPoP proof (RFC 9449) and returns its key as x.y.
func checkDPoP(proof, htu string) (string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}
	var header struct {
		Typ, Alg string
		JWK      struct{ Kty, Crv, X, Y string }
	}
	var payload struct {
		Htm, Htu, Jti string
		Iat           int64
	}
	for i, v := range []any{&header, &payload} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return "", err
		}
	}
	if header.Typ != "dpop+jwt" || header.Alg != "ES256" || header.JWK.Kty != "EC" || header.JWK.Crv != "P-256" {
		return "", fmt.Errorf("header %+v", header)
	}
	if payload.Htm != "POST" || payload.Htu != htu || payload.Jti == "" || time.Since(time.Unix(payload.Iat, 0)) > time.Minute {
		return "", fmt.Errorf("payload %+v", payload)
	}
	x, err1 := base64.RawURLEncoding.DecodeString(header.JWK.X)
	y, err2 := base64.RawURLEncoding.DecodeString(header.JWK.Y)
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err := errors.Join(err1, err2, err3); err != nil || len(x) != 32 || len(y) != 32 || len(sig) != 64 {
		return "", fmt.Errorf("key or signature: %v", err)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", errors.New("bad signature")
	}
	return header.JWK.X + "." + header.JWK.Y, nil
}

// urlWriter is stderr of a login: it hands over the authorization URL the
// login prints.
type urlWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	urls chan string
}

func newURLWriter() *urlWriter { return &urlWriter{urls: make(chan string, 1)} }

func (w *urlWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, line := range strings.Split(string(p), "\n") {
		if line = strings.TrimSpace(line); strings.Contains(line, "/v1/authorize?") {
			select {
			case w.urls <- line:
			default:
			}
		}
	}
	return w.buf.Write(p)
}

func (w *urlWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// authorizeParams checks the authorization URL as the AWS CLI builds it
// and returns its parameters.
func (f *fakeSignin) authorizeParams(t *testing.T, raw, clientID string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme+"://"+u.Host != f.srv.URL || u.Path != "/v1/authorize" {
		t.Fatalf("authorization URL %q", raw)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != clientID || q.Get("code_challenge_method") != "SHA-256" ||
		q.Get("scope") != "openid" || q.Get("state") == "" || len(q.Get("code_challenge")) != 43 {
		t.Fatalf("authorization parameters %v", q)
	}
	f.mu.Lock()
	f.challenge, f.redirect = q.Get("code_challenge"), q.Get("redirect_uri")
	f.mu.Unlock()
	return q
}

// The browser on this machine signs in and is sent back to the loopback
// listener: the login stores the credentials, the refresh token and the
// key it is bound to.
func TestConsoleLoginSameDevice(t *testing.T) {
	f := newFakeSignin(t)
	seen := stubVerify(t)
	stderr := newURLWriter()
	in := platform.LoginInput{Interactive: true, Options: map[string]string{"method": "console"},
		Stdin: refusingReader{t}, Stdout: &bytes.Buffer{}, Stderr: stderr,
		OpenBrowser: func(raw string) error {
			q := f.authorizeParams(t, raw, consoleClientSameDevice)
			redirect := q.Get("redirect_uri")
			if !strings.HasPrefix(redirect, "http://127.0.0.1:") || !strings.HasSuffix(redirect, consoleCallbackPath) {
				t.Errorf("redirect_uri %q", redirect)
			}
			go func() {
				resp, err := http.Get(redirect + "?code=" + f.code + "&state=" + url.QueryEscape(q.Get("state")))
				if err == nil {
					resp.Body.Close()
				}
			}()
			return nil
		}}
	res, err := (&provider{}).Login(context.Background(), in)
	if err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr.String())
	}
	if seen.AccessKeyID != "ASIA1" {
		t.Errorf("verified with %q", seen.AccessKeyID)
	}
	want := map[string]string{metaMethod: methodConsole, metaRegion: defaultRegion, metaSigninRegion: defaultRegion, metaAccountID: "111122223333"}
	for k, v := range want {
		if res.Metadata[k] != v {
			t.Errorf("metadata %s = %q, want %q", k, res.Metadata[k], v)
		}
	}
	tok, ok := consoleTokenFromSecret(res.Secret)
	if !ok || tok.accessKeyID != "ASIA1" || tok.refreshToken != "refresh-1" || tok.clientID != consoleClientSameDevice || tok.expiring() {
		t.Errorf("stored token %+v (complete %v)", tok, ok)
	}
	if res.Label != "arn:aws:iam::111122223333:user/dev" {
		t.Errorf("label %q", res.Label)
	}
}

// With --no-browser on a terminal the browser may run on another device:
// the person pastes the code it shows, which carries the state.
func TestConsoleLoginCrossDevice(t *testing.T) {
	f := newFakeSignin(t)
	f.homeRegion = "ap-northeast-1"
	stubVerify(t)
	stderr := newURLWriter()
	pasted := func(state, code string) io.Reader {
		return readerFunc(func() string {
			raw := <-stderr.urls
			q := f.authorizeParams(t, raw, consoleClientCrossDevice)
			if q.Get("redirect_uri") != f.srv.URL+"/v1/sessions/confirmation" {
				t.Errorf("redirect_uri %q", q.Get("redirect_uri"))
			}
			if state == "" {
				state = q.Get("state")
			}
			return base64.StdEncoding.EncodeToString([]byte("state="+state+"&code="+code)) + "\n"
		})
	}
	login := func(stdin io.Reader) (*platform.LoginResult, error) {
		return (&provider{}).Login(context.Background(), platform.LoginInput{Interactive: true, NoBrowser: true, Options: map[string]string{"method": "console"},
			Stdin: stdin, Stdout: &bytes.Buffer{}, Stderr: stderr,
			OpenBrowser: func(string) error { t.Error("a browser was opened with --no-browser"); return nil }})
	}
	res, err := login(pasted("", f.code))
	if err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr.String())
	}
	// No region was asked for: the home region of the account wins.
	if res.Metadata[metaRegion] != "ap-northeast-1" || res.Metadata[metaSigninRegion] != defaultRegion || !strings.Contains(stderr.String(), "home region") {
		t.Errorf("metadata %v (stderr %q)", res.Metadata, stderr.String())
	}
	if tok, _ := consoleTokenFromSecret(res.Secret); tok.clientID != consoleClientCrossDevice {
		t.Errorf("client %q", tok.clientID)
	}
	// The code of another login is refused before the exchange.
	calls := f.tokenCalls
	if _, err := login(pasted("other-state", f.code)); !errors.Is(err, platform.ErrLoginCancelled) || f.tokenCalls != calls {
		t.Errorf("a code of another login: %v", err)
	}
	// An expired code is the refusal of AWS Sign-In.
	if _, err := login(pasted("", "stale")); !errors.Is(err, platform.ErrLoginCancelled) || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired code: %v", err)
	}
}

// readerFunc reads the string f returns on the first read.
type readerFunc func() string

func (f readerFunc) Read(p []byte) (int, error) { return strings.NewReader(f()).Read(p) }

// A script waits for the browser on this machine without opening one, and
// keeps the region of the account logged in again.
func TestConsoleLoginNonInteractive(t *testing.T) {
	f := newFakeSignin(t)
	f.homeRegion = "ap-northeast-1"
	stubVerify(t)
	stderr := newURLWriter()
	go func() {
		q := f.authorizeParams(t, <-stderr.urls, consoleClientSameDevice)
		resp, err := http.Get(q.Get("redirect_uri") + "?code=" + f.code + "&state=" + url.QueryEscape(q.Get("state")))
		if err == nil {
			resp.Body.Close()
		}
	}()
	res, err := (&provider{}).Login(context.Background(), platform.LoginInput{Options: map[string]string{"method": "console"},
		Existing: map[string]string{metaMethod: methodConsole, metaRegion: "eu-west-1"},
		Stdin:    refusingReader{t}, Stdout: &bytes.Buffer{}, Stderr: stderr, NoBrowser: true,
		OpenBrowser: func(string) error { t.Error("a browser was opened by a script"); return nil }})
	if err != nil {
		t.Fatalf("login: %v (stderr %q)", err, stderr.String())
	}
	if res.Metadata[metaRegion] != "eu-west-1" || res.Metadata[metaSigninRegion] != "eu-west-1" {
		t.Errorf("metadata %v", res.Metadata)
	}
}

// consoleProfile is a stored console login of f, its credentials expired
// or not.
func consoleProfile(t *testing.T, f *fakeSignin, expired bool) (platform.Profile, *[]map[string]string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.PublicKey.Bytes()
	f.jwk = base64.RawURLEncoding.EncodeToString(pub[1:33]) + "." + base64.RawURLEncoding.EncodeToString(pub[33:])
	f.refresh = "refresh-0"
	exp := time.Now().Add(time.Hour)
	if expired {
		exp = time.Now().Add(-time.Minute)
	}
	tok := consoleToken{accessKeyID: "ASIA0", secretAccessKey: "s", sessionToken: "t", expires: exp, refreshToken: "refresh-0", clientID: consoleClientSameDevice, key: key}
	sec, err := tok.secret()
	if err != nil {
		t.Fatal(err)
	}
	var saved []map[string]string
	return platform.Profile{Name: "acme", Platform: platform.AWS,
		Metadata:     map[string]string{metaMethod: methodConsole, metaRegion: "eu-west-1", metaSigninRegion: "us-east-1", metaAccountID: "111122223333"},
		Secret:       sec,
		UpdateSecret: func(s map[string]string) error { saved = append(saved, s); return nil }}, &saved
}

// Stored credentials that last are used as they are; expired ones are
// renewed with the refresh token, proven with the key of the login, and
// the rotated refresh token is stored.
func TestConsoleCredentialsRenew(t *testing.T) {
	ctx := context.Background()
	f := newFakeSignin(t)
	prof, saved := consoleProfile(t, f, false)
	creds, err := consoleCredentials(ctx, prof)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := creds.Retrieve(ctx); c.AccessKeyID != "ASIA0" || f.tokenCalls != 0 {
		t.Errorf("fresh credentials: %q after %d token calls", c.AccessKeyID, f.tokenCalls)
	}

	prof, saved = consoleProfile(t, f, true)
	creds, err = consoleCredentials(ctx, prof)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := creds.Retrieve(ctx)
	if c.AccessKeyID != "ASIA1" || len(*saved) != 1 || (*saved)[0][secretRefreshToken] != "refresh-1" || (*saved)[0][secretDPoPKey] != prof.Secret[secretDPoPKey] {
		t.Errorf("renewed credentials %q, saved %v", c.AccessKeyID, *saved)
	}
	// The next run loads what was stored.
	prof.Secret = (*saved)[0]
	if p, err := (&provider{}).Open(ctx, prof); err != nil || p.(*client).account != "111122223333" {
		t.Errorf("open: %v", err)
	}
}

// A refresh token AWS Sign-In no longer takes ends the login: the error
// says to log in again (exit code 3).
func TestConsoleCredentialsExpired(t *testing.T) {
	f := newFakeSignin(t)
	for code, want := range map[string]string{"TOKEN_EXPIRED": "has expired", "USER_CREDENTIALS_CHANGED": "password", "invalid_grant": "invalid_grant"} {
		prof, saved := consoleProfile(t, f, true)
		f.refreshErr = code
		_, err := consoleCredentials(context.Background(), prof)
		if !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "polyctl auth login aws --profile acme") || len(*saved) != 0 {
			t.Errorf("%s: %v", code, err)
		}
	}
}

// The refresh starts from the secret as stored now: another process that
// renewed it already is taken over, and no refresh token is spent twice.
func TestConsoleCredentialsTakeOverRenewed(t *testing.T) {
	f := newFakeSignin(t)
	prof, _ := consoleProfile(t, f, true)
	renewed := make(map[string]string, len(prof.Secret))
	for k, v := range prof.Secret {
		renewed[k] = v
	}
	renewed[secretAccessKeyID] = "ASIAOTHER"
	renewed[secretExpiresAt] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	prof.RefreshSecret = func(fn func(map[string]string) (map[string]string, error)) error {
		next, err := fn(renewed)
		if next != nil {
			t.Errorf("stored %v over a renewed secret", next)
		}
		return err
	}
	creds, err := consoleCredentials(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := creds.Retrieve(context.Background()); c.AccessKeyID != "ASIAOTHER" || f.tokenCalls != 0 {
		t.Errorf("credentials %q after %d token calls", c.AccessKeyID, f.tokenCalls)
	}
}

func TestParseVerificationCode(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("state=s-1&code=c%2B1"))
	if code, state, err := parseVerificationCode("  " + enc + "\n"); err != nil || code != "c+1" || state != "s-1" {
		t.Errorf("= %q %q %v", code, state, err)
	}
	for _, bad := range []string{"%%%", base64.StdEncoding.EncodeToString([]byte("code=only"))} {
		if _, _, err := parseVerificationCode(bad); !errors.Is(err, platform.ErrLoginCancelled) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The DPoP proof verifies with the key it names, for the URL it is made for.
func TestDPoPProof(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	proof, err := dpopProof(key, "https://us-east-1.signin.aws.amazon.com/v1/token", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkDPoP(proof, "https://us-east-1.signin.aws.amazon.com/v1/token"); err != nil {
		t.Error(err)
	}
}
