package aws

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/signin"
	signintypes "github.com/aws/aws-sdk-go-v2/service/signin/types"
	"github.com/aws/smithy-go/middleware"
	smithyrand "github.com/aws/smithy-go/rand"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/gofika/polyctl/internal/loopback"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The console login is the flow of `aws login` (AWS CLI 2.32): the person
// signs in to the AWS Management Console in a browser, and AWS Sign-In
// hands back temporary credentials and a refresh token bound to a key of
// this machine (DPoP, RFC 9449). It follows awscli/customizations/login of
// the AWS CLI: an authorization-code flow with PKCE, the code received on a
// loopback listener (same device), or pasted from the browser when the
// browser runs elsewhere (cross device, `aws login --remote`).
const (
	consoleClientSameDevice  = "arn:aws:signin:::devtools/same-device"
	consoleClientCrossDevice = "arn:aws:signin:::devtools/cross-device"
	consoleCallbackPath      = "/oauth/callback"
	// consoleWait is how long the same-device flow waits for the browser,
	// as long as the AWS CLI does.
	consoleWait = 10 * time.Minute
	// consoleExpiryWindow is how long before they expire the credentials
	// are renewed with the refresh token.
	consoleExpiryWindow = 5 * time.Minute
)

// warnf prints a note of the provider; tests replace it.
var warnf = output.Notef

// signinBaseURL is the endpoint of AWS Sign-In in a region, the base of
// the authorization URL and of the token endpoint. Tests replace it.
var signinBaseURL = func(ctx context.Context, region string) (string, error) {
	ep, err := signin.NewDefaultEndpointResolverV2().ResolveEndpoint(ctx, signin.EndpointParameters{Region: awssdk.String(region)})
	if err != nil {
		return "", fmt.Errorf("resolve the AWS Sign-In endpoint of %s: %w", region, err)
	}
	return strings.TrimRight(ep.URI.String(), "/"), nil
}

// signinClient is a client of AWS Sign-In at base. The token endpoint takes
// no AWS signature: the DPoP proof is what binds the request.
func signinClient(region, base string) *signin.Client {
	return signin.New(signin.Options{Region: region, BaseEndpoint: awssdk.String(base), Credentials: awssdk.AnonymousCredentials{}})
}

// loginConsole signs in through the AWS Management Console in a browser.
// On a terminal with --no-browser the browser may run on another device:
// the person pastes the authorization code it shows. Otherwise the code
// comes back to a listener on 127.0.0.1 of this machine.
func loginConsole(ctx context.Context, in platform.LoginInput, io *prompt.IO, region string) (*platform.LoginResult, error) {
	s, err := consoleSignIn(ctx, in, io, region)
	if err != nil {
		return nil, err
	}
	sec, err := s.tok.secret()
	if err != nil {
		return nil, err
	}
	return &platform.LoginResult{
		Secret: sec,
		Metadata: map[string]string{
			metaMethod:       methodConsole,
			metaRegion:       s.apiRegion,
			metaSigninRegion: s.signinRegion,
			metaAccountID:    s.account,
		},
		Label: identityLabel(s.id),
	}, nil
}

// consoleSignedIn is a console sign-in: its token, the identity it
// verified, the region of AWS Sign-In it was made in, the region of later
// calls and its account.
type consoleSignedIn struct {
	tok                     consoleToken
	id                      *platform.Identity
	signinRegion, apiRegion string
	account                 string
}

// config is the configuration of the temporary credentials of the
// sign-in, in the region of AWS Sign-In.
func (s consoleSignedIn) config() awssdk.Config {
	return awssdk.Config{Region: s.signinRegion,
		Credentials: credentials.NewStaticCredentialsProvider(s.tok.accessKeyID, s.tok.secretAccessKey, s.tok.sessionToken)}
}

// consoleSignIn runs the sign-in of the console login and verifies the
// credentials it hands back.
func consoleSignIn(ctx context.Context, in platform.LoginInput, io *prompt.IO, region string) (consoleSignedIn, error) {
	signinRegion := region
	base, err := signinBaseURL(ctx, signinRegion)
	if err != nil {
		return consoleSignedIn{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return consoleSignedIn{}, fmt.Errorf("generate the DPoP key: %w", err)
	}
	verifier, err := loopback.RandomToken()
	if err != nil {
		return consoleSignedIn{}, err
	}
	state, err := smithyrand.NewUUID(rand.Reader).GetUUID()
	if err != nil {
		return consoleSignedIn{}, err
	}
	crossDevice := in.Interactive && in.NoBrowser
	var code, clientID, redirect string
	if crossDevice {
		clientID, redirect = consoleClientCrossDevice, base+"/v1/sessions/confirmation"
		authURL := consoleAuthorizeURL(base, clientID, redirect, state, verifier)
		fmt.Fprintln(io.Err, "Sign in to the AWS Management Console in a browser on any device:")
		fmt.Fprintln(io.Err)
		fmt.Fprintln(io.Err, "    "+authURL)
		fmt.Fprintln(io.Err)
		pasted, err := io.RequiredSecret("Authorization code shown in the browser")
		if err != nil {
			return consoleSignedIn{}, err
		}
		got, gotState, err := parseVerificationCode(pasted)
		if err != nil {
			return consoleSignedIn{}, err
		}
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			return consoleSignedIn{}, fmt.Errorf("%w: the authorization code belongs to another login: copy the code of the URL above", platform.ErrLoginCancelled)
		}
		code = got
	} else {
		lb, err := loopback.ListenState(consoleCallbackPath, state)
		if err != nil {
			return consoleSignedIn{}, err
		}
		defer lb.Close()
		clientID, redirect = consoleClientSameDevice, lb.RedirectURL()
		authURL := consoleAuthorizeURL(base, clientID, redirect, state, verifier)
		fmt.Fprintln(io.Err, "Sign in to the AWS Management Console in the browser.")
		fmt.Fprintln(io.Err, "Open this URL in a browser on this machine:")
		fmt.Fprintln(io.Err)
		fmt.Fprintln(io.Err, "    "+authURL)
		fmt.Fprintln(io.Err)
		if in.MayOpenBrowser() {
			if err := in.OpenBrowser(authURL); err != nil {
				fmt.Fprintln(io.Err, "could not open a browser; open the URL above manually")
			}
		}
		if in.Interactive {
			fmt.Fprintln(io.Err, "If the browser runs on another machine (over SSH), log in with --no-browser instead.")
		}
		fmt.Fprintf(io.Err, "Waiting up to %s for the sign-in (Ctrl-C to cancel)...\n", consoleWait)
		code, err = lb.Wait(ctx, consoleWait)
		var denied *loopback.DeniedError
		switch {
		case err == nil:
		case errors.Is(err, loopback.ErrTimeout):
			return consoleSignedIn{}, fmt.Errorf("%w: no sign-in arrived within %s", platform.ErrLoginCancelled, consoleWait)
		case errors.As(err, &denied):
			return consoleSignedIn{}, fmt.Errorf("%w: %v", platform.ErrLoginCancelled, err)
		case ctx.Err() != nil:
			return consoleSignedIn{}, prompt.ErrAborted
		default:
			return consoleSignedIn{}, fmt.Errorf("%w: %v", platform.ErrLoginCancelled, err)
		}
		lb.Close()
	}

	tok, err := exchangeConsoleCode(ctx, signinClient(signinRegion, base), key, clientID, code, verifier, redirect)
	if err != nil {
		if ctx.Err() != nil {
			return consoleSignedIn{}, prompt.ErrAborted
		}
		return consoleSignedIn{}, err
	}
	id, err := verifyLogin(ctx, awssdk.Config{Region: signinRegion,
		Credentials: credentials.NewStaticCredentialsProvider(tok.accessKeyID, tok.secretAccessKey, tok.sessionToken)})
	if err != nil {
		return consoleSignedIn{}, err
	}

	// The region of later calls: --set region, else the one of the account
	// logged in again, else the home region of the account when AWS names
	// one (regional services are denied outside it), else the default.
	apiRegion := region
	_, regionSet := in.Options[metaRegion]
	if !regionSet && in.Existing[metaRegion] == "" && tok.homeRegion != "" && tok.homeRegion != region {
		apiRegion = tok.homeRegion
		fmt.Fprintf(io.Err, "using region %s, the home region of the account (pass --set region=<region> to choose another)\n", apiRegion)
	}
	account := tok.account
	if account == "" {
		account = id.Account
	}
	return consoleSignedIn{tok: tok, id: id, signinRegion: signinRegion, apiRegion: apiRegion, account: account}, nil
}

// consoleAuthorizeURL is the authorization request of the AWS CLI, its
// parameters and their order.
func consoleAuthorizeURL(base, clientID, redirect, state, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	q := []string{
		"response_type=code",
		"client_id=" + url.QueryEscape(clientID),
		"state=" + url.QueryEscape(state),
		"code_challenge_method=SHA-256",
		"scope=openid",
		"redirect_uri=" + url.QueryEscape(redirect),
		"code_challenge=" + base64.RawURLEncoding.EncodeToString(sum[:]),
	}
	return base + "/v1/authorize?" + strings.Join(q, "&")
}

// parseVerificationCode reads the code the browser shows in the
// cross-device flow: base64 of "state=<state>&code=<code>".
func parseVerificationCode(pasted string) (code, state string, err error) {
	pasted = strings.TrimSpace(pasted)
	var raw []byte
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err = enc.DecodeString(pasted); err == nil {
			break
		}
	}
	if err != nil {
		return "", "", fmt.Errorf("%w: the authorization code is not the one the browser shows (it does not decode)", platform.ErrLoginCancelled)
	}
	q, err := url.ParseQuery(string(raw))
	if err != nil || q.Get("code") == "" || q.Get("state") == "" {
		return "", "", fmt.Errorf("%w: the authorization code is not the one the browser shows (no code and state in it)", platform.ErrLoginCancelled)
	}
	return q.Get("code"), q.Get("state"), nil
}

// consoleToken is what AWS Sign-In hands out: temporary credentials, the
// refresh token and the key the refresh token is bound to.
type consoleToken struct {
	accessKeyID, secretAccessKey, sessionToken string
	expires                                    time.Time
	refreshToken, clientID                     string
	key                                        *ecdsa.PrivateKey
	// From the identity token, at a login only.
	account, homeRegion string
}

// Secret keys of the console login, beside the access key of the
// credentials (secretAccessKeyID, secretSecretAccessKey, secretSessionToken).
const (
	secretExpiresAt    = "expires_at"
	secretRefreshToken = "refresh_token"
	secretClientID     = "client_id"
	secretDPoPKey      = "dpop_key"
)

func (t consoleToken) secret() (map[string]string, error) {
	der, err := x509.MarshalECPrivateKey(t.key)
	if err != nil {
		return nil, fmt.Errorf("store the DPoP key: %w", err)
	}
	return map[string]string{
		secretAccessKeyID:     t.accessKeyID,
		secretSecretAccessKey: t.secretAccessKey,
		secretSessionToken:    t.sessionToken,
		secretExpiresAt:       t.expires.UTC().Format(time.RFC3339),
		secretRefreshToken:    t.refreshToken,
		secretClientID:        t.clientID,
		secretDPoPKey:         string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
	}, nil
}

// consoleTokenFromSecret reads a stored console login. ok is false when a
// part is missing.
func consoleTokenFromSecret(s map[string]string) (t consoleToken, ok bool) {
	t = consoleToken{accessKeyID: s[secretAccessKeyID], secretAccessKey: s[secretSecretAccessKey], sessionToken: s[secretSessionToken],
		refreshToken: s[secretRefreshToken], clientID: s[secretClientID]}
	t.expires, _ = time.Parse(time.RFC3339, s[secretExpiresAt])
	if block, _ := pem.Decode([]byte(s[secretDPoPKey])); block != nil {
		t.key, _ = x509.ParseECPrivateKey(block.Bytes)
	}
	ok = t.refreshToken != "" && t.clientID != "" && t.key != nil
	return t, ok
}

// expiring reports whether the credentials are missing or expire within
// the window.
func (t consoleToken) expiring() bool {
	return t.accessKeyID == "" || t.secretAccessKey == "" || t.expires.IsZero() || !time.Now().Add(consoleExpiryWindow).Before(t.expires)
}

func (t consoleToken) credentials() awssdk.Credentials {
	return awssdk.Credentials{AccessKeyID: t.accessKeyID, SecretAccessKey: t.secretAccessKey, SessionToken: t.sessionToken,
		CanExpire: true, Expires: t.expires, Source: "polyctl console login"}
}

// signinTokenAPI is the token call of AWS Sign-In; tests replace the client.
type signinTokenAPI interface {
	CreateOAuth2Token(ctx context.Context, in *signin.CreateOAuth2TokenInput, opts ...func(*signin.Options)) (*signin.CreateOAuth2TokenOutput, error)
}

// exchangeConsoleCode trades the authorization code for the first token.
func exchangeConsoleCode(ctx context.Context, c signinTokenAPI, key *ecdsa.PrivateKey, clientID, code, verifier, redirect string) (consoleToken, error) {
	out, err := c.CreateOAuth2Token(ctx, &signin.CreateOAuth2TokenInput{TokenInput: &signintypes.CreateOAuth2TokenRequestBody{
		ClientId:     awssdk.String(clientID),
		GrantType:    awssdk.String("authorization_code"),
		Code:         awssdk.String(code),
		CodeVerifier: awssdk.String(verifier),
		RedirectUri:  awssdk.String(redirect),
	}}, withDPoP(key))
	if err != nil {
		var denied *signintypes.AccessDeniedException
		if errors.As(err, &denied) {
			switch denied.Error_ {
			case signintypes.OAuth2ErrorCodeAuthcodeExpired:
				return consoleToken{}, fmt.Errorf("%w: the authorization code expired before polyctl received it; log in again", platform.ErrLoginCancelled)
			case signintypes.OAuth2ErrorCodeInsufficientPermissions:
				return consoleToken{}, fmt.Errorf("%w: the console identity may not log in to developer tools: it needs the signin:AuthorizeOAuth2Access and signin:CreateOAuth2Token permissions (the SignInLocalDevelopmentAccess managed policy)", platform.ErrUnauthorized)
			}
		}
		return consoleToken{}, fmt.Errorf("exchange the authorization code: %w", mapErr(err))
	}
	t := consoleToken{clientID: clientID, key: key}
	if err := t.update(out); err != nil {
		return consoleToken{}, err
	}
	claims, err := idTokenClaims(awssdk.ToString(out.TokenOutput.IdToken))
	if err != nil {
		return consoleToken{}, err
	}
	if a, err := arn.Parse(claims.Sub); err == nil {
		t.account = a.AccountID
	}
	t.homeRegion = claims.HomeRegion
	return t, nil
}

// update takes the credentials and the refresh token of a token response.
func (t *consoleToken) update(out *signin.CreateOAuth2TokenOutput) error {
	if out == nil || out.TokenOutput == nil || out.TokenOutput.AccessToken == nil || out.TokenOutput.ExpiresIn == nil {
		return errors.New("AWS Sign-In returned no credentials")
	}
	o := out.TokenOutput
	t.accessKeyID = awssdk.ToString(o.AccessToken.AccessKeyId)
	t.secretAccessKey = awssdk.ToString(o.AccessToken.SecretAccessKey)
	t.sessionToken = awssdk.ToString(o.AccessToken.SessionToken)
	t.expires = time.Now().Add(time.Duration(*o.ExpiresIn) * time.Second)
	if rt := awssdk.ToString(o.RefreshToken); rt != "" {
		t.refreshToken = rt
	}
	if t.accessKeyID == "" || t.secretAccessKey == "" || t.sessionToken == "" || t.refreshToken == "" {
		return errors.New("AWS Sign-In returned incomplete credentials")
	}
	return nil
}

type idClaims struct {
	Sub        string `json:"sub"`
	HomeRegion string `json:"aws_home_region"`
}

// idTokenClaims reads the payload of the identity token. It is not
// verified: it came over TLS from AWS Sign-In in answer to this login, and
// only names the session.
func idTokenClaims(tok string) (idClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return idClaims{}, errors.New("AWS Sign-In returned no identity token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return idClaims{}, fmt.Errorf("read the identity token: %w", err)
	}
	var c idClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return idClaims{}, fmt.Errorf("read the identity token: %w", err)
	}
	if c.Sub == "" {
		return idClaims{}, errors.New("the identity token of AWS Sign-In names no session")
	}
	return c, nil
}

// withDPoP adds the DPoP proof of key to the token request, signed over the
// URL the request goes to.
func withDPoP(key *ecdsa.PrivateKey) func(*signin.Options) {
	return signin.WithAPIOptions(func(stack *middleware.Stack) error {
		return stack.Finalize.Add(dpopSigner{key}, middleware.After)
	})
}

type dpopSigner struct{ key *ecdsa.PrivateKey }

func (dpopSigner) ID() string { return "polyctlDPoP" }

func (s dpopSigner) HandleFinalize(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
	req, ok := in.Request.(*smithyhttp.Request)
	if !ok {
		return middleware.FinalizeOutput{}, middleware.Metadata{}, fmt.Errorf("unexpected transport type %T", in.Request)
	}
	proof, err := dpopProof(s.key, req.URL.String(), time.Now())
	if err != nil {
		return middleware.FinalizeOutput{}, middleware.Metadata{}, err
	}
	req.Header.Set("DPoP", proof)
	return next.HandleFinalize(ctx, in)
}

// dpopProof is the DPoP JWT of a POST to htu (RFC 9449), ES256 over P-256.
func dpopProof(key *ecdsa.PrivateKey, htu string, now time.Time) (string, error) {
	pub, err := key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil || len(pub) != 65 {
		return "", fmt.Errorf("DPoP key: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]string{"kty": "EC", "x": b64(pub[1:33]), "y": b64(pub[33:]), "crv": "P-256"},
	})
	if err != nil {
		return "", err
	}
	jti, err := smithyrand.NewUUID(rand.Reader).GetUUID()
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]any{"htm": "POST", "htu": htu, "iat": now.Unix(), "jti": jti})
	if err != nil {
		return "", err
	}
	msg := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign the DPoP proof: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return msg + "." + b64(sig), nil
}

// consoleCredentials returns the credentials of a stored console login as
// a provider that renews them with the refresh token before they expire,
// so a long wait outlives them. The renewed token is stored in step with
// other polyctl processes: the refresh token rotates. The first
// credentials are checked here, so a login that is over fails before any
// API call.
func consoleCredentials(ctx context.Context, prof platform.Profile) (awssdk.CredentialsProvider, error) {
	if _, ok := consoleTokenFromSecret(prof.Secret); !ok {
		return nil, fmt.Errorf("%w: the AWS console login is incomplete; run `polyctl auth login aws --profile %s`", platform.ErrUnauthorized, prof.Name)
	}
	region := prof.Meta(metaSigninRegion)
	if region == "" {
		region = regionOrDefault(prof.Meta(metaRegion))
	}
	s := &consoleSession{prof: prof, region: region}
	s.tok, _ = consoleTokenFromSecret(prof.Secret)
	cache := awssdk.NewCredentialsCache(awssdk.CredentialsProviderFunc(s.retrieve), func(o *awssdk.CredentialsCacheOptions) {
		o.ExpiryWindow = consoleExpiryWindow
	})
	if _, err := cache.Retrieve(ctx); err != nil {
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return nil, err
	}
	return cache, nil
}

// consoleSession is the console login behind the credentials of a client.
type consoleSession struct {
	prof   platform.Profile
	region string

	mu  sync.Mutex
	tok consoleToken
}

// newSigninTokenClient is the token client of a refresh; tests replace it.
var newSigninTokenClient = func(ctx context.Context, region string) (signinTokenAPI, error) {
	base, err := signinBaseURL(ctx, region)
	if err != nil {
		return nil, err
	}
	return signinClient(region, base), nil
}

func (s *consoleSession) loginAgain() string {
	return "polyctl auth login aws --profile " + s.prof.Name
}

// retrieve returns the stored credentials while they last, and renews them
// with the refresh token after that. It starts from the secret as stored
// now: another polyctl process may have renewed it, and spent the refresh
// token this one loaded.
func (s *consoleSession) retrieve(ctx context.Context) (awssdk.Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tok.expiring() {
		return s.tok.credentials(), nil
	}
	var renewErr error
	called := false
	step := func(cur map[string]string) (map[string]string, error) {
		called = true
		stored, ok := consoleTokenFromSecret(cur)
		if !ok {
			stored = s.tok
		}
		if !stored.expiring() {
			s.tok = stored
			return nil, nil
		}
		next, err := s.refresh(ctx, stored)
		if err != nil {
			renewErr = err
			return nil, err
		}
		s.tok = next
		sec, err := next.secret()
		if err != nil {
			return nil, err
		}
		return sec, nil
	}
	var storeErr error
	switch {
	case s.prof.RefreshSecret != nil:
		storeErr = s.prof.RefreshSecret(step)
		if !called && storeErr != nil {
			// The store could not be read: renew from what was loaded.
			var next map[string]string
			if next, renewErr = step(s.prof.Secret); renewErr == nil && next != nil && s.prof.UpdateSecret != nil {
				storeErr = s.prof.UpdateSecret(next)
			}
		}
	default:
		next, err := step(s.prof.Secret)
		if err == nil && next != nil && s.prof.UpdateSecret != nil {
			storeErr = s.prof.UpdateSecret(next)
		}
	}
	if renewErr != nil {
		return awssdk.Credentials{}, renewErr
	}
	if storeErr != nil {
		// The new credentials work for this run; the next one logs in
		// again when the refresh token rotated.
		warnf("aws/%s: the renewed AWS console login could not be stored: %v", s.prof.Name, storeErr)
	}
	return s.tok.credentials(), nil
}

// refresh trades the refresh token of stored for new credentials.
func (s *consoleSession) refresh(ctx context.Context, stored consoleToken) (consoleToken, error) {
	c, err := newSigninTokenClient(ctx, s.region)
	if err != nil {
		return consoleToken{}, err
	}
	out, err := c.CreateOAuth2Token(ctx, &signin.CreateOAuth2TokenInput{TokenInput: &signintypes.CreateOAuth2TokenRequestBody{
		ClientId:     awssdk.String(stored.clientID),
		GrantType:    awssdk.String("refresh_token"),
		RefreshToken: awssdk.String(stored.refreshToken),
	}}, withDPoP(stored.key))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return consoleToken{}, err
		}
		var denied *signintypes.AccessDeniedException
		if errors.As(err, &denied) {
			why := fmt.Sprintf("the AWS console login is over (%s)", denied.Error_)
			switch denied.Error_ {
			case signintypes.OAuth2ErrorCodeTokenExpired:
				why = "the AWS console login has expired"
			case signintypes.OAuth2ErrorCodeUserCredentialsChanged:
				why = "the AWS console login ended: the password of the console identity changed"
			case signintypes.OAuth2ErrorCodeInsufficientPermissions:
				why = "the console identity may no longer renew the login (it needs signin:CreateOAuth2Token)"
			}
			return consoleToken{}, fmt.Errorf("%w: %s; run `%s`", platform.ErrUnauthorized, why, s.loginAgain())
		}
		// Any other answer of AWS Sign-In is about the login; no answer
		// (no network, an outage) says nothing about it.
		var ae apiError
		if errors.As(err, &ae) {
			return consoleToken{}, fmt.Errorf("%w: AWS Sign-In refused to renew the console login (%s); run `%s`", platform.ErrUnauthorized, ae.ErrorCode(), s.loginAgain())
		}
		return consoleToken{}, fmt.Errorf("renew the AWS console login: %w", err)
	}
	next := stored
	if err := next.update(out); err != nil {
		return consoleToken{}, err
	}
	return next, nil
}
