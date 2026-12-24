// Package cf implements the Cloudflare provider: login with an API
// token or through the browser (OAuth), zone and DNS record management
// through the v4 REST API, inventory sync and the `polyctl cf` native
// command tree.
package cf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func init() { platform.Register(&provider{}) }

// DefaultBaseURL is the Cloudflare v4 API endpoint.
const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

// apiBaseURL is the API endpoint of the registered provider. Only tests
// replace it.
var apiBaseURL = DefaultBaseURL

// tokenPageURL is where users create API tokens.
const tokenPageURL = "https://dash.cloudflare.com/profile/api-tokens"

// tokenEnv is the environment variable read for non-interactive logins. It is
// the name the official Cloudflare tooling (Terraform provider, wrangler)
// understands, so a token exported once serves every tool.
const tokenEnv = "CLOUDFLARE_API_TOKEN"

// warnf reports non-fatal conditions (skipped zones during sync). Tests
// replace it to capture the output.
var warnf = output.Notef

// Login methods, as given with --set method=.
const (
	methodToken = "token"
	methodOAuth = "oauth"
)

// storedToken is the method metadata of an API-token account. It is the
// value polyctl has always written for them; an account stored by 0.1.x
// without a method is an API-token account as well.
const storedToken = "api_token"

// Secret keys (stored in the credential store).
//
// API-token accounts:
//
//	api_token      the Cloudflare API token (Bearer)
//
// Browser logins (method oauth):
//
//	access_token   the OAuth access token (Bearer)
//	refresh_token  the OAuth refresh token
//	expiry         when the access token expires (RFC 3339); absent when
//	               Cloudflare did not say
//	scopes         the granted scopes, separated by spaces; empty when
//	               Cloudflare did not say
//	client_id      the OAuth client the tokens were issued to (public);
//	               absent in logins made before 0.14.0
//
// Metadata keys (stored in plaintext config.yaml, never sensitive):
//
//	method        "api_token" or "oauth"
//	account_id    the account of credentials that see one account, or the
//	              one account known to credentials that cannot list theirs
//	              (earlier versions: the default account of any login). It
//	              is no default: a create asks for its account
//	account_name  the display name of that account
//	disabled_accounts
//	              the ids of the accounts kept out of every sync, list and
//	              lookup, separated by commas (see accounts.go); every other
//	              account the credentials see is enabled
//	email         the user's email when it can be read (optional)
//	token_id      API token: its public id, as reported by the token verify endpoint
//	scopes        oauth: the granted scopes, separated by spaces
const (
	secretToken        = "api_token"
	secretAccessToken  = "access_token"
	secretRefreshToken = "refresh_token"
	secretExpiry       = "expiry"
	secretScopes       = "scopes"
	secretClientID     = "client_id"
	metaMethod         = "method"
	metaAccountID      = "account_id"
	metaAccountName    = "account_name"
	metaEmail          = "email"
	metaTokenID        = "token_id"
	metaScopes         = "scopes"
)

type provider struct {
	// baseURL overrides apiBaseURL (tests).
	baseURL string
}

func (p *provider) base() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	return apiBaseURL
}

func (*provider) ID() platform.ID      { return platform.Cloudflare }
func (*provider) DisplayName() string  { return "Cloudflare" }
func (*provider) LoginSummary() string { return "approval in the browser, or API token" }

func (*provider) LoginHelp() string {
	return `Methods:
  oauth  Approve polyctl in the browser, for a whole account. On a terminal
         only, where it is preselected. It always covers zones and DNS
         records. Cache purge, zone settings, zone create / delete, the
         rule commands and r2 each need a scope you may decline.
  token  An API token you create in the dashboard (the default in
         scripts).

Options (--set key=value):
  method=oauth|token       how to log in
  token=-                  read the API token from stdin
  account_id=<id>          an account the credentials reach; stored only when
                           they see one account or cannot list theirs
  disabled_accounts=<ids>  accounts (comma-separated) to keep out of every
                           sync, list and lookup; empty disables none

The login works on every account its credentials see; none is a default.
A new zone goes to the account --account names, else to the only enabled
one; with several, a terminal lists them and scripts pass --account. A
later login keeps the disabled accounts, and the method unless a token or
--set method is given.

On a terminal:
  The login asks how to log in, listing every method and what it covers:
  in the browser (preselected at a first login) or with an API token,
  and the token of ` + tokenEnv + ` when it is set. --set method
  answers the question.

In scripts:
  Pass the token in ` + tokenEnv + ` or with --set token=-; an account
  that was approved in the browser changes to that token.

Environment:
  ` + tokenEnv + `  the API token; on a terminal you are asked before
                        it is used`
}

// LoginExample is the Example of `auth login cf --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: choose the browser or an API token
  polyctl auth login cf

  # on a terminal: log in with an API token, which the login asks for
  polyctl auth login cf --set method=token

  # in a script: the token on stdin
  echo "$TOKEN" | polyctl auth login cf --set token=-

  # a token that cannot list its accounts: name the account it reaches
  echo "$TOKEN" | polyctl auth login cf --set token=- \
    --set account_id=023e105f4ecef8ad9ca31a8372d0c353`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{metaMethod, "token", metaAccountID, metaDisabledAccounts}
}

// RecordTypes are the record types Cloudflare creates through the API: the
// types of its create-record request. SPF, SOA and ALIAS are not among them.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "CAA", "PTR", "NAPTR", "HTTPS", "SVCB", "TLSA", "SMIMEA", "SSHFP", "DS", "DNSKEY", "CERT", "URI", "LOC", "OPENPGPKEY"}
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResZone, platform.ResDNSRecord, platform.ResR2Bucket}
}

var _ platform.CoverageChanger = (*provider)(nil)

// CoverageChange compares what a login covers before and after a new login:
// the accounts that are disabled now and were not before are dropped from
// the inventory (their zones, the records of those, their R2 buckets), and
// the cached sets are made due when the disabled accounts changed, or when
// the login held a selection before (it covers every account its
// credentials see now).
func (*provider) CoverageChange(before, after map[string]string) (dropped []string, changed bool) {
	was, is := disabledAccounts(before), disabledAccounts(after)
	for _, a := range is {
		if !slices.Contains(was, a) {
			dropped = append(dropped, a)
		}
	}
	_, legacyWas := before[legacyAccounts]
	_, legacyIs := after[legacyAccounts]
	return dropped, len(dropped) > 0 || len(was) != len(is) || legacyWas != legacyIs
}

var _ app.CoverageForgetter = (*provider)(nil)

// ForgetUncovered drops, after a new login, the cached rows of its disabled
// accounts that CoverageChange does not name: see forgetDisabled.
func (*provider) ForgetUncovered(ctx context.Context, rt *app.Runtime, profile string, _, after map[string]string) error {
	db, err := rt.DB()
	if err != nil {
		return err
	}
	return forgetDisabled(ctx, rt, db, profile, disabledAccounts(after))
}

var _ platform.OwnerHinter = (*provider)(nil)

// OwnerHint says how to choose among several zones of one login that hold
// the same name: they are zones of different accounts it works on
// (Cloudflare holds a name once per account), told apart by --account of
// the cf commands, or by their zone id, which those commands take
// in place of the name (the platform-neutral ones do not).
func (*provider) OwnerHint(kind platform.ResourceType, _ []string) string {
	if kind != platform.ResZone {
		return ""
	}
	return "the login holds zones of this name in several of its Cloudflare accounts: use the `polyctl cf` commands, which take --account <id or name> or the zone id, to choose"
}

var _ platform.OwnerDescriber = (*provider)(nil)

// DescribeOwner says which zone a cached row is and what its status is, as
// the candidates of the cf commands do.
func (*provider) DescribeOwner(kind platform.ResourceType, id, parentID string, data []byte) string {
	if kind != platform.ResZone {
		return ""
	}
	return candOfRow("", inventory.Resource{ID: id, ParentID: parentID, Data: data}).facts()
}

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the Cloudflare account a cached zone or bucket is in:
// the parent of the row, else the account the zone carries, with the name
// the zone carries. Without a resource there is none: a login works on
// every account its credentials see.
func (*provider) OwnerAccount(_ map[string]string, kind platform.ResourceType, id, parentID string, data []byte) platform.Owner {
	switch kind {
	case platform.ResZone:
	case platform.ResR2Bucket:
		return platform.Owner{ID: parentID}
	default:
		return platform.Owner{}
	}
	r := inventory.Resource{ID: id, ParentID: parentID, Data: data}
	return platform.Owner{ID: rowAccount(r), Name: zoneAccountName(rowZone(r))}
}

var _ platform.LoginHolder = (*provider)(nil)

// LoginHolder is the account of a login that reaches one, else the user.
func (*provider) LoginHolder(meta map[string]string) (kind, name string) {
	if id := meta[metaAccountID]; id != "" {
		return "account", id
	}
	return "user", meta[metaEmail]
}

var _ app.AccountNamer = (*provider)(nil)

// AccountNames gives the names knownNames has. The id is said with a name
// that another account of them has too.
func (*provider) AccountNames(ctx context.Context, rt *app.Runtime, profile string) func(id string) (name string, showID bool) {
	names := knownNames(ctx, rt, profile)
	holders := map[string]int{}
	for _, n := range names {
		holders[strings.ToLower(n)]++
	}
	return func(id string) (string, bool) {
		name := names[id]
		return name, holders[strings.ToLower(name)] > 1
	}
}

var _ platform.OwnerCellDescriber = (*provider)(nil)

// OwnerCells gives the same facts as the cells of an option, in the order
// of the zone pick of the cf commands: "Acme  active  account acc1
// <zone id>".
func (*provider) OwnerCells(kind platform.ResourceType, id, parentID string, data []byte) []string {
	if kind != platform.ResZone {
		return nil
	}
	return candOfRow("", inventory.Resource{ID: id, ParentID: parentID, Data: data}).factCells()
}

var _ platform.LoginMethodChooser = (*provider)(nil)

// LoginMethods are the two ways to log in, asked for on a terminal, each
// with what one login of it covers: the browser is the choice of a first
// login, and an account that is logged in again keeps its method. Nothing
// is asked when --set method or --set token decides, or when
// CLOUDFLARE_API_TOKEN is set: the login then asks its own question, which
// lists the same methods beside that token.
func (*provider) LoginMethods(existing, given map[string]string) (key string, opts []prompt.Option, def string) {
	if strings.TrimSpace(given["method"]) != "" || given["token"] != "" || strings.TrimSpace(os.Getenv(tokenEnv)) != "" {
		return "", nil, ""
	}
	def = methodOAuth
	if existing != nil && !isOAuthMethod(existing[metaMethod]) {
		def = methodToken
	}
	return metaMethod, []prompt.Option{
		{Label: prompt.Cells("Approve polyctl in the browser", noteOAuth), Value: methodOAuth},
		{Label: prompt.Cells("Enter an API token", noteToken), Value: methodToken},
	}, def
}

// What one login of each method covers, as the method questions show it:
// every account the credentials see (accounts.go). The browser sees the
// accounts approved on Cloudflare's page; a token the accounts it was
// given, one for a token an account owns.
const (
	noteOAuth = "every account you approve"
	noteToken = "every account the token sees"
)

// isOAuthMethod reads the method metadata of a stored account.
func isOAuthMethod(stored string) bool {
	return strings.EqualFold(strings.TrimSpace(stored), methodOAuth)
}

// isOAuth reports whether a profile is a browser login. The metadata says
// so; a secret that holds OAuth tokens and no API token says so as well.
func isOAuth(p platform.Profile) bool {
	if isOAuthMethod(p.Meta(metaMethod)) {
		return true
	}
	return strings.TrimSpace(p.Secret[secretToken]) == "" &&
		(p.Secret[secretAccessToken] != "" || p.Secret[secretRefreshToken] != "")
}

// loginMethod decides how to log in and, for the API-token method, returns
// the token when it was supplied.
//
// --set method= decides when given. Without it, a token supplied through
// --set token selects the API-token method; then CLOUDFLARE_API_TOKEN,
// returned as methodEnv for askEnvToken to decide on; then an account that
// is logged in again keeps its method; then the interactive flow uses the
// browser, and the non-interactive flow an API token. The browser needs a
// person, so it is never chosen, and is refused when asked for, in the
// non-interactive flow.
func loginMethod(in platform.LoginInput, pio *prompt.IO) (method, token string, err error) {
	method = strings.ToLower(strings.TrimSpace(in.Opt(metaMethod, "")))
	optToken := strings.TrimSpace(in.Opt("token", ""))
	envToken := strings.TrimSpace(os.Getenv(tokenEnv))
	switch method {
	case "", methodToken:
	case methodOAuth:
		if optToken != "" {
			return "", "", app.UsageErrf("--set method=%s does not take --set token: the browser login stores its own credentials; leave one of them out", methodOAuth)
		}
		if !in.Interactive {
			return "", "", app.UsageErrf("cf login with method=%s needs a person to approve it in a browser, so it runs in the interactive flow only; in the non-interactive flow log in with an API token: %s", methodOAuth, tokenWays)
		}
		if envToken != "" {
			fmt.Fprintf(pio.Err, "note: %s is set and is not used by --set method=%s\n", tokenEnv, methodOAuth)
		}
		return methodOAuth, "", nil
	default:
		return "", "", app.UsageErrf("unknown cf login method %q (expected %s or %s)", method, methodOAuth, methodToken)
	}
	if optToken != "" {
		return methodToken, optToken, nil
	}
	if envToken != "" {
		return methodEnv, envToken, nil
	}
	method, err = methodWithoutToken(in, method)
	return method, "", err
}

// tokenWays names the ways to pass an API token to the non-interactive flow.
const tokenWays = "set " + tokenEnv + " or pass --set token=- with the token on stdin"

// methodEnv is the method loginMethod returns, with the token of
// CLOUDFLARE_API_TOKEN, when that variable is set and nothing on the
// command line decides: askEnvToken decides then.
const methodEnv = "\x00env"

// methodWithoutToken is the method of a login that was given no token:
// method ("" or token) as given with --set method, then the method of the
// account that is logged in again, then the browser in the interactive
// flow, else an API token.
func methodWithoutToken(in platform.LoginInput, method string) (string, error) {
	if method == "" {
		switch {
		case in.Existing != nil:
			// Kept from the previous login: stored metadata, not input.
			if isOAuthMethod(in.Existing[metaMethod]) {
				method = methodOAuth
			}
		case in.Interactive:
			method = methodOAuth
		}
		if method == methodOAuth {
			if !in.Interactive {
				return "", app.UsageErrf("this cf account was authorized in a browser, which needs the interactive flow; log in there, or switch the account to an API token: %s", tokenWays)
			}
			return methodOAuth, nil
		}
	}
	if !in.Interactive {
		return "", app.UsageErrf("cf login needs an API token: %s (create one at %s)", tokenWays, tokenPageURL)
	}
	return methodToken, nil
}

// askEnvToken decides whether a login uses the token of
// CLOUDFLARE_API_TOKEN (see app.AskEnvCredentials): the non-interactive
// flow does; the interactive flow verifies the token, shows what it
// belongs to and asks, the method the login takes without the variable
// being the default. It returns the method chosen, the token when it is
// the variable's, and the verification when it succeeded, for the login
// to go on with; choosing a token whose verification failed is that
// failure, the token verified once.
func (p *provider) askEnvToken(ctx context.Context, in platform.LoginInput, io *prompt.IO, envToken string) (method, token string, check *tokenCheck, err error) {
	given := strings.ToLower(strings.TrimSpace(in.Opt(metaMethod, "")))
	def := methodToken
	if in.Interactive {
		if def, err = methodWithoutToken(in, given); err != nil {
			return "", "", nil, err
		}
	}
	var others []prompt.Option
	if given == "" {
		others = append(others, prompt.Option{Label: prompt.Cells("Log in with the browser", noteOAuth), Value: methodOAuth})
	}
	others = append(others, prompt.Option{Label: prompt.Cells("Enter another API token", noteToken), Value: methodToken})
	v, err := app.AskEnvCredentials(in, io, app.EnvCredentials{
		What: "API token",
		Vars: []string{tokenEnv},
		Identify: func() (string, error) {
			c, err := checkToken(ctx, newAPI(p.base(), envToken, ""))
			if err != nil {
				return "", err
			}
			check = c
			return c.identity(ctx), nil
		},
		Reason: apiMessage,
		Note:   noteToken,
	}, others, def)
	switch {
	case err != nil:
		return "", "", nil, err
	case v == app.UseEnvCredentials:
		return methodToken, envToken, check, nil
	}
	return v, "", nil, nil
}

// Login authenticates with an API token or through the browser (see
// loginMethod for which).
//
// The API token comes from --set token (the CLI warns about argv exposure
// and accepts `--set token=-` for stdin), then from CLOUDFLARE_API_TOKEN,
// which the interactive flow uses only when the person chooses it. After
// that the interactive flow asks for it; the non-interactive flow fails
// with a usage error. It does not fall back to reading stdin on its own: a
// pipe that stays open without data (ssh without -n, docker run -i, some
// CI runners) would block the command forever, and a script fed to a shell
// on stdin would lose its next line.
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	io := in.IO(ctx)
	method, token, err := loginMethod(in, io)
	if err != nil {
		return nil, err
	}
	var check *tokenCheck
	if method == methodEnv {
		if method, token, check, err = p.askEnvToken(ctx, in, io, token); err != nil {
			return nil, err
		}
	}
	if method == methodOAuth {
		return p.loginOAuth(ctx, in, io)
	}
	return p.loginToken(ctx, in, io, token, check)
}

// apiMessage is the message of the API in err ("Invalid API Token"), or ""
// when err is not an answer of the API.
func apiMessage(err error) string {
	var e *Error
	if errors.As(err, &e) && len(e.Errors) > 0 {
		return e.Errors[0].Message
	}
	return ""
}

// tokenCheck is what the verification of an API token found.
type tokenCheck struct {
	a        *api
	tok      *tokenInfo
	accounts []account
	// accErr is why the accounts could not be listed (no Account:Read).
	accErr error
	// usr is the user of the token, once asked for (nil when it could not
	// be read: it needs User:Read).
	usr      *user
	usrAsked bool
}

// checkToken verifies the API token of a and lists the accounts it sees.
// A failed verification request is "verify token: ..."; a token that is
// not active is platform.ErrUnauthorized naming its status.
func checkToken(ctx context.Context, a *api) (*tokenCheck, error) {
	tok, err := a.verifyToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify token: %w", err)
	}
	if tok.Status != "" && tok.Status != "active" {
		return nil, fmt.Errorf("%w: token status is %q", platform.ErrUnauthorized, tok.Status)
	}
	accounts, accErr := a.listAccounts(ctx)
	return &tokenCheck{a: a, tok: tok, accounts: accounts, accErr: accErr}, nil
}

// user returns the user of the token, asked for once; nil when it cannot
// be read.
func (c *tokenCheck) user(ctx context.Context) *user {
	if !c.usrAsked {
		c.usrAsked = true
		if u, err := c.a.getUser(ctx); err == nil && u.Email != "" {
			c.usr = u
		}
	}
	return c.usr
}

// maxIdentityAccounts is how many account names identity shows.
const maxIdentityAccounts = 3

// identity says what the token belongs to: the names of the accounts it
// sees ("account Acme", "accounts Acme, Beta"), else the email of its user,
// else its id.
func (c *tokenCheck) identity(ctx context.Context) string {
	if c.accErr == nil && len(c.accounts) > 0 {
		var names []string
		for _, acc := range c.accounts {
			if len(names) == maxIdentityAccounts {
				break
			}
			name := acc.Name
			if name == "" {
				name = acc.ID
			}
			names = append(names, name)
		}
		s := "account " + names[0]
		if len(c.accounts) > 1 {
			s = "accounts " + strings.Join(names, ", ")
		}
		if more := len(c.accounts) - len(names); more > 0 {
			s += fmt.Sprintf(" and %d more", more)
		}
		return s
	}
	if u := c.user(ctx); u != nil {
		return "user " + u.Email
	}
	return "token " + c.tok.ID
}

// loginToken obtains and verifies an API token. check is the verification
// of that token when it was made already (askEnvToken), else nil.
func (p *provider) loginToken(ctx context.Context, in platform.LoginInput, io *prompt.IO, token string, check *tokenCheck) (*platform.LoginResult, error) {
	if token == "" {
		fmt.Fprintln(io.Err, "Cloudflare authenticates polyctl with an API token.")
		fmt.Fprintln(io.Err, "Create one at:", tokenPageURL)
		fmt.Fprintln(io.Err, `  - the "Edit zone DNS" template is a good starting point`)
		fmt.Fprintln(io.Err, "  - required permissions: Zone:Read, DNS:Edit; add Account:Read to list accounts")
		fmt.Fprintln(io.Err, "  - optional: Zone:Edit (cache purge, dev mode, SSL mode), User:Read (shows your email)")
		if in.MayOpenBrowser() {
			if err := in.OpenBrowser(tokenPageURL); err != nil {
				fmt.Fprintln(io.Err, "could not open a browser; open the URL above manually")
			}
		}
		var err error
		token, err = io.RequiredSecret("API token")
		if err != nil {
			return nil, err
		}
		token = strings.TrimSpace(token)
		check = nil
	}

	if check == nil {
		var err error
		if check, err = checkToken(ctx, newAPI(p.base(), token, "")); err != nil {
			return nil, err
		}
	}
	tok, accounts, accErr := check.tok, check.accounts, check.accErr

	meta := map[string]string{metaMethod: storedToken, metaTokenID: tok.ID}
	if accErr != nil {
		fmt.Fprintf(io.Err, "note: the token cannot list accounts (%v); zones will be listed across all accounts it can see\n", accErr)
	}
	chosen, err := chooseAccounts(in, io, accounts, accErr == nil, accErr == nil, "token")
	if err != nil {
		return nil, err
	}
	if tok.AccountID != "" && chosen.stored.ID == "" {
		// An account-owned token belongs to one account for good: it is
		// stored, and the token is verified there.
		chosen.stored = account{ID: tok.AccountID}
		for _, a := range accounts {
			if a.ID == tok.AccountID {
				chosen.stored = a
			}
		}
	}
	chosen.store(meta)

	// User details are optional (needs User:Read).
	if u := check.user(ctx); u != nil {
		meta[metaEmail] = u.Email
	}
	return &platform.LoginResult{
		Secret:   map[string]string{secretToken: token},
		Metadata: meta,
		Label:    loginLabel(meta, chosen, "token "+tok.ID),
		Sees:     chosen.sees,
	}, nil
}

// loginOAuth authorizes polyctl in the browser. /user/tokens/verify is for
// API tokens, so the login is verified by listing zones, which the required
// scopes always allow.
func (p *provider) loginOAuth(ctx context.Context, in platform.LoginInput, io *prompt.IO) (*platform.LoginResult, error) {
	if !in.Interactive {
		// loginMethod refuses this already; nothing must start a listener
		// that nobody will answer.
		return nil, app.UsageErrf("cf login with method=%s runs in the interactive flow only", methodOAuth)
	}
	// What the options say of the accounts is checked before the browser
	// is opened, so that nobody goes through it for nothing.
	if err := checkAccountOptions(in); err != nil {
		return nil, err
	}
	tok, err := authorize(ctx, in, io)
	if err != nil {
		return nil, err
	}
	// The session has no store yet: a renewal during the login stays in
	// memory and is part of what the login returns.
	sess := &oauthSession{prof: platform.Profile{Name: in.ProfileName}, tok: tok}
	a := newOAuthAPI(p.base(), sess, "")
	if err := a.probe(ctx); err != nil {
		return nil, fmt.Errorf("verify the authorization: %w", err)
	}

	// The accounts the authorization covers. Listing them is an optional
	// scope; without it they are read off the zones, which every login can
	// list.
	var accounts []account
	accErr := errors.New("the " + scopeAccountRead + " scope was not granted")
	if sess.mayHave(scopeAccountRead) {
		accounts, accErr = a.listAccounts(ctx)
	}
	complete := accErr == nil && len(accounts) > 0
	if !complete {
		if derived, err := a.accountsOfZones(ctx); err == nil {
			accounts, accErr = derived, nil
		}
	}
	if accErr != nil {
		fmt.Fprintf(io.Err, "note: the accounts of this authorization cannot be listed (%v); zones will be listed across all accounts it covers\n", accErr)
	}
	chosen, err := chooseAccounts(in, io, accounts, accErr == nil, complete, "authorization")
	if err != nil {
		return nil, err
	}

	tok = sess.token()
	meta := map[string]string{metaMethod: methodOAuth}
	if len(tok.Scopes) > 0 {
		meta[metaScopes] = strings.Join(tok.Scopes, " ")
		var declined []string
		for _, s := range OAuthOptionalScopes {
			if !tok.has(s) {
				declined = append(declined, s)
			}
		}
		if len(declined) > 0 {
			fmt.Fprintf(io.Err, "note: not granted: %s; the commands that need them will say so\n", strings.Join(declined, ", "))
		}
	}
	chosen.store(meta)
	// The e-mail is optional: the user details scope, else the userinfo
	// endpoint, else none.
	if email := oauthEmail(ctx, a); email != "" {
		meta[metaEmail] = email
	}
	tok = sess.token()
	return &platform.LoginResult{
		Secret:   tok.secret(nil),
		Metadata: meta,
		Label:    loginLabel(meta, chosen, "browser authorization"),
		Sees:     chosen.sees,
	}, nil
}

// loginLabel is the short description shown after a login: the e-mail,
// else the account the login stores. The stored account is named next to
// the e-mail, with the number of disabled accounts, when there are some.
func loginLabel(meta map[string]string, l *loginChoice, fallback string) string {
	acct := l.stored.Name
	if acct == "" {
		acct = l.stored.ID
	}
	d := len(l.disabled)
	note := ""
	if d > 0 {
		note = fmt.Sprintf("%d disabled", d)
	}
	switch e := meta[metaEmail]; {
	case e != "" && acct != "" && d > 0:
		return fmt.Sprintf("%s (account %s; %s)", e, acct, note)
	case e != "" && d > 0:
		return fmt.Sprintf("%s (%s)", e, note)
	case e != "":
		return e
	case acct != "" && d > 0:
		return fmt.Sprintf("%s (%s)", acct, note)
	case acct != "":
		return acct
	}
	return fallback
}

// loginChoice is what a login settles about its accounts: the disabled
// ones, and, for credentials that see one account or cannot list theirs,
// the one account it stores (see accounts.go). Every other account the
// credentials see is enabled; none is a default.
type loginChoice struct {
	stored   account
	disabled []string
	// sees are the ids of the accounts the credentials list, nil when
	// they cannot list them.
	sees []string
}

// store writes the accounts into the metadata of the login.
func (l *loginChoice) store(meta map[string]string) {
	setDisabled(meta, l.disabled)
	if l.stored.ID != "" {
		meta[metaAccountID] = l.stored.ID
		if l.stored.Name != "" {
			meta[metaAccountName] = l.stored.Name
		}
	}
}

// optDisabledAccounts is the disabled accounts of a login: the list of
// --set disabled_accounts=a,b (given empty, nothing is disabled any more),
// else the one stored before.
func optDisabledAccounts(in platform.LoginInput) ([]string, error) {
	v, given := in.Options[metaDisabledAccounts]
	if !given {
		return disabledAccounts(in.Existing), nil
	}
	list := splitAccounts(v)
	for _, id := range list {
		if err := checkAccountID(id); err != nil {
			return nil, app.UsageErrf("%v (--set disabled_accounts=<id>,<id>,...)", err)
		}
	}
	return list, nil
}

// checkAccountOptions reports what is wrong with --set account_id and
// disabled_accounts as far as the options alone tell, without a request:
// an id that cannot be one.
func checkAccountOptions(in platform.LoginInput) error {
	if id := strings.TrimSpace(in.Opt(metaAccountID, "")); id != "" {
		if err := checkAccountID(id); err != nil {
			return app.UsageErrf("%v (--set account_id=<id>)", err)
		}
	}
	_, err := optDisabledAccounts(in)
	return err
}

// chooseAccounts settles the accounts of a login among those its
// credentials see. Nothing is asked: every account the credentials see is
// enabled, the disabled ones are kept (optDisabledAccounts), and no
// account is a default (a create asks for its account).
//
//   - --set account_id=X names an account the credentials reach: it must
//     be one they see when they can list their accounts. It is stored only
//     for credentials that see one account, or that cannot list their
//     accounts (complete false), as the one account they are known to
//     reach.
//   - Without it, a later login of such credentials keeps the account the
//     previous one stored, and credentials that see one account store it.
//     Credentials that list several accounts store none.
//   - Disabling every account the credentials list is a usage error.
//
// listed says the list could be read at all (a token without Account:Read
// cannot; that is tolerated), complete that it is the list of the accounts
// and was not read off the zones, which shows the accounts with a zone
// only. what names the credential in messages.
func chooseAccounts(in platform.LoginInput, pio *prompt.IO, accounts []account, listed, complete bool, what string) (*loginChoice, error) {
	find := func(id string) *account {
		for i := range accounts {
			if accounts[i].ID == id {
				return &accounts[i]
			}
		}
		return nil
	}
	visible := listed && len(accounts) > 0
	disabled, err := optDisabledAccounts(in)
	if err != nil {
		return nil, err
	}
	l := &loginChoice{disabled: disabled}
	if id := strings.TrimSpace(in.Opt(metaAccountID, "")); id != "" {
		if err := checkAccountID(id); err != nil {
			return nil, app.UsageErrf("%v (--set account_id=<id>)", err)
		}
		if visible && find(id) == nil {
			return nil, fmt.Errorf("account %q is not visible to this %s (visible: %s)", id, what, accountNames(accounts))
		}
		if complete && len(accounts) > 1 {
			fmt.Fprintf(pio.Err, "note: --set account_id is not stored: the %s lists its accounts, and a create asks for its account (--account names it)\n", what)
		} else {
			l.stored = account{ID: id}
			if a := find(id); a != nil {
				l.stored = *a
			}
		}
	} else if prev := strings.TrimSpace(in.Existing[metaAccountID]); prev != "" && !complete {
		l.stored = account{ID: prev, Name: in.Existing[metaAccountName]}
		if a := find(prev); a != nil {
			l.stored = *a
		}
	} else if visible && len(accounts) == 1 {
		// Credentials that see one account: it is stored, so that the
		// commands that need an account (r2) know it without asking.
		l.stored = accounts[0]
	}
	if visible && complete {
		enabled := 0
		for _, a := range accounts {
			l.sees = append(l.sees, a.ID)
			if !slices.Contains(disabled, a.ID) {
				enabled++
			}
		}
		switch {
		case enabled == 0:
			return nil, app.UsageErrf("--set disabled_accounts disables every account the %s sees; a login needs one", what)
		case enabled > 1:
			fmt.Fprintf(pio.Err, "%d accounts are enabled (everything the %s sees); to leave some out: polyctl cf account disable\n", enabled, what)
		}
	}
	return l, nil
}

func accountNames(accounts []account) string {
	parts := make([]string, len(accounts))
	for i, a := range accounts {
		parts[i] = fmt.Sprintf("%s=%s", a.ID, a.Name)
	}
	return strings.Join(parts, ", ")
}

// probe makes the cheapest request the required scopes allow: one zone.
func (a *api) probe(ctx context.Context) error {
	q := a.zoneQuery()
	q.Set("per_page", "1")
	_, err := a.do(ctx, http.MethodGet, "/zones", q, nil, nil)
	return err
}

// accountsOfZones reads the accounts off the zones the credentials can see.
func (a *api) accountsOfZones(ctx context.Context) ([]account, error) {
	zones, err := paginate[apiZone](ctx, a, "/zones", url.Values{}, zonesPerPage)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []account
	for _, z := range zones {
		if z.Account.ID == "" || seen[z.Account.ID] {
			continue
		}
		seen[z.Account.ID] = true
		out = append(out, account{ID: z.Account.ID, Name: z.Account.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Open returns a client bound to the profile's credentials, the account
// it stores and its disabled accounts. Nothing is requested here: an expired
// access token of a browser login is renewed by the first request that
// needs it.
func (p *provider) Open(ctx context.Context, prof platform.Profile) (platform.Client, error) {
	def := storedAccount(prof.Metadata)
	disabled := disabledAccounts(prof.Metadata)
	if isOAuth(prof) {
		sess := newOAuthSession(prof)
		if sess.tok.Access == "" && sess.tok.Refresh == "" {
			return nil, fmt.Errorf("%w: profile %q holds no Cloudflare authorization; run `%s`", platform.ErrUnauthorized, prof.Name, sess.loginAgain())
		}
		a := newOAuthAPI(p.base(), sess, def)
		a.disabled = disabled
		return &Client{api: a, profile: prof, memo: &clientMemo{def: def}}, nil
	}
	token := strings.TrimSpace(prof.Secret[secretToken])
	if token == "" {
		return nil, fmt.Errorf("%w: profile %q has no %s", platform.ErrUnauthorized, prof.Name, secretToken)
	}
	a := newAPI(p.base(), token, def)
	a.disabled = disabled
	return &Client{api: a, profile: prof, memo: &clientMemo{def: def}}, nil
}

// Client is an authenticated Cloudflare session. It implements
// platform.Client and platform.DNSService.
type Client struct {
	api     *api
	profile platform.Profile
	// peers opens the other Cloudflare accounts (set by the runtime).
	peers func(ctx context.Context) ([]platform.Peer, error)
	// r2AccountID caches the account R2 requests go to when the profile
	// pins none.
	r2AccountID string
	// memo is what the copies of the client share for the run (nil for a
	// client built without Open: nothing is remembered then).
	memo *clientMemo
}

var (
	_ platform.Client     = (*Client)(nil)
	_ platform.DNSService = (*Client)(nil)
)

// Verify checks the credentials and reports the principal.
func (c *Client) Verify(ctx context.Context) (*platform.Identity, error) {
	if c.api.oauth != nil {
		return c.verifyOAuth(ctx)
	}
	tok, err := c.api.verifyToken(ctx)
	if err != nil {
		return nil, err
	}
	id := &platform.Identity{
		Account: c.api.accountID,
		User:    c.profile.Meta(metaEmail),
		Extra:   map[string]string{"token_id": tok.ID, "token_status": tok.Status},
	}
	c.identifyAccounts(ctx, id)
	if tok.ExpiresOn != "" {
		id.Extra["token_expires_on"] = tok.ExpiresOn
	}
	if tok.Status != "active" {
		return id, fmt.Errorf("%w: token status is %q", platform.ErrUnauthorized, tok.Status)
	}
	return id, nil
}

// identifyAccounts adds the name of the account the login stores, how many
// accounts the login works on, and its disabled accounts, when it has any,
// to an identity. That the accounts cannot be listed says nothing about the
// credentials: the number is left out then.
func (c *Client) identifyAccounts(ctx context.Context, id *platform.Identity) {
	if ids, err := c.enabledAccounts(ctx); err == nil {
		id.SayEnabled(len(ids), "accounts", "polyctl cf account list")
	}
	if n := c.profile.Meta(metaAccountName); n != "" {
		id.Extra["account_name"] = n
	}
	if len(c.api.disabled) > 0 {
		id.Extra[metaDisabledAccounts] = strings.Join(c.api.disabled, ",")
	}
}

// verifyOAuth checks a browser login. The token verify endpoint is for API
// tokens, so the check is a request the required scopes allow (one zone),
// which also renews an expired access token. What is reported comes from
// the login's metadata and the token itself; the e-mail is looked up only
// when the login could not read it, and its absence is not an error.
func (c *Client) verifyOAuth(ctx context.Context) (*platform.Identity, error) {
	if err := c.api.probe(ctx); err != nil {
		return nil, err
	}
	tok := c.api.oauth.token()
	id := &platform.Identity{
		Account: c.api.accountID,
		User:    c.profile.Meta(metaEmail),
		Extra:   map[string]string{"method": methodOAuth},
	}
	c.identifyAccounts(ctx, id)
	if len(tok.Scopes) > 0 {
		id.Extra["scopes"] = strings.Join(tok.Scopes, " ")
	}
	if !tok.Expiry.IsZero() {
		id.Extra["access_token_expires_on"] = tok.Expiry.UTC().Format(time.RFC3339)
	}
	if id.User == "" {
		id.User = oauthEmail(ctx, c.api)
	}
	return id, nil
}

// oauthEmail looks up the e-mail behind a browser login: through the user
// details scope when the login has it, else at the userinfo endpoint. ""
// means it is not known, which is not an error.
func oauthEmail(ctx context.Context, a *api) string {
	if a.oauth.mayHave(scopeUserRead) {
		if u, err := a.getUser(ctx); err == nil && u.Email != "" {
			return u.Email
		}
	}
	if ui, err := getUserinfo(ctx, a.oauth.current()); err == nil && ui.Email != "" {
		return ui.Email
	}
	return ""
}

// Sync fetches every resource of the given type, in every enabled account
// of the login. A sync that fails for some accounts only returns the rows
// of the others with a *platform.RegionSyncError: the rows stored for the
// failed accounts are kept.
func (c *Client) Sync(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	switch rt {
	case platform.ResZone:
		// One listing of everything the credentials see: it has no failure
		// of one account, so a failure is that of the whole set (nothing is
		// replaced). The record sync of the same run reuses it.
		zs, err := c.api.coveredZones(ctx)
		if err != nil {
			return nil, err
		}
		c.keepZones(zs)
		return zoneResources(toZones(zs)), nil
	case platform.ResDNSRecord:
		return c.syncRecords(ctx)
	case platform.ResR2Bucket:
		return c.syncBuckets(ctx)
	}
	return nil, fmt.Errorf("%s: %w", rt, platform.ErrNotSupported)
}

// syncRecords lists the records of every zone the login works on. A token
// commonly has Zone:Read on all zones but DNS:Read on a subset; the API
// answers 403 for the others, and zones in moved/initializing state may
// answer 404. Such zones are skipped with a warning so the readable ones
// still get indexed. Only when every zone fails (or a non-permission error
// occurs) is the error returned, so a token without any DNS permission
// still surfaces as ErrUnauthorized.
//
// The zones are the listing the zone sync of the same run read, when there
// is one, else one listing of their own. When they are of several
// accounts, an account one of whose zones fails for another reason is a
// failure of that account: its stored records are kept. The skipped zones
// are counted across all the accounts, so an account in which the token
// reads no records at all does not fail as long as another account has
// some.
func (c *Client) syncRecords(ctx context.Context) ([]platform.Resource, error) {
	// A client pinned by --account lists the zones of its account.
	var zs []apiZone
	ok := false
	if !c.api.pinned {
		zs, ok = c.takeZones()
	}
	if !ok {
		var err error
		if zs, err = c.api.coveredZones(ctx); err != nil {
			return nil, err
		}
	}
	// The zones by account, the accounts in the order of the listing.
	var ids []string
	byAccount := map[string][]platform.Zone{}
	for _, z := range toZones(zs) {
		acc := zoneAccount(z)
		if _, seen := byAccount[acc]; !seen {
			ids = append(ids, acc)
		}
		byAccount[acc] = append(byAccount[acc], z)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var (
		skipped []error
		okZones int
	)
	out, err := c.eachAccount(ctx, ids, func(ctx context.Context, ac *Client) ([]platform.Resource, error) {
		var out []platform.Resource
		var skip []error
		ok := 0
		for _, z := range byAccount[ac.api.accountID] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			recs, err := ac.ListRecords(ctx, z.ID)
			if err != nil {
				if errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrNotFound) {
					skip = append(skip, fmt.Errorf("zone %s: %w", z.Name, err))
					continue
				}
				return nil, fmt.Errorf("zone %s: %w", z.Name, err)
			}
			ok++
			out = append(out, app.RecordResources(z.ID, z.Name, recs)...)
		}
		// Counted only for an account that was read to its end: a failed
		// account keeps its stored rows, whatever was skipped in it.
		skipped = append(skipped, skip...)
		okZones += ok
		return out, nil
	})
	if err != nil && platform.AsRegionSyncError(err) == nil {
		return nil, err
	}
	if len(skipped) > 0 && okZones == 0 {
		if err != nil {
			skipped = append(skipped, err)
		}
		return nil, errors.Join(skipped...)
	}
	for _, e := range skipped {
		warnf("cf/%s: skipped %v", c.profile.Name, e)
	}
	return out, err
}

// ListZones returns the zones of every enabled account of the login: all
// the zones the credentials see, without those of the disabled accounts.
func (c *Client) ListZones(ctx context.Context) ([]platform.Zone, error) {
	zs, err := c.api.coveredZones(ctx)
	if err != nil {
		return nil, err
	}
	return toZones(zs), nil
}

// GetZone returns one zone by id or name, among the enabled accounts.
func (c *Client) GetZone(ctx context.Context, idOrName string) (*platform.Zone, error) {
	z, err := c.api.findZone(ctx, idOrName)
	if err != nil {
		return nil, err
	}
	out := toZone(*z)
	return &out, nil
}

// ListRecords returns every DNS record of a zone.
func (c *Client) ListRecords(ctx context.Context, zoneID string) ([]platform.Record, error) {
	rs, err := c.api.listRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Record, 0, len(rs))
	for _, r := range rs {
		out = append(out, recordIn(zoneID, r))
	}
	return out, nil
}

// recordIn converts a record of zoneID. Cloudflare no longer returns zone_id
// in DNS record responses (deprecated 2024-11-30), so the zone the request
// named fills it in.
func recordIn(zoneID string, r apiRecord) platform.Record {
	out := toRecord(r)
	if out.ZoneID == "" {
		out.ZoneID = zoneID
	}
	return out
}

// CreateRecord creates a record; r.Name is the FQDN.
func (c *Client) CreateRecord(ctx context.Context, zoneID string, r platform.Record) (*platform.Record, error) {
	body, err := toBody(r)
	if err != nil {
		return nil, err
	}
	res, err := c.api.createRecord(ctx, zoneID, body)
	if err != nil {
		return nil, err
	}
	out := recordIn(zoneID, *res)
	return &out, nil
}

// UpdateRecord replaces the record identified by r.ID.
func (c *Client) UpdateRecord(ctx context.Context, zoneID string, r platform.Record) (*platform.Record, error) {
	if r.ID == "" {
		return nil, errors.New("record id is required")
	}
	body, err := toBody(r)
	if err != nil {
		return nil, err
	}
	res, err := c.api.updateRecord(ctx, zoneID, r.ID, body)
	if err != nil {
		return nil, err
	}
	out := recordIn(zoneID, *res)
	return &out, nil
}

// PatchRecord changes only the fields named in p (PATCH): ttl, proxied,
// comment and tags of the record stay as they are unless p names them.
// A value of a data type (SRV, CAA, ...) is sent as its components.
func (c *Client) PatchRecord(ctx context.Context, zoneID string, cur platform.Record, p platform.RecordPatch) (*platform.Record, error) {
	if cur.ID == "" {
		return nil, errors.New("record id is required")
	}
	body := map[string]any{}
	if p.Value != nil {
		if isDataType(cur.Type) {
			d, prio, err := dataFromText(cur.Type, *p.Value, p.Priority)
			if err != nil {
				return nil, err
			}
			body["data"] = d
			if prio != nil {
				body["priority"] = *prio
			}
		} else {
			body["content"] = *p.Value
		}
	}
	if p.TTL != nil {
		ttl := *p.TTL
		if ttl <= 0 {
			ttl = 1
		}
		body["ttl"] = ttl
	}
	if p.Proxied != nil {
		body["proxied"] = *p.Proxied
	}
	if p.Priority != nil {
		body["priority"] = *p.Priority
	}
	res, err := c.api.patchRecord(ctx, zoneID, cur.ID, body)
	if err != nil {
		return nil, err
	}
	out := recordIn(zoneID, *res)
	return &out, nil
}

var (
	_ platform.RecordPatcher = (*Client)(nil)
	_ platform.RecordTyper   = (*provider)(nil)
)

// DeleteRecord deletes a record.
func (c *Client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	return c.api.deleteRecord(ctx, zoneID, recordID)
}
