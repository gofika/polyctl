// Package gcp implements the Google Cloud provider: Cloud DNS managed zones
// and records, Compute Engine instances, and the login flows that produce
// a profile.
//
// Profile metadata keys (stored in plaintext config.yaml, never sensitive):
//
//	method       "adc", "service_account" or "oauth"
//	project      the home project: the project the login checked the
//	             credentials against, which opens the client. It is no
//	             default: a new resource goes to the project --project
//	             names, else the only enabled one, else the one picked
//	             on a terminal
//	disabled_projects
//	             the projects kept out of every sync, list and lookup,
//	             comma-separated; absent when none is disabled. Every
//	             other project the credentials see is enabled
//	email        the user account email (adc / oauth), when known
//	client_email the service account email (service_account)
//	oauth_client "builtin" when the account was logged in with the OAuth
//	             client built into polyctl (oauth); absent with a client
//	             of the user
//
// Profile secret keys (stored in the credential store):
//
//	service_account_json  the full JSON key file (service_account)
//	client_id             OAuth client id (oauth, client of the user)
//	client_secret         OAuth client secret (oauth, client of the user)
//	refresh_token         OAuth refresh token (oauth)
//
// An account of the built-in OAuth client stores the refresh token only:
// the client comes from the binary (see oauth_builtin.go).
//
// The adc method stores no secret: credentials stay in the Application
// Default Credentials file written by `gcloud auth application-default login`.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/gofika/polyctl/internal/platform"
)

func init() { platform.Register(&provider{}) }

const (
	scopeCloudPlatform = "https://www.googleapis.com/auth/cloud-platform"
	scopeUserinfoEmail = "https://www.googleapis.com/auth/userinfo.email"

	methodADC            = "adc"
	methodServiceAccount = "service_account"
	methodOAuth          = "oauth"
)

type provider struct{}

func (*provider) ID() platform.ID     { return platform.GCP }
func (*provider) DisplayName() string { return "Google Cloud" }
func (*provider) LoginSummary() string {
	return "browser login, service account key or gcloud's ADC"
}

func (*provider) LoginHelp() string {
	return `Methods:
  oauth            Sign in with your Google account in the browser
                   (preselected on a terminal). gcloud is not needed.
  service_account  The JSON key file of a service account.
  adc              Application Default Credentials, as "gcloud auth
                   application-default login" writes them (the default in
                   scripts). Nothing is stored.

Options (--set key=value):
  method=<method>          oauth, service_account or adc
  project=<id>             the project the login checks the credentials
                           against; needed when they list no project
  disabled_projects=<ids>  projects (comma-separated) to keep out of every
                           sync; empty disables none
  key_file=<path>          service_account: the JSON key file
  client_id=<id>           oauth: an OAuth client of your own, of type
                           "Desktop app"
  client_secret=-          oauth: read the secret of that client from stdin

The account works on every project its credentials see; none is a
default. A new resource goes to the project --project names, else to the
only enabled one; with several, a terminal lists them and scripts pass
--project. A later login keeps the method and the disabled projects.

On a terminal:
  The login asks how to log in, listing every method and what it covers,
  preselecting the method of the account at a re-login, else the browser
  (in a build without the built-in client: adc when Application Default
  Credentials exist, else service_account). --set method, key_file,
  client_id or client_secret answers the question.

In scripts:
  - The method is adc, or the one an option belongs to: key_file is of
    service_account, client_id and client_secret are of oauth.
  - oauth prints the URL and waits up to 5 minutes for you to sign in.
  - project is needed only when the credentials list no project.`
}

// LoginExample is the Example of `auth login gcp --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: choose the method, the browser preselected
  polyctl auth login gcp

  # over SSH: print the URL instead of opening a browser
  polyctl auth login gcp --no-browser

  # in a script: the key file of a service account
  polyctl auth login gcp --set method=service_account \
    --set key_file=./sa.json --set project=acme-ci`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string {
	return []string{"method", "project", "disabled_projects", "projects", "key_file", "client_id", "client_secret"}
}

// RecordTypes are the record types Cloud DNS can write: its supported types
// but SOA, which it manages. ALIAS is its own type (apex only).
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "ALIAS", "MX", "NS", "TXT", "SPF", "SRV", "CAA", "PTR", "NAPTR", "HTTPS", "SVCB", "TLSA", "SSHFP", "DS", "DNSKEY", "IPSECKEY"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount is the project of a resource: that of a managed zone is the
// first part of its id, and the parent of every row starts with it.
func (*provider) OwnerAccount(_ map[string]string, kind platform.ResourceType, id, parentID string, _ []byte) platform.Owner {
	if kind == platform.ResZone {
		if project, _ := splitZoneID(id); project != "" {
			return platform.Owner{ID: project}
		}
	}
	project, _ := locationOf(parentID)
	return platform.Owner{ID: project}
}

var _ platform.LoginHolder = (*provider)(nil)

// LoginHolder is the user or the service account of the login.
func (*provider) LoginHolder(meta map[string]string) (kind, name string) {
	if sa := meta["client_email"]; sa != "" {
		return "service account", sa
	}
	return "user", meta["email"]
}

var _ platform.OwnerHinter = (*provider)(nil)

// OwnerHint says how to choose among several managed zones of one account
// that hold the same DNS name: zones of different projects are told apart
// by --project of the gcp dns commands, any zones by their id.
func (*provider) OwnerHint(kind platform.ResourceType, ids []string) string {
	if kind != platform.ResZone {
		return ""
	}
	projects := map[string]bool{}
	for _, id := range ids {
		p, _ := splitZoneID(id)
		projects[p] = true
	}
	if len(projects) > 1 {
		return "the managed zones are in different projects: use `polyctl gcp dns ... --project <id>`, or `polyctl gcp dns ...` with the zone id <project>/<managed zone>, to choose"
	}
	return "the project holds several managed zones of this DNS name: use `polyctl gcp dns ...` with the zone id <project>/<managed zone> to choose"
}

var _ platform.CoverageChanger = (*provider)(nil)

// CoverageChange compares what an account covers before and after a
// re-login: the projects disabled by it are dropped from the inventory,
// and a change of the home project or of the disabled projects makes the
// cached sets due, as does the first login after every visible project
// became enabled (the stored selection is gone).
func (*provider) CoverageChange(before, after map[string]string) (dropped []string, changed bool) {
	was, is := disabledProjects(before), disabledProjects(after)
	for _, p := range is {
		if !slices.Contains(was, p) {
			dropped = append(dropped, p)
		}
	}
	_, legacyWas := before[legacyProjects]
	_, legacyIs := after[legacyProjects]
	changed = len(dropped) > 0 || len(was) != len(is) || legacyWas != legacyIs ||
		strings.TrimSpace(before[metaProject]) != strings.TrimSpace(after[metaProject])
	return dropped, changed
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResZone, platform.ResDNSRecord, platform.ResInstance, platform.ResLoadBalancer, platform.ResEIP, platform.ResCertificate}
}

// Open builds an authenticated client for the profile.
func (*provider) Open(ctx context.Context, p platform.Profile) (platform.Client, error) {
	project := p.Meta("project")
	if project == "" {
		return nil, fmt.Errorf("%w: profile %q has no project (re-run `polyctl auth login gcp --profile %s`)", platform.ErrUnauthorized, p.Name, p.Name)
	}
	method := storedMethod(p.Meta("method"))
	if method == "" {
		method = methodADC
	}
	var (
		ts    oauth2.TokenSource
		email string
		// user: the credentials are those of a person, not of a service
		// account.
		user bool
	)
	switch method {
	case methodADC:
		creds, err := google.FindDefaultCredentials(ctx, scopeCloudPlatform)
		if err != nil {
			return nil, fmt.Errorf("%w: application default credentials not found (run `gcloud auth application-default login`): %v", platform.ErrUnauthorized, err)
		}
		ts = creds.TokenSource
		email = p.Meta("email")
		user = userCredentials(creds.JSON)
	case methodServiceAccount:
		raw := p.Secret["service_account_json"]
		if raw == "" {
			return nil, fmt.Errorf("%w: profile %q has no stored service account key", platform.ErrUnauthorized, p.Name)
		}
		creds, err := google.CredentialsFromJSON(ctx, []byte(raw), scopeCloudPlatform)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid service account key: %v", platform.ErrUnauthorized, err)
		}
		ts = creds.TokenSource
		email = p.Meta("client_email")
	case methodOAuth:
		cfg, tok, err := oauthFromSecret(p.Secret, p.Meta("oauth_client"))
		if err != nil {
			return nil, fmt.Errorf("%w: profile %q: %v (re-run `polyctl auth login gcp --profile %s`)", platform.ErrUnauthorized, p.Name, err, p.Name)
		}
		ts = cfg.TokenSource(ctx, tok)
		email = p.Meta("email")
		user = true
	default:
		return nil, fmt.Errorf("unknown gcp login method %q in profile %q", method, p.Name)
	}
	c, err := newClient(ctx, project, email, method, clientOptions(ts)...)
	if err != nil {
		return nil, err
	}
	c.ts, c.userCreds = ts, user
	c.cov.profile, c.cov.disabled = p.Name, disabledProjects(p.Metadata)
	return c, nil
}

// oauthFromSecret rebuilds the OAuth config and token of a stored account.
// The client is the one stored with the account, or, for an account marked
// as logged in with the built-in client (clientKind "builtin"), the one of
// this binary.
func oauthFromSecret(secret map[string]string, clientKind string) (*oauth2.Config, *oauth2.Token, error) {
	client := oauthClient{ID: secret["client_id"], Secret: secret["client_secret"]}
	rt := secret["refresh_token"]
	if client.ID == "" && clientKind == oauthClientBuiltin {
		if !builtinClient.set() {
			return nil, nil, errors.New("the account uses polyctl's built-in OAuth client, which this build of polyctl does not have")
		}
		client = builtinClient
	}
	if client.ID == "" || rt == "" {
		return nil, nil, errors.New("stored OAuth credentials are incomplete")
	}
	return oauthConfig(client, ""), &oauth2.Token{RefreshToken: rt}, nil
}

// oauthEndpoint is Google's OAuth endpoint; tests point it at a fake.
var oauthEndpoint = google.Endpoint

// oauthConfig is the OAuth configuration of a client, for the login (with
// the redirect URL of the loopback listener) or the token refresh.
func oauthConfig(client oauthClient, redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     client.ID,
		ClientSecret: client.Secret,
		Endpoint:     oauthEndpoint,
		RedirectURL:  redirectURL,
		Scopes:       []string{scopeCloudPlatform, scopeUserinfoEmail},
	}
}
