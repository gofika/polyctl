// Package spaceship implements the Spaceship provider: API key
// authentication, registrar operations, the DNS zone Spaceship keeps for
// every domain, and the `polyctl spaceship` native command tree.
package spaceship

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func init() { platform.Register(&provider{}) }

// Profile storage layout. The secret and the login options share their names:
//
//	api_key    the API key
//	api_secret its secret
//
// Metadata (config.yaml, non-sensitive):
//
//	key_prefix first characters of the API key
//	base_url   only when overridden with --set base_url=... (custom endpoint)
const (
	optKey      = "api_key"
	optSecret   = "api_secret"
	metaKeyPref = "key_prefix"
	metaBaseURL = "base_url"
)

type provider struct {
	// written is shared by the clients of a run (see settings).
	written settings
}

func (*provider) ID() platform.ID     { return platform.Spaceship }
func (*provider) DisplayName() string { return "Spaceship" }

func (*provider) LoginSummary() string { return "API key and secret" }

func (*provider) LoginHelp() string {
	return `Methods:
  An API key and its secret. Create the key at
  ` + keysURL + `

Options (--set key=value):
  api_key=<key>   the API key
  api_secret=-    read the API secret from stdin
  base_url=<url>  another API endpoint

An API key does what its scopes allow. Tick these for what polyctl does:
  ` + scopeDomainsRead + `      list domains, check names and prices; the login
                    needs it
  ` + scopeDomainsWrite + `     set nameservers and the automatic renewal
  ` + scopeDomainsTransfer + `  lock and unlock a domain
  ` + scopeRecordsRead + `   list DNS records
  ` + scopeRecordsWrite + `  change DNS records

On a terminal:
  The login asks for the key and the secret.

In scripts:
  Pass --set api_key=<key> and --set api_secret=-.`
}

// LoginExample is the Example of `auth login spaceship --help`.
func (*provider) LoginExample() string {
	return `  # on a terminal: the login asks for the key and the secret
  polyctl auth login spaceship

  # in a script: the API secret on stdin
  echo "$SECRET" | polyctl auth login spaceship --set api_key="$KEY" \
    --set api_secret=-`
}

// LoginOptions lists the --set keys of the login (see LoginHelp).
func (*provider) LoginOptions() []string { return []string{optKey, optSecret, metaBaseURL} }

// RecordTypes are the record types Spaceship can write: all those its record
// API knows.
func (*provider) RecordTypes() []string {
	return []string{"A", "AAAA", "CNAME", "ALIAS", "MX", "NS", "TXT", "SRV", "CAA", "PTR", "HTTPS", "SVCB", "TLSA"}
}

var _ platform.RecordTyper = (*provider)(nil)

var _ platform.OwnerAccounter = (*provider)(nil)

// OwnerAccount names the Spaceship account of the login by its API key, "key
// abc123": the API does not say whose key it is, and its first characters
// tell two logins apart.
func (*provider) OwnerAccount(meta map[string]string, _ platform.ResourceType, _, _ string, _ []byte) platform.Owner {
	if meta[metaKeyPref] == "" {
		return platform.Owner{}
	}
	return platform.Owner{ID: "key " + meta[metaKeyPref]}
}

func (*provider) ResourceTypes() []platform.ResourceType {
	return []platform.ResourceType{platform.ResDomain, platform.ResZone, platform.ResDNSRecord}
}

// Login collects an API key and its secret and verifies them. The
// interactive flow asks for what --set did not give; the non-interactive
// flow asks nothing and reads nothing: a missing value is a usage error
// naming its --set key.
func (p *provider) Login(ctx context.Context, in platform.LoginInput) (*platform.LoginResult, error) {
	cred := credentials{key: strings.TrimSpace(in.Opt(optKey, "")), secret: strings.TrimSpace(in.Opt(optSecret, ""))}
	if !cred.complete() {
		if !in.Interactive {
			var missing []string
			if cred.key == "" {
				missing = append(missing, "--set "+optKey+"=<key>")
			}
			if cred.secret == "" {
				missing = append(missing, "--set "+optSecret+"=- (the API secret on stdin)")
			}
			return nil, app.UsageErrf("spaceship login needs an API key and its secret: pass %s (create a key at %s)", strings.Join(missing, " and "), keysURL)
		}
		if err := ask(ctx, in, &cred); err != nil {
			return nil, err
		}
	}
	baseURL := strings.TrimRight(in.Opt(metaBaseURL, in.Existing[metaBaseURL]), "/")
	_, total, err := p.client(baseURL, cred).api.domainsPage(ctx, 1, 0)
	if err != nil {
		return nil, fmt.Errorf("verify Spaceship credentials: %w", err)
	}
	meta := map[string]string{metaKeyPref: cred.prefix()}
	if baseURL != "" {
		meta[metaBaseURL] = baseURL
	}
	return &platform.LoginResult{
		Secret:   map[string]string{optKey: cred.key, optSecret: cred.secret},
		Metadata: meta,
		Label:    fmt.Sprintf("Spaceship, %s (%s)", cred.label(), output.CountOrNo(total, "domain", "domains", "domains in account")),
	}, nil
}

// ask asks for what cred lacks, after saying where the key is made.
func ask(ctx context.Context, in platform.LoginInput, cred *credentials) error {
	fmt.Fprintf(in.Stderr, "Create a Spaceship API key with the scopes %s at:\n  %s\n",
		strings.Join([]string{scopeDomainsRead, scopeDomainsWrite, scopeDomainsTransfer, scopeRecordsRead, scopeRecordsWrite}, ", "), keysURL)
	if in.MayOpenBrowser() {
		if err := in.OpenBrowser(keysURL); err != nil {
			fmt.Fprintf(in.Stderr, "could not open a browser (%v); open the URL above manually\n", err)
		}
	}
	var err error
	io := in.IO(ctx)
	if cred.key == "" {
		if cred.key, err = io.RequiredSecret("API key"); err != nil {
			return err
		}
	}
	if cred.secret == "" {
		if cred.secret, err = io.RequiredSecret("API secret"); err != nil {
			return err
		}
	}
	return nil
}

// Open creates an authenticated client for the profile.
func (p *provider) Open(_ context.Context, prof platform.Profile) (platform.Client, error) {
	cred := credentials{key: prof.Secret[optKey], secret: prof.Secret[optSecret]}
	if !cred.complete() {
		return nil, fmt.Errorf("%w: profile %q has no Spaceship API key and secret stored (run `polyctl auth login spaceship --profile %s`)", platform.ErrUnauthorized, prof.Name, prof.Name)
	}
	return p.client(prof.Meta(metaBaseURL), cred), nil
}

func (p *provider) client(baseURL string, cred credentials) *client {
	return &client{api: newAPI(baseURL, cred), cred: cred, written: &p.written, account: baseURL + "|" + cred.key}
}

// credentials are an API key and its secret.
type credentials struct{ key, secret string }

func (c credentials) complete() bool { return c.key != "" && c.secret != "" }

// keyPrefixLen is how much of an API key tells two of them apart. The key is
// not secret without its secret.
const keyPrefixLen = 6

func (c credentials) prefix() string { return c.key[:min(len(c.key), keyPrefixLen)] }

func (c credentials) label() string { return "API key " + c.prefix() + "..." }

// settings are the domain settings this run of polyctl wrote. Spaceship can
// answer with the former value for a moment after a write, also to the next
// client of the run (the one that brings the inventory up to date), so what
// was written is put over what is read.
type settings struct {
	mu sync.Mutex
	// byDomain is keyed by the account of a client and the domain.
	byDomain map[string]setting
}

// setting is what was written of one domain, nil where nothing was.
type setting struct {
	autoRenew, locked *bool
	nameservers       *apiNameservers
}

// note records a setting written.
func (s *settings) note(account, domain string, change func(*setting)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byDomain == nil {
		s.byDomain = map[string]setting{}
	}
	key := account + "|" + domain
	v := s.byDomain[key]
	change(&v)
	s.byDomain[key] = v
}

// over puts what was written of d over it.
func (s *settings) over(account string, d *apiDomain) {
	s.mu.Lock()
	v := s.byDomain[account+"|"+d.Name]
	s.mu.Unlock()
	if v.autoRenew != nil {
		d.AutoRenew = v.autoRenew
	}
	if v.nameservers != nil {
		d.Nameservers = v.nameservers
	}
	if v.locked != nil {
		d.EPPStatuses = slices.DeleteFunc(append([]string{}, d.EPPStatuses...), func(s string) bool { return s == eppTransferLock })
		if *v.locked {
			d.EPPStatuses = append(d.EPPStatuses, eppTransferLock)
		}
	}
}
