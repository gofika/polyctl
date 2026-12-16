package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// R2: the buckets of an account and the custom domains bound to them.
//
// The custom domain endpoints use camelCase JSON keys (zoneId, zoneName,
// minTLS) in requests and responses. A snake_case key in a request is
// silently ignored by the API, so requests are only ever written in
// camelCase.

const (
	// r2PublicHost is the target of the CNAME record Cloudflare creates in
	// the zone when a custom domain is bound to a bucket.
	r2PublicHost = "public.r2.dev"
	// r2BucketsPerPage is the page size of the bucket listing.
	r2BucketsPerPage = 1000
	// jurisdictionHeader selects the R2 jurisdiction (eu, fedramp) of a
	// request; without it the default jurisdiction is addressed.
	jurisdictionHeader = "cf-r2-jurisdiction"
)

// Cloudflare error codes of the R2 endpoints.
const (
	codeR2NoSuchBucket   = 10006 // The specified bucket does not exist. (404)
	codeR2DomainInUse    = 10052 // Domain already in use. (409)
	codeR2DomainNotFound = 10053 // Domain not found. (404)
	codeR2InvalidZone    = 10051 // The specified zone id is not valid. (400)
	codeR2ZoneNotFound   = 10057 // The zone for this domain was not found ... (400)
)

// minTLSValues are the minimum TLS versions the API accepts.
var minTLSValues = []string{"1.0", "1.1", "1.2", "1.3"}

type r2Bucket struct {
	Name         string `json:"name"`
	CreationDate string `json:"creation_date,omitempty"`
	// Location, StorageClass and Jurisdiction are only returned when one
	// bucket is read, not by the listing.
	Location     string `json:"location,omitempty"`
	StorageClass string `json:"storage_class,omitempty"`
	Jurisdiction string `json:"jurisdiction,omitempty"`
}

type r2DomainStatus struct {
	Ownership string `json:"ownership,omitempty"`
	SSL       string `json:"ssl,omitempty"`
}

// r2CustomDomain is a custom domain as the API returns it. MinTLS and
// Ciphers are only present once they have been set; the creation answer
// has no status and no zoneName.
type r2CustomDomain struct {
	Domain   string          `json:"domain"`
	Enabled  bool            `json:"enabled"`
	ZoneID   string          `json:"zoneId,omitempty"`
	ZoneName string          `json:"zoneName,omitempty"`
	MinTLS   string          `json:"minTLS,omitempty"`
	Ciphers  []string        `json:"ciphers,omitempty"`
	Status   *r2DomainStatus `json:"status,omitempty"`
}

// r2AttachBody is the body of the creation of a custom domain; the API
// requires zoneId.
type r2AttachBody struct {
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
	ZoneID  string `json:"zoneId"`
	MinTLS  string `json:"minTLS,omitempty"`
}

// r2UpdateBody is a partial update: the fields left out keep their value.
type r2UpdateBody struct {
	Enabled *bool  `json:"enabled,omitempty"`
	MinTLS  string `json:"minTLS,omitempty"`
}

// withJurisdiction returns the API with every request scoped to an R2
// jurisdiction; "" returns a unchanged.
func (a *api) withJurisdiction(j string) *api {
	if j == "" {
		return a
	}
	h := *a.http
	prepare := h.Prepare
	h.Prepare = func(r *http.Request) {
		if prepare != nil {
			prepare(r)
		}
		r.Header.Set(jurisdictionHeader, j)
	}
	c := *a
	c.http = &h
	return &c
}

func r2BucketsPath(accountID string) string {
	return "/accounts/" + url.PathEscape(accountID) + "/r2/buckets"
}

func r2DomainsPath(accountID, bucket string) string {
	return r2BucketsPath(accountID) + "/" + url.PathEscape(bucket) + "/domains/custom"
}

// listBuckets reads every page of the bucket listing (cursor paging: the
// last page carries no cursor). nameContains narrows the listing to names
// containing it.
func (a *api) listBuckets(ctx context.Context, accountID, nameContains string) ([]r2Bucket, error) {
	var all []r2Bucket
	cursor := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q := url.Values{}
		q.Set("per_page", strconv.Itoa(r2BucketsPerPage))
		if nameContains != "" {
			q.Set("name_contains", nameContains)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var res struct {
			Buckets []r2Bucket `json:"buckets"`
		}
		info, err := a.do(ctx, http.MethodGet, r2BucketsPath(accountID), q, nil, &res)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Buckets...)
		if info == nil || info.Cursor == "" || info.Cursor == cursor || len(res.Buckets) == 0 {
			return all, nil
		}
		cursor = info.Cursor
	}
}

func (a *api) getBucket(ctx context.Context, accountID, bucket string) (*r2Bucket, error) {
	var b r2Bucket
	if _, err := a.do(ctx, http.MethodGet, r2BucketsPath(accountID)+"/"+url.PathEscape(bucket), nil, nil, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (a *api) listCustomDomains(ctx context.Context, accountID, bucket string) ([]r2CustomDomain, error) {
	var res struct {
		Domains []r2CustomDomain `json:"domains"`
	}
	if _, err := a.do(ctx, http.MethodGet, r2DomainsPath(accountID, bucket), nil, nil, &res); err != nil {
		return nil, err
	}
	return res.Domains, nil
}

func (a *api) getCustomDomain(ctx context.Context, accountID, bucket, domain string) (*r2CustomDomain, error) {
	var d r2CustomDomain
	if _, err := a.do(ctx, http.MethodGet, r2DomainsPath(accountID, bucket)+"/"+url.PathEscape(domain), nil, nil, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (a *api) attachCustomDomain(ctx context.Context, accountID, bucket string, body r2AttachBody) (*r2CustomDomain, error) {
	var d r2CustomDomain
	if _, err := a.do(ctx, http.MethodPost, r2DomainsPath(accountID, bucket), nil, body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (a *api) updateCustomDomain(ctx context.Context, accountID, bucket, domain string, body r2UpdateBody) (*r2CustomDomain, error) {
	var d r2CustomDomain
	if _, err := a.do(ctx, http.MethodPut, r2DomainsPath(accountID, bucket)+"/"+url.PathEscape(domain), nil, body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// removeCustomDomain unbinds a domain. The API answers 200 also when the
// domain is not bound to the bucket; only a missing bucket is an error.
func (a *api) removeCustomDomain(ctx context.Context, accountID, bucket, domain string) error {
	_, err := a.do(ctx, http.MethodDelete, r2DomainsPath(accountID, bucket)+"/"+url.PathEscape(domain), nil, nil, nil)
	return err
}

// hasCode reports whether err is a Cloudflare API error carrying code.
func hasCode(err error, code int) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	for _, m := range e.Errors {
		if m.Code == code {
			return true
		}
	}
	return false
}

// --- client level ----------------------------------------------------------

// SetPeers implements platform.PeerAware: the other Cloudflare accounts, for
// an R2 bucket that is not in the account of the zone.
func (c *Client) SetPeers(peers func(ctx context.Context) ([]platform.Peer, error)) { c.peers = peers }

// r2Account returns the one account an R2 request goes to when nothing
// names it: the account the client is bound to (the one of --account, or
// another account of the login), else the only enabled account the
// credentials see, else, for credentials that may not list their accounts
// (listRefused), the account the login stores. The account_id an earlier release stored
// as the default of a login of several accounts is not one: several
// enabled accounts are ambiguous.
func (c *Client) r2Account(ctx context.Context) (string, error) {
	stored := c.memo != nil && c.api.accountID == c.memo.def
	if c.api.accountID != "" && (c.api.pinned || !stored) {
		return c.api.accountID, nil
	}
	if c.r2AccountID != "" {
		return c.r2AccountID, nil
	}
	accounts, err := c.api.listAccounts(ctx)
	switch {
	case err == nil:
	case c.api.accountID != "" && listRefused(err):
		// Credentials that may not list their accounts: the stored one.
		return c.api.accountID, nil
	case c.api.accountID != "":
		return "", fmt.Errorf("cloudflare profile %q: listing its accounts: %w", c.profile.Name, err)
	default:
		return "", fmt.Errorf("cloudflare profile %q names no account and cannot list its accounts: %w", c.profile.Name, err)
	}
	var enabled []account
	for _, a := range accounts {
		if c.api.covers(a.ID) {
			enabled = append(enabled, a)
		}
	}
	switch len(enabled) {
	case 0:
		if c.api.accountID != "" {
			return c.api.accountID, nil
		}
		return "", fmt.Errorf("%w: cloudflare profile %q sees no enabled account", platform.ErrNotFound, c.profile.Name)
	case 1:
		c.r2AccountID = enabled[0].ID
		return c.r2AccountID, nil
	}
	return "", fmt.Errorf("%w: cloudflare profile %q sees %d enabled accounts (%s): pass --account <name|id>",
		platform.ErrAmbiguous, c.profile.Name, len(enabled), accountNames(enabled))
}

// listRefused reports a listing of the accounts that Cloudflare refused
// (HTTP 403): credentials without the permission to list accounts answer
// so, some with code 9109. Another failure (a 5xx, a timeout) is not one.
func listRefused(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusForbidden
}

// r2Unusable reports the failure of an account the credentials cannot use
// for R2: R2 is not enabled, the credentials lack the R2 permission, or
// the login has several accounts and names none.
func r2Unusable(err error) bool {
	return errors.Is(err, platform.ErrNotSupported) || errors.Is(err, platform.ErrUnauthorized) ||
		errors.Is(err, platform.ErrForbidden) || errors.Is(err, platform.ErrAmbiguous)
}

// syncBuckets lists the R2 buckets of the enabled accounts (default
// jurisdiction) for the inventory. An account the credentials cannot use
// for R2 (R2 not enabled, no R2 permission) holds no bucket, which one
// note per run says for all of them, as `r2 bucket list` skips it: the
// other types of a sync are not failed for it, and a bucket the inventory
// does not know is still looked up live.
func (c *Client) syncBuckets(ctx context.Context) ([]platform.Resource, error) {
	out, _, err := c.buckets(ctx, true)
	return out, err
}

// bucketResources lists the R2 buckets of the enabled accounts (default
// jurisdiction) as inventory resources. With one account every failure is
// returned; with several, an account that cannot be used for R2 holds no
// bucket (with the note) unless none of them can, and an account that
// fails otherwise keeps its stored rows (a *platform.RegionSyncError).
// left are the accounts that were left out as unusable: they did not
// answer, so a listing does not count them, and another login may list
// them.
func (c *Client) bucketResources(ctx context.Context) (out []platform.Resource, left []string, err error) {
	return c.buckets(ctx, false)
}

// r2UnusableWhy says in a few words why an account cannot be used for R2.
func r2UnusableWhy(err error) string {
	if errors.Is(err, platform.ErrNotSupported) {
		return "R2 is not enabled"
	}
	if scope := missingScope(err); scope != "" {
		return "the browser login lacks the " + scope + " scope"
	}
	return "no R2 permission"
}

func (c *Client) buckets(ctx context.Context, skipUnusable bool) (out []platform.Resource, left []string, err error) {
	ids, err := c.enabledAccounts(ctx)
	if err != nil {
		if skipUnusable && r2Unusable(err) {
			warnf("cloudflare/%s: skipped r2 buckets: %v", c.profile.Name, err)
			return []platform.Resource{}, nil, nil
		}
		return nil, nil, err
	}
	if len(ids) == 0 {
		return []platform.Resource{}, nil, nil
	}
	var (
		unusable []error
		notes    []string
	)
	out, err = c.eachAccount(ctx, ids, func(ctx context.Context, ac *Client) ([]platform.Resource, error) {
		acc := ac.api.accountID
		res, err := c.bucketsOf(ctx, acc)
		if err != nil && r2Unusable(err) && (skipUnusable || len(ids) > 1) {
			unusable = append(unusable, fmt.Errorf("account %s: %w", c.owner(ctx, acc).Full(), err))
			notes = append(notes, fmt.Sprintf("%s: %s", c.owner(ctx, acc).Full(), r2UnusableWhy(err)))
			left = append(left, acc)
			return []platform.Resource{}, nil
		}
		return res, err
	})
	if !skipUnusable && len(unusable) == len(ids) {
		// Not one account can be used for R2: that is the answer of a
		// command that asked for the buckets.
		return nil, left, errors.Join(unusable...)
	}
	if len(notes) > 0 {
		// One line for all of them. It names no command: the account may
		// still hold zones, so disabling it is not the answer.
		warnf("note: cloudflare/%s: R2 is not usable in %s: %s", c.profile.Name, output.Count(len(notes), "account", "accounts"), strings.Join(notes, "; "))
	}
	if out == nil && err == nil {
		out = []platform.Resource{}
	}
	return out, left, err
}

// bucketsOf lists the R2 buckets of one account as inventory resources. The
// name of a bucket is unique in its account only, so the id of a row is
// "<account>/<bucket>" and its parent the account.
func (c *Client) bucketsOf(ctx context.Context, acc string) ([]platform.Resource, error) {
	buckets, err := c.api.listBuckets(ctx, acc, "")
	if err != nil {
		return nil, err
	}
	out := make([]platform.Resource, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, platform.Resource{Type: platform.ResR2Bucket, ID: acc + "/" + b.Name, Name: b.Name, ParentID: acc,
			Data: r2BucketRow{Profile: c.profile.Name, AccountID: acc, Name: b.Name, CreationDate: b.CreationDate}})
	}
	return out, nil
}

// IsR2Record reports whether rec looks like the CNAME of an R2 custom
// domain: a proxied CNAME whose target is an r2.dev host. The bucket is
// named by rec.Meta["r2_bucket"] when Cloudflare created the record.
func IsR2Record(rec platform.Record) bool {
	return strings.EqualFold(rec.Type, "CNAME") && rec.Proxied != nil && *rec.Proxied &&
		strings.Contains(strings.ToLower(rec.Value), "r2.dev")
}

// R2Bucket returns the bucket named in the meta of a record ("" if none).
func R2Bucket(rec platform.Record) string {
	if rec.Meta == nil {
		return ""
	}
	b, _ := rec.Meta["r2_bucket"].(string)
	return strings.TrimSpace(b)
}

var _ platform.RecordUnbinder = (*Client)(nil)
var _ platform.PeerAware = (*Client)(nil)

// Match implements platform.RecordUnbinder for the CNAME records of R2
// custom domains.
func (c *Client) Match(_ platform.Zone, rec platform.Record) (string, bool) {
	if !IsR2Record(rec) {
		return "", false
	}
	if b := R2Bucket(rec); b != "" {
		return "r2 bucket " + b, true
	}
	return "r2 custom domain", true
}

// errR2Managed is the explanation of a record that is left in place.
const errR2Managed = "the CNAME is managed by R2 and cannot be deleted through the DNS API (code 1052)"

// Unbind implements platform.RecordUnbinder: it unbinds the custom domain
// rec.Name from the bucket named in the record's meta, which makes
// Cloudflare delete the record. The account of the zone is tried first. A
// permission failure there stops (it is no sign of the bucket being
// elsewhere); a missing bucket, or another failure, moves on to the other
// Cloudflare accounts, where the domain is unbound only from a bucket that
// lists it (the API reports success for a domain that is not bound).
func (c *Client) Unbind(ctx context.Context, zone platform.Zone, rec platform.Record) (bool, error) {
	bucket := R2Bucket(rec)
	if bucket == "" && zone.ID != "" && rec.ID != "" {
		// A record served from an inventory written before record metadata
		// was kept: read it again for the bucket.
		if cur, err := c.api.getRecord(ctx, zone.ID, rec.ID); err == nil {
			bucket = R2Bucket(toRecord(*cur))
		}
	}
	if bucket == "" {
		return false, fmt.Errorf("no R2 bucket is named in the record (meta.r2_bucket); %s: unbind it in the R2 settings of its bucket", errR2Managed)
	}
	domain := platform.NormalizeDomain(rec.Name)
	acc := ""
	if zone.Extra != nil {
		acc, _ = zone.Extra["account_id"].(string)
	}
	if acc == "" && zone.ID != "" {
		// The zone names no account (the neutral dns commands only know its
		// id): the account that owns the zone is the one to try first.
		if z, err := c.api.getZone(ctx, zone.ID); err == nil {
			acc = z.Account.ID
		}
	}
	if acc == "" {
		var err error
		if acc, err = c.r2Account(ctx); err != nil {
			return false, fmt.Errorf("R2 unbind failed (%v); %s", err, errR2Managed)
		}
	}
	err := c.api.removeCustomDomain(ctx, acc, bucket, domain)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrForbidden) {
		if c.api.oauth == nil {
			return false, fmt.Errorf("R2 unbind failed: the API token of cloudflare/%s has no R2 permission in account %s (%w); %s", c.profile.Name, c.owner(ctx, acc).Full(), err, errR2Managed)
		}
		return false, fmt.Errorf("R2 unbind failed: the browser login of cloudflare/%s may not use R2 in account %s (%w); %s", c.profile.Name, c.owner(ctx, acc).Full(), err, errR2Managed)
	}
	if errors.Is(err, platform.ErrNotSupported) {
		return false, fmt.Errorf("R2 unbind failed: R2 is not enabled on cloudflare/%s, account %s (%w); %s", c.profile.Name, c.owner(ctx, acc).Full(), err, errR2Managed)
	}
	last := err
	// unbindIn unbinds the domain in another account, only from a bucket
	// that lists it.
	tried := map[string]bool{acc: true}
	unbindIn := func(a *api, account string) bool {
		if account == "" || tried[account] {
			return false
		}
		tried[account] = true
		domains, err := a.listCustomDomains(ctx, account, bucket)
		if err != nil {
			if !errors.Is(err, platform.ErrNotFound) {
				last = err
			}
			return false
		}
		if !slices.ContainsFunc(domains, func(d r2CustomDomain) bool { return platform.NormalizeDomain(d.Domain) == domain }) {
			return false
		}
		if err := a.removeCustomDomain(ctx, account, bucket, domain); err != nil {
			last = err
			return false
		}
		return true
	}
	// The other enabled accounts of this login come before the other
	// logins: they need no further credentials.
	if ids, err := c.enabledAccounts(ctx); err == nil {
		for _, id := range ids {
			if unbindIn(c.api, id) {
				return true, nil
			}
		}
	}
	if c.peers != nil {
		peers, perr := c.peers(ctx)
		if perr != nil {
			last = perr
		}
		for _, p := range peers {
			pc, ok := p.Client.(*Client)
			if !ok {
				continue
			}
			ids, err := pc.enabledAccounts(ctx)
			if err != nil {
				continue
			}
			for _, id := range ids {
				if unbindIn(pc.api, id) {
					return true, nil
				}
			}
		}
	}
	if errors.Is(last, platform.ErrNotFound) {
		return false, fmt.Errorf("R2 unbind failed: bucket %q was not found in any cloudflare profile (%w); %s", bucket, last, errR2Managed)
	}
	return false, fmt.Errorf("R2 unbind failed (%w); %s", last, errR2Managed)
}

// --- validation -------------------------------------------------------------

// NormalizeR2Domain checks and normalizes the <domain> of an R2 custom
// domain: lower case, no trailing dot, at least two labels, no wildcard
// (the API fails with an internal error on one) and no spaces.
func NormalizeR2Domain(s string) (string, error) {
	d := platform.NormalizeDomain(s)
	switch {
	case d == "":
		return "", errors.New("the domain is empty")
	case strings.Contains(d, "*"):
		return "", fmt.Errorf("wildcard domains cannot be bound to an R2 bucket: %q", s)
	case strings.ContainsFunc(d, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '/' }):
		return "", fmt.Errorf("invalid domain %q", s)
	case !strings.Contains(d, "."):
		return "", fmt.Errorf("%q is not a fully qualified domain name (cdn.example.com)", s)
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" {
			return "", fmt.Errorf("invalid domain %q", s)
		}
	}
	return d, nil
}

// ValidMinTLS reports whether v is a minimum TLS version the API accepts.
func ValidMinTLS(v string) bool { return slices.Contains(minTLSValues, v) }

// zoneCandidates lists the names a zone of domain may have, longest first,
// down to two labels: cdn.a.example.com, a.example.com, example.com.
func zoneCandidates(domain string) []string {
	labels := strings.Split(domain, ".")
	var out []string
	for i := 0; i+2 <= len(labels); i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// underZone reports whether domain is zone or a name in it.
func underZone(domain, zone string) bool {
	return domain == zone || strings.HasSuffix(domain, "."+zone)
}
