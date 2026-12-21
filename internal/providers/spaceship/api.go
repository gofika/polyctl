package spaceship

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/httpx"
	"github.com/gofika/polyctl/internal/platform"
)

const (
	defaultBaseURL = "https://spaceship.dev/api"
	// keysURL is where the API keys of an account are made.
	keysURL = "https://www.spaceship.com/application/api-manager/"

	// The most items the API takes or gives at once: domains and records of
	// a page, records of a write, names of a check.
	domainPageSize = 100
	recordPageSize = 500
	writeBatch     = 500
	checkBatch     = 20
)

// The scopes of an API key that polyctl uses.
const (
	scopeDomainsRead     = "domains:read"
	scopeDomainsWrite    = "domains:write"
	scopeDomainsTransfer = "domains:transfer"
	scopeRecordsRead     = "dnsrecords:read"
	scopeRecordsWrite    = "dnsrecords:write"
)

// api is a thin wrapper over the Spaceship REST API (v1).
type api struct {
	http           *httpx.Client
	domainPageSize int
	recordPageSize int
}

// newAPI builds the client. The key and its secret are two headers of every
// request. A 429 is retried after the delay it announces (httpx.Client.Do
// does that): the settings of one domain take five requests of a kind per
// five minutes.
func newAPI(baseURL string, cred credentials) *api {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &api{
		http: httpx.New(baseURL, func(r *http.Request) {
			r.Header.Set("X-API-Key", cred.key)
			r.Header.Set("X-API-Secret", cred.secret)
		}),
		domainPageSize: domainPageSize,
		recordPageSize: recordPageSize,
	}
}

// apiDomain is a domain of the account, in lists and alone. The contacts are
// not read.
type apiDomain struct {
	Name               string          `json:"name"`
	UnicodeName        string          `json:"unicodeName"`
	IsPremium          bool            `json:"isPremium"`
	AutoRenew          *bool           `json:"autoRenew"`
	RegistrationDate   string          `json:"registrationDate"`
	ExpirationDate     string          `json:"expirationDate"`
	LifecycleStatus    string          `json:"lifecycleStatus"`
	VerificationStatus string          `json:"verificationStatus"`
	EPPStatuses        []string        `json:"eppStatuses"`
	Suspensions        []apiSuspension `json:"suspensions"`
	PrivacyProtection  *apiPrivacy     `json:"privacyProtection"`
	Nameservers        *apiNameservers `json:"nameservers"`
}

type apiSuspension struct {
	ReasonCode string `json:"reasonCode"`
}

type apiPrivacy struct {
	Level string `json:"level"`
}

// apiNameservers are the nameservers of a domain: Spaceship's own ("basic",
// set without hosts) or others ("custom").
type apiNameservers struct {
	Provider string   `json:"provider"`
	Hosts    []string `json:"hosts,omitempty"`
}

// apiAvailability is the answer about one name of an availability check.
type apiAvailability struct {
	Domain string `json:"domain"`
	Result string `json:"result"`
}

// apiPricing is what the operations on one domain name cost, or why that is
// not known (ErrorCode).
type apiPricing struct {
	Domain     string                      `json:"domain"`
	PriceClass string                      `json:"priceClass"`
	Prices     map[string][]apiPeriodPrice `json:"prices"`
	ErrorCode  string                      `json:"errorCode"`
}

type apiPeriodPrice struct {
	// Period is nil for an operation that has none.
	Period *apiPeriod `json:"period"`
	Price  struct {
		Final   apiMoney `json:"finalPrice"`
		Regular apiMoney `json:"regularPrice"`
	} `json:"priceInDefaultCurrency"`
}

type apiPeriod struct {
	Value int    `json:"value"`
	Unit  string `json:"unit"`
}

type apiMoney struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

// apiError is a decoded Spaceship error response.
type apiError struct {
	What   string
	Status int
	// Code is the spaceship-error-code header of the response.
	Code   string
	Detail string
	Fields []apiErrorField
	// Scope is the scope of the API key the request needs.
	Scope string
}

type apiErrorField struct {
	Field   string `json:"field"`
	Details string `json:"details"`
}

func (e *apiError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "spaceship: %s: HTTP %d", e.What, e.Status)
	if e.Detail != "" {
		b.WriteString(": " + e.Detail)
	}
	for _, f := range e.Fields {
		fmt.Fprintf(&b, "; %s: %s", f.Field, f.Details)
	}
	if e.Status == http.StatusForbidden && e.Scope != "" {
		fmt.Fprintf(&b, " (the API key needs the scope %s; keys are made at %s)", e.Scope, keysURL)
	}
	return b.String()
}

// Unwrap maps the status to the platform sentinels. A 403 is a key without
// the scope of the request: it is valid, so logging in again with it does
// not help.
func (e *apiError) Unwrap() error {
	switch e.Status {
	case http.StatusUnauthorized:
		return platform.ErrUnauthorized
	case http.StatusForbidden:
		return platform.ErrForbidden
	case http.StatusNotFound:
		return platform.ErrNotFound
	}
	return nil
}

// ErrorCode is the code of a request Spaceship refused, "" after a failure
// on its side, when a write may have been carried out
// (platform.OutcomeUnknown).
func (e *apiError) ErrorCode() string {
	switch {
	case e.Status >= 500:
		return ""
	case e.Code != "":
		return e.Code
	}
	return "HTTP " + strconv.Itoa(e.Status)
}

// wrapErr says what a failed request was for and decodes the answer of
// Spaceship; scope is the scope the request needs.
func wrapErr(err error, what, scope string) error {
	if err == nil {
		return nil
	}
	var he *httpx.Error
	if !errors.As(err, &he) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("spaceship: %s: %w", what, err)
	}
	ae := &apiError{What: what, Status: he.Status, Code: he.Header.Get("spaceship-error-code"), Scope: scope}
	var body struct {
		Detail string `json:"detail"`
		// Data lists the fields that are wrong; of an error that is about
		// none it is an empty object.
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal([]byte(he.Body), &body) == nil {
		ae.Detail = strings.TrimSuffix(body.Detail, ".")
		var fields []apiErrorField
		if json.Unmarshal(body.Data, &fields) == nil {
			ae.Fields = fields
		}
	}
	return ae
}

// hasStatus reports whether err is an answer of Spaceship with one of the
// statuses.
func hasStatus(err error, statuses ...int) bool {
	var ae *apiError
	return errors.As(err, &ae) && slices.Contains(statuses, ae.Status)
}

func domainPath(domain string, more ...string) string {
	return strings.Join(append([]string{"/v1/domains", url.PathEscape(domain)}, more...), "/")
}

func recordsPath(domain string) string { return "/v1/dns/records/" + url.PathEscape(domain) }

func page(take, skip int) url.Values {
	return url.Values{"take": {strconv.Itoa(take)}, "skip": {strconv.Itoa(skip)}}
}

// domainsPage reads up to take domains after the first skip ones, and how
// many the account holds.
func (a *api) domainsPage(ctx context.Context, take, skip int) ([]apiDomain, int, error) {
	q := page(take, skip)
	q.Set("orderBy", "name")
	var out struct {
		Items []apiDomain `json:"items"`
		Total int         `json:"total"`
	}
	if err := a.http.Get(ctx, "/v1/domains", q, &out); err != nil {
		return nil, 0, wrapErr(err, "list domains", scopeDomainsRead)
	}
	return out.Items, out.Total, nil
}

// listDomains reads every domain of the account.
func (a *api) listDomains(ctx context.Context) ([]apiDomain, error) {
	var out []apiDomain
	seen := map[string]bool{}
	for skip := 0; ; {
		items, total, err := a.domainsPage(ctx, a.domainPageSize, skip)
		if err != nil {
			return nil, err
		}
		for _, d := range items {
			d.Name = platform.NormalizeDomain(d.Name)
			if d.Name == "" || seen[d.Name] {
				continue
			}
			seen[d.Name] = true
			out = append(out, d)
		}
		if skip += len(items); len(items) == 0 || skip >= total {
			return out, nil
		}
	}
}

// getDomain reads one domain. Spaceship answers five such requests per
// domain in five minutes; after that the domain is looked up in the list of
// all, which has a limit of its own, rather than waited for.
func (a *api) getDomain(ctx context.Context, domain string) (*apiDomain, error) {
	once := *a.http
	once.NoWait = true
	var out apiDomain
	err := wrapErr(once.Get(ctx, domainPath(domain), nil, &out), "get domain "+domain, scopeDomainsRead)
	if hasStatus(err, http.StatusTooManyRequests) {
		all, lerr := a.listDomains(ctx)
		if lerr != nil {
			return nil, lerr
		}
		for _, d := range all {
			if d.Name == domain {
				return &d, nil
			}
		}
		return nil, fmt.Errorf("%w: domain %s is not in the Spaceship account", platform.ErrNotFound, domain)
	}
	if err != nil {
		return nil, err
	}
	if out.Name = platform.NormalizeDomain(out.Name); out.Name == "" {
		out.Name = domain
	}
	return &out, nil
}

// setNameservers sets the nameservers of a domain.
func (a *api) setNameservers(ctx context.Context, domain string, ns apiNameservers) error {
	err := a.http.Do(ctx, http.MethodPut, domainPath(domain, "nameservers"), nil, ns, nil)
	return wrapErr(err, "set the nameservers of "+domain, scopeDomainsWrite)
}

// setAutoRenew switches the automatic renewal of a domain.
func (a *api) setAutoRenew(ctx context.Context, domain string, on bool) error {
	err := a.http.Do(ctx, http.MethodPut, domainPath(domain, "autorenew"), nil, map[string]bool{"isEnabled": on}, nil)
	return wrapErr(err, "set the automatic renewal of "+domain, scopeDomainsWrite)
}

// setLocked switches the transfer lock of a domain.
func (a *api) setLocked(ctx context.Context, domain string, locked bool) error {
	err := a.http.Do(ctx, http.MethodPut, domainPath(domain, "transfer", "lock"), nil, map[string]bool{"isLocked": locked}, nil)
	return wrapErr(err, "set the transfer lock of "+domain, scopeDomainsTransfer)
}

// available asks whether up to checkBatch names can be registered.
func (a *api) available(ctx context.Context, names []string) ([]apiAvailability, error) {
	var out struct {
		Domains []apiAvailability `json:"domains"`
	}
	if err := a.http.Do(ctx, http.MethodPost, "/v1/domains/available", nil, map[string][]string{"domains": names}, &out); err != nil {
		return nil, wrapErr(err, "check the availability of "+strings.Join(names, ", "), scopeDomainsRead)
	}
	return out.Domains, nil
}

// pricing asks what up to checkBatch names cost.
func (a *api) pricing(ctx context.Context, names []string) ([]apiPricing, error) {
	var out struct {
		Domains []apiPricing `json:"domains"`
	}
	if err := a.http.Do(ctx, http.MethodPost, "/v1/domains/pricing/query", nil, map[string][]string{"domains": names}, &out); err != nil {
		return nil, wrapErr(err, "get the prices of "+strings.Join(names, ", "), scopeDomainsRead)
	}
	return out.Domains, nil
}

// listRecords reads every record of the zone of a domain.
func (a *api) listRecords(ctx context.Context, domain string) ([]apiRecord, error) {
	var out []apiRecord
	for {
		q := page(a.recordPageSize, len(out))
		q.Set("orderBy", "type")
		var resp struct {
			Items []apiRecord `json:"items"`
			Total int         `json:"total"`
		}
		if err := a.http.Get(ctx, recordsPath(domain), q, &resp); err != nil {
			return nil, wrapErr(err, "list the records of "+domain, scopeRecordsRead)
		}
		out = append(out, resp.Items...)
		if len(resp.Items) == 0 || len(out) >= resp.Total {
			return out, nil
		}
	}
}

// putRecords adds recs to the zone of a domain; of a record that is there
// already only the TTL is changed, and the other records stay. Spaceship
// refuses a record that cannot stand beside the ones the name has, which
// force switches off: it is for records that are there already.
func (a *api) putRecords(ctx context.Context, domain string, recs []apiRecord, force bool) error {
	for batch := range slices.Chunk(recs, writeBatch) {
		body := struct {
			Force bool        `json:"force,omitempty"`
			Items []apiRecord `json:"items"`
		}{force, batch}
		if err := a.http.Do(ctx, http.MethodPut, recordsPath(domain), nil, body, nil); err != nil {
			return wrapErr(err, "write records of "+domain, scopeRecordsWrite)
		}
	}
	return nil
}

// deleteRecords deletes recs, which are told by their type, name and value.
func (a *api) deleteRecords(ctx context.Context, domain string, recs []apiRecord) error {
	for batch := range slices.Chunk(recs, writeBatch) {
		body := make([]apiRecord, len(batch))
		for i, r := range batch {
			r.TTL = 0
			body[i] = r
		}
		if err := a.http.Do(ctx, http.MethodDelete, recordsPath(domain), nil, body, nil); err != nil {
			return wrapErr(err, "delete records of "+domain, scopeRecordsWrite)
		}
	}
	return nil
}
