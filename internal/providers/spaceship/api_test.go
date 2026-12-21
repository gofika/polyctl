package spaceship

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// newTestClient is a client of a fake that holds example.com.
func newTestClient(t *testing.T) (*fakeSpaceship, *client) {
	t.Helper()
	f, srv := newFake(t)
	f.addDomain("example.com")
	return f, (&provider{}).client(srv.URL, testCred)
}

// Every page of the domains is read, at the page size of the API.
func TestListDomainsPages(t *testing.T) {
	f, c := newTestClient(t)
	for i := range 4 {
		f.addDomain(fmt.Sprintf("d%d.example", i))
	}
	c.api.domainPageSize = 2
	got, err := c.api.listDomains(context.Background())
	if err != nil || len(got) != 5 || got[0].Name != "d0.example" || got[4].Name != "example.com" {
		t.Fatalf("listDomains = %v, %v", got, err)
	}
	if calls := f.calls(); !slices.Equal(calls, []string{
		"GET /v1/domains?orderBy=name&skip=0&take=2",
		"GET /v1/domains?orderBy=name&skip=2&take=2",
		"GET /v1/domains?orderBy=name&skip=4&take=2",
	}) {
		t.Errorf("requests: %v", calls)
	}
	f.forget()
	c.api.domainPageSize = domainPageSize
	if _, err := c.api.listDomains(context.Background()); err != nil || len(f.calls()) != 1 {
		t.Errorf("a full page is one request of %d: %v, %v", domainPageSize, f.calls(), err)
	}
}

// A domain that moves to the next page while the pages are read, as after a
// registration, is listed once.
func TestListDomainsMovingBetweenPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		items := []object{{"name": "a.example"}, {"name": "b.example"}}
		if r.URL.Query().Get("skip") != "0" {
			items = []object{{"name": "b.example"}, {"name": "c.example"}}
		}
		answer(w, http.StatusOK, object{"items": items, "total": 4})
	}))
	defer srv.Close()
	got, err := newAPI(srv.URL, testCred).listDomains(t.Context())
	var names []string
	for _, d := range got {
		names = append(names, d.Name)
	}
	if err != nil || strings.Join(names, " ") != "a.example b.example c.example" {
		t.Errorf("listDomains = %v, %v", names, err)
	}
}

func TestListRecordsPages(t *testing.T) {
	f, c := newTestClient(t)
	var recs []string
	for i := range 5 {
		recs = append(recs, fmt.Sprintf(`{"type":"A","name":"h%d","address":"203.0.113.%d","ttl":600}`, i, i))
	}
	f.setRecords("example.com", recs...)
	c.api.recordPageSize = 2
	got, err := c.api.listRecords(context.Background(), "example.com")
	if err != nil || len(got) != 5 || got[4].Name != "h4" {
		t.Fatalf("listRecords = %v, %v", got, err)
	}
	if n := len(f.calls()); n != 3 {
		t.Errorf("%d requests, want 3: %v", n, f.calls())
	}
	f.forget()
	f.setRecords("example.com")
	c.api.recordPageSize = recordPageSize
	if got, err := c.api.listRecords(context.Background(), "example.com"); err != nil || len(got) != 0 || len(f.calls()) != 1 {
		t.Errorf("an empty zone: %v, %v, %v", got, err, f.calls())
	}
}

// More records than a request takes are written and deleted in several.
func TestWritesInBatches(t *testing.T) {
	f, c := newTestClient(t)
	var recs []apiRecord
	for i := range writeBatch + 1 {
		recs = append(recs, apiRecord{Type: "A", Name: fmt.Sprintf("h%d", i), TTL: 600, Fields: map[string]string{"address": "203.0.113.1"}})
	}
	ctx := context.Background()
	if err := c.api.putRecords(ctx, "example.com", recs, false); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(f.list("example.com"), "\n") + 1; n != len(recs) || len(f.writes()) != 2 {
		t.Errorf("%d records of %d in %d requests", n, len(recs), len(f.writes()))
	}
	if err := c.api.deleteRecords(ctx, "example.com", recs); err != nil || f.list("example.com") != "" || len(f.writes()) != 4 {
		t.Errorf("delete: %v, %d requests, left %q", err, len(f.writes()), f.list("example.com"))
	}
	// Nothing to write is no request.
	f.forget()
	if err := errors.Join(c.api.putRecords(ctx, "example.com", nil, false), c.api.deleteRecords(ctx, "example.com", nil)); err != nil || len(f.calls()) != 0 {
		t.Errorf("nothing to write: %v, %v", err, f.calls())
	}
}

// An error of Spaceship says what was asked for, what Spaceship said and
// which scope a key lacks; its status decides the exit code.
func TestErrors(t *testing.T) {
	ctx := context.Background()
	f, c := newTestClient(t)
	bad := (&provider{}).client(c.api.http.BaseURL, credentials{key: testKey, secret: "other"})
	for _, tc := range []struct {
		name string
		err  func() error
		is   error
		code string
		want string
	}{
		{"a wrong secret", func() error { _, err := bad.Verify(ctx); return err }, platform.ErrUnauthorized, "application.auth.unauthorized",
			"spaceship: list domains: HTTP 401: Unauthorized"},
		{"an unknown domain", func() error { _, err := c.GetDomain(ctx, "gone.example"); return err }, platform.ErrNotFound, "business.notFound.userDomainNotFound",
			"spaceship: get domain gone.example: HTTP 404: Domain 'gone.example' not found for User 'user1'"},
		{"the records of an unknown domain", func() error { _, err := c.ListRecords(ctx, "gone.example"); return err }, platform.ErrNotFound, "business.notFound",
			"spaceship: list the records of gone.example: HTTP 404: SOA record for domain gone.example not found"},
		{"a refused record", func() error {
			return c.api.putRecords(ctx, "example.com", []apiRecord{{Type: "A", Name: "www", TTL: 30, Fields: map[string]string{"address": "203.0.113.1"}}}, false)
		}, nil, "business.validation", "spaceship: write records of example.com: HTTP 422: Validation failed; items[0]: ttl must be between 60 and 3600"},
	} {
		err := tc.err()
		var ae *apiError
		if !errors.As(err, &ae) || err.Error() != tc.want || ae.ErrorCode() != tc.code || tc.is != nil && !errors.Is(err, tc.is) {
			t.Errorf("%s: %v (code %q), want %q (code %q)", tc.name, err, ae.ErrorCode(), tc.want, tc.code)
		}
	}

	// Each request names the scope it needs.
	f.scopes = nil
	for scope, do := range map[string]func() error{
		scopeDomainsRead:     func() error { _, err := c.ListDomains(ctx); return err },
		scopeDomainsWrite:    func() error { return c.SetAutoRenew(ctx, "example.com", true) },
		scopeDomainsTransfer: func() error { return c.SetLocked(ctx, "example.com", false) },
		scopeRecordsRead:     func() error { _, err := c.ListRecords(ctx, "example.com"); return err },
		scopeRecordsWrite:    func() error { return c.DeleteRecord(ctx, "example.com", "example.com|A|www|203.0.113.1") },
	} {
		err := do()
		if !errors.Is(err, platform.ErrForbidden) || errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "the API key needs the scope "+scope+"; keys are made at "+keysURL) {
			t.Errorf("without %s: %v", scope, err)
		}
	}
	if err := c.SetNameservers(ctx, "example.com", []string{"ns1.example.net", "ns2.example.net"}); err == nil || !strings.Contains(err.Error(), "needs the scope "+scopeDomainsWrite) {
		t.Errorf("SetNameservers without its scope: %v", err)
	}
	if _, err := c.CheckAvailable(ctx, []string{"free.com"}, t.Logf); err == nil || !strings.Contains(err.Error(), "needs the scope "+scopeDomainsRead) {
		t.Errorf("CheckAvailable without its scope: %v", err)
	}
}

// A write that failed on the side of Spaceship may have been carried out; one
// Spaceship refused was not.
func TestErrorCodeTellsWhetherAWriteHappened(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   string
	}{
		{http.StatusUnprocessableEntity, "business.validation", "business.validation"},
		{http.StatusUnprocessableEntity, "", "HTTP 422"},
		{http.StatusInternalServerError, "infrastructure.down", ""},
		{http.StatusBadGateway, "", ""},
	} {
		err := &apiError{Status: tc.status, Code: tc.code}
		if got := err.ErrorCode(); got != tc.want {
			t.Errorf("%d %q: code %q, want %q", tc.status, tc.code, got, tc.want)
		}
		if unknown := platform.OutcomeUnknown(err); unknown != (tc.want == "") {
			t.Errorf("%d %q: OutcomeUnknown = %v", tc.status, tc.code, unknown)
		}
	}
}

// Spaceship answers few requests for one domain in five minutes. When it has
// had enough, the domain is looked up in the list of all instead of waiting.
func TestGetDomainWithoutWaiting(t *testing.T) {
	f, c := newTestClient(t)
	f.addDomain("other.example")
	limit := refusal{call: "GET /v1/domains/example.com", status: http.StatusTooManyRequests, code: "application.rateLimit", detail: "Too many requests", retryAfter: "300"}
	f.refuse(limit)
	d, err := c.GetDomain(context.Background(), "Example.com.")
	if err != nil || d.Name != "example.com" || len(d.Nameservers) != 2 {
		t.Fatalf("GetDomain = %+v, %v", d, err)
	}
	if calls := f.calls(); len(calls) != 2 || calls[0] != "GET /v1/domains/example.com" || !strings.HasPrefix(calls[1], "GET /v1/domains?") {
		t.Errorf("requests: %v", calls)
	}
	// A domain the list does not hold is none of the account.
	limit.call = "GET /v1/domains/gone.example"
	f.refuse(limit)
	if _, err := c.GetDomain(context.Background(), "gone.example"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("a domain of another account: %v", err)
	}
}

// A 429 is refused before the request is carried out, so a write waits and
// is sent again, too.
func TestWriteWaitsForTheRateLimit(t *testing.T) {
	f, c := newTestClient(t)
	f.refuse(refusal{call: "PUT /v1/domains/example.com/autorenew", times: 1, status: http.StatusTooManyRequests, retryAfter: "1"})
	if err := c.SetAutoRenew(context.Background(), "example.com", true); err != nil || len(f.writes()) != 2 || f.domains["example.com"]["autoRenew"] != true {
		t.Errorf("SetAutoRenew: %v, writes %v", err, f.writes())
	}
}
