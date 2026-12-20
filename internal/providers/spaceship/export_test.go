package spaceship

import (
	"net/http"
	"testing"
)

// The key and secret the fake accepts.
const (
	TestKey    = testKey
	TestSecret = testSecret
)

// Fake gives the external tests of this package (which run the whole command
// line, and so cannot live in the package itself) the fake Spaceship API.
type Fake struct {
	f   *fakeSpaceship
	URL string
}

// NewFake starts the fake API with one domain.
func NewFake(t *testing.T, domain string) *Fake {
	t.Helper()
	f, srv := newFake(t)
	f.addDomain(domain)
	return &Fake{f: f, URL: srv.URL}
}

// AddDomain adds a domain, with the nameservers of Spaceship without ns.
func (x *Fake) AddDomain(name string, ns ...string) { x.f.addDomain(name, ns...) }

// SetRecords sets the records of a domain, written in JSON as the API gives
// them.
func (x *Fake) SetRecords(domain string, recs ...string) { x.f.setRecords(domain, recs...) }

// Records lists the records of a domain, "TYPE name field=value... ttl",
// sorted, a line each.
func (x *Fake) Records(domain string) string { return x.f.list(domain) }

// Forget drops the requests so far.
func (x *Fake) Forget() { x.f.forget() }

// Calls is the number of requests so far.
func (x *Fake) Calls() int { return len(x.f.calls()) }

// Writes lists the requests so far that change something, "METHOD path
// body".
func (x *Fake) Writes() []string { return x.f.writes() }

// Stale makes the fake answer with the former settings after a write.
func (x *Fake) Stale() {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	x.f.stale = true
}

// Limit answers every request of the kind call ("GET /v1/domains/a.com")
// with a 429 that asks for five minutes.
func (x *Fake) Limit(call string) {
	x.f.refuse(refusal{call: call, status: http.StatusTooManyRequests, detail: "Too many requests", retryAfter: "300"})
}

// Scopes leaves the key the scopes given.
func (x *Fake) Scopes(scopes ...string) {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	x.f.scopes = scopes
}
