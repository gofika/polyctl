package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func TestNormalizeR2Domain(t *testing.T) {
	for in, want := range map[string]string{"CDN.Example.com.": "cdn.example.com", "a.b.example.co.uk": "a.b.example.co.uk"} {
		if got, err := NormalizeR2Domain(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "*.example.com", "a.*.example.com", "cdn example.com", "localhost", "a..example.com", "a/b.example.com"} {
		if got, err := NormalizeR2Domain(in); err == nil {
			t.Errorf("%q = %q, want an error", in, got)
		}
	}
}

func TestZoneCandidates(t *testing.T) {
	if got := zoneCandidates("cdn.a.example.com"); !reflect.DeepEqual(got, []string{"cdn.a.example.com", "a.example.com", "example.com"}) {
		t.Errorf("got %v", got)
	}
	if got := zoneCandidates("x.example.co.uk"); !reflect.DeepEqual(got, []string{"x.example.co.uk", "example.co.uk", "co.uk"}) {
		t.Errorf("got %v", got)
	}
	if !underZone("example.com", "example.com") || !underZone("a.example.com", "example.com") || underZone("aexample.com", "example.com") {
		t.Error("underZone")
	}
}

func TestValidMinTLS(t *testing.T) {
	for _, v := range []string{"1.0", "1.1", "1.2", "1.3"} {
		if !ValidMinTLS(v) {
			t.Errorf("%s refused", v)
		}
	}
	for _, v := range []string{"", "2.0", "9.9", "1"} {
		if ValidMinTLS(v) {
			t.Errorf("%s accepted", v)
		}
	}
}

// The custom domain endpoints speak camelCase; an unset minTLS is absent.
func TestR2DomainJSON(t *testing.T) {
	var d r2CustomDomain
	in := `{"domain":"cdn.example.com","enabled":true,"zoneId":"z1","zoneName":"example.com","status":{"ownership":"active","ssl":"pending"}}`
	if err := json.Unmarshal([]byte(in), &d); err != nil || d.ZoneID != "z1" || d.ZoneName != "example.com" || d.MinTLS != "" || d.Status.SSL != "pending" {
		t.Fatalf("decoded %+v, %v", d, err)
	}
	if v := viewOf(d, nil); v.MinTLS != nil || v.minTLSLabel() != "-" {
		t.Errorf("view = %+v", v)
	}
	b, _ := json.Marshal(r2AttachBody{Domain: "cdn.example.com", Enabled: true, ZoneID: "z1", MinTLS: "1.2"})
	if string(b) != `{"domain":"cdn.example.com","enabled":true,"zoneId":"z1","minTLS":"1.2"}` {
		t.Errorf("attach body = %s", b)
	}
	f := false
	b, _ = json.Marshal(r2UpdateBody{Enabled: &f})
	if string(b) != `{"enabled":false}` {
		t.Errorf("update body = %s", b)
	}
}

func TestDomainUpdate(t *testing.T) {
	on, off := true, false
	cur := r2CustomDomain{Enabled: false, MinTLS: "1.0"}
	if _, desc := domainUpdate(cur, &off, ""); desc != "" {
		t.Errorf("unchanged = %q", desc)
	}
	body, desc := domainUpdate(cur, &on, "1.2")
	if body.Enabled == nil || !*body.Enabled || body.MinTLS != "1.2" || desc != "enabled false -> true; min_tls 1.0 -> 1.2" {
		t.Errorf("body %+v, %q", body, desc)
	}
	// An unset minimum TLS version differs from every given one.
	if _, desc := domainUpdate(r2CustomDomain{Enabled: true}, nil, "1.0"); desc != "min_tls - -> 1.0" {
		t.Errorf("unset = %q", desc)
	}
}

// R2 not enabled on an account is "not supported", not a credentials
// problem, although the API answers 403.
func TestClassifyR2NotEnabled(t *testing.T) {
	err := newError(403, "GET", "/accounts/a/r2/buckets", []message{{Code: 10042, Message: "Please enable R2 through the Cloudflare Dashboard."}})
	if !errors.Is(err, platform.ErrNotSupported) || errors.Is(err, platform.ErrUnauthorized) {
		t.Errorf("10042 = %v", err)
	}
	if !hasCode(err, 10042) || hasCode(err, 10006) {
		t.Error("hasCode")
	}
}

func TestR2RecordMatch(t *testing.T) {
	yes, no := true, false
	c := &Client{}
	r2 := platform.Record{Name: "cdn.example.com", Type: "CNAME", Value: "public.r2.dev", Proxied: &yes, Meta: map[string]any{"r2_bucket": "assets", "read_only": true}}
	if owner, ok := c.Match(platform.Zone{}, r2); !ok || owner != "r2 bucket assets" {
		t.Errorf("r2 record = %q, %v", owner, ok)
	}
	plain := r2
	plain.Proxied = &no
	if _, ok := c.Match(platform.Zone{}, plain); ok {
		t.Error("an unproxied CNAME to r2.dev is a record of its own")
	}
	bare := r2
	bare.Meta = nil
	if owner, ok := c.Match(platform.Zone{}, bare); !ok || owner != "r2 custom domain" {
		t.Errorf("without meta = %q, %v", owner, ok)
	}
	if handled, err := c.Unbind(t.Context(), platform.Zone{}, bare); handled || err == nil {
		t.Errorf("unbind without a bucket = %v, %v", handled, err)
	}
	// The meta of a record comes from the API.
	rec := toRecord(apiRecord{ID: "r", Name: "cdn.example.com", Type: "CNAME", Content: "public.r2.dev", Proxied: &yes, Meta: map[string]any{"r2_bucket": "assets"}})
	if R2Bucket(rec) != "assets" {
		t.Errorf("meta = %v", rec.Meta)
	}
	if rec := toRecord(apiRecord{ID: "r", Name: "a.example.com", Type: "A", Meta: map[string]any{}}); rec.Meta != nil {
		t.Errorf("empty meta kept: %v", rec.Meta)
	}
}

// Unbind of a record whose zone names no account (the neutral dns commands
// only know the zone id) and whose metadata is missing (an inventory
// written before it was kept): the zone and the record are read again, and
// the domain is unbound in the account of the zone, not the pinned one.
func TestUnbindReadsZoneAccountAndRecordMeta(t *testing.T) {
	var deletes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1":
			result = map[string]any{"id": "z1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acc1"}}
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records/r1":
			result = map[string]any{"id": "r1", "name": "cdn.example.com", "type": "CNAME", "content": "public.r2.dev", "proxied": true,
				"meta": map[string]any{"r2_bucket": "assets", "read_only": true}}
		case r.Method == http.MethodDelete:
			deletes = append(deletes, r.URL.Path)
			result = map[string]any{"domain": "cdn.example.com"}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
	}))
	defer srv.Close()
	c := &Client{api: newAPI(srv.URL, "tok", "acc9"), profile: platform.Profile{Name: "acme"}}
	px := true
	rec := platform.Record{ID: "r1", Name: "cdn.example.com", Type: "CNAME", Value: "public.r2.dev", Proxied: &px}
	handled, err := c.Unbind(t.Context(), platform.Zone{ID: "z1", Name: "example.com"}, rec)
	if err != nil || !handled || len(deletes) != 1 || deletes[0] != "/accounts/acc1/r2/buckets/assets/domains/custom/cdn.example.com" {
		t.Errorf("handled=%t err=%v deletes=%v", handled, err, deletes)
	}
}

// Unbind looks for the bucket in the account of the zone, then in the
// other enabled accounts of the login (the ones its credentials list),
// then in the accounts of the other logins; no account is asked twice.
func TestUnbindOrder(t *testing.T) {
	// bound is the account whose bucket lists the domain.
	var bound string
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		requests = append(requests, r.Header.Get("Authorization")[len("Bearer "):]+" "+r.Method+" "+r.URL.Path)
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if r.URL.Path == "/accounts" {
			// Each login lists its accounts: one of them is seen by both.
			list := []any{map[string]any{"id": "acc1"}, map[string]any{"id": "acc2"}}
			if strings.HasPrefix(requests[len(requests)-1], "peer ") {
				list = []any{map[string]any{"id": "acc2"}, map[string]any{"id": "acc3"}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": list})
			return
		}
		if len(parts) < 2 || parts[0] != "accounts" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if parts[1] != bound {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": codeR2NoSuchBucket, "message": "The specified bucket does not exist."}}})
			return
		}
		var result any = map[string]any{"domain": "cdn.example.com"}
		if r.Method == http.MethodGet {
			result = map[string]any{"domains": []any{map[string]any{"domain": "cdn.example.com", "enabled": true}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
	}))
	defer srv.Close()
	c := &Client{api: newAPI(srv.URL, "own", "acc1"), profile: platform.Profile{Name: "acme"}}
	// The other login sees an account of this login too, and one of its own.
	peer := &Client{api: newAPI(srv.URL, "peer", "acc2"), profile: platform.Profile{Name: "beta"}}
	c.SetPeers(func(context.Context) ([]platform.Peer, error) {
		return []platform.Peer{{Profile: "beta", Client: peer}}, nil
	})
	px := true
	rec := platform.Record{ID: "r1", Name: "cdn.example.com", Type: "CNAME", Value: "public.r2.dev", Proxied: &px, Meta: map[string]any{"r2_bucket": "assets"}}
	zone := platform.Zone{ID: "z1", Name: "example.com", Extra: map[string]any{"account_id": "acc1"}}
	const path = "/accounts/%s/r2/buckets/assets/domains/custom"
	at := func(acc string) string { return fmt.Sprintf(path, acc) }

	for _, tc := range []struct {
		bound string
		want  []string
	}{
		{"acc1", []string{"own DELETE " + at("acc1") + "/cdn.example.com"}},
		{"acc2", []string{"own DELETE " + at("acc1") + "/cdn.example.com", "own GET /accounts", "own GET " + at("acc2"), "own DELETE " + at("acc2") + "/cdn.example.com"}},
		{"acc3", []string{"own DELETE " + at("acc1") + "/cdn.example.com", "own GET /accounts", "own GET " + at("acc2"), "peer GET /accounts", "peer GET " + at("acc3"), "peer DELETE " + at("acc3") + "/cdn.example.com"}},
	} {
		bound, requests = tc.bound, nil
		handled, err := c.Unbind(t.Context(), zone, rec)
		if err != nil || !handled || !reflect.DeepEqual(requests, tc.want) {
			t.Errorf("bound in %s: handled=%t err=%v\n got %q\nwant %q", tc.bound, handled, err, requests, tc.want)
		}
	}
	// Bound nowhere: every account was asked once, and the bucket is
	// reported as not found.
	bound, requests = "", nil
	handled, err := c.Unbind(t.Context(), zone, rec)
	if handled || !errors.Is(err, platform.ErrNotFound) || len(requests) != 5 {
		t.Errorf("bound nowhere: handled=%t err=%v requests=%q", handled, err, requests)
	}
}

// The account_id an earlier release stored as the default of a login of
// several accounts does not settle the account of an R2 request: several
// enabled accounts are ambiguous, one enabled account is that one,
// credentials that may not list their accounts use the stored one, and a
// listing that fails otherwise is an error.
func TestR2AccountIgnoresAnOldDefault(t *testing.T) {
	listed := []any{map[string]any{"id": "acc1"}, map[string]any{"id": "acc2"}}
	forbid, down := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/accounts" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		if down {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
			return
		}
		if forbid {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 9109, "message": "Unauthorized to access requested resource"}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": listed})
	}))
	defer srv.Close()
	open := func(meta map[string]string) *Client {
		t.Helper()
		pc, err := (&provider{baseURL: srv.URL}).Open(t.Context(), platform.Profile{Name: "acme", Secret: map[string]string{secretToken: "tok"}, Metadata: meta})
		if err != nil {
			t.Fatal(err)
		}
		return pc.(*Client)
	}
	old := map[string]string{metaMethod: methodToken, metaAccountID: "acc1"}
	if acc, err := open(old).r2Account(t.Context()); !errors.Is(err, platform.ErrAmbiguous) {
		t.Errorf("old default with two accounts = %q, %v, want ambiguous", acc, err)
	}
	old[metaDisabledAccounts] = "acc1"
	if acc, err := open(old).r2Account(t.Context()); err != nil || acc != "acc2" {
		t.Errorf("one enabled account = %q, %v", acc, err)
	}
	delete(old, metaDisabledAccounts)
	forbid = true
	if acc, err := open(old).r2Account(t.Context()); err != nil || acc != "acc1" {
		t.Errorf("credentials that cannot list = %q, %v", acc, err)
	}
	// A listing that fails otherwise (here refused credentials) does not
	// fall back to the old default: which account is meant is not known.
	forbid, down = false, true
	if acc, err := open(old).r2Account(t.Context()); err == nil || acc != "" {
		t.Errorf("listing failed = %q, %v, want the error", acc, err)
	}
}
