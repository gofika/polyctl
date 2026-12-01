package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/spf13/cobra"
)

// fakeCF is a minimal Cloudflare v4 API with two zones and paginated listings.
type fakeCF struct {
	t        *testing.T
	token    string
	mu       sync.Mutex
	zones    []map[string]any
	accounts []map[string]any
	records  map[string][]map[string]any // zone id -> records
	requests []string                    // "METHOD path?query"
	lastBody map[string]any
	nextID   int
	// maxPerPage caps the client's per_page like the real API does; 0 means
	// no cap. newFake sets it to fakePerPage so small fixtures still paginate.
	maxPerPage int
	// noTotalPages drops total_pages from result_info (as /accounts does).
	noTotalPages bool
	// accountOwned, when set, makes the token behave like an account-owned
	// token of that account: the /user endpoints reject it and only the
	// owning account is visible.
	accountOwned string
	// forbidRecords answers 403 for the record listing of these zone ids.
	forbidRecords map[string]bool
	// oauth, when set, makes the API accept the access tokens of that
	// authorization server instead of the API token, each limited to its
	// scopes; the API-token verify endpoints refuse them.
	oauth *fakeAS
	// badTokenStatus is the status an unknown access token gets (default
	// 401).
	badTokenStatus int
	// failZones answers this status to the zone listing of an account
	// (GET /zones?account.id=<account>).
	failZones map[string]int
	// failRecords answers this status to the record listing of a zone id.
	failRecords map[string]int
	// forbidAccounts answers 403 to the account listing, as for a token
	// without Account:Read.
	forbidAccounts bool
	// forbidZoneWrites answers 403 to the creation and the deletion of a
	// zone and to a change of its plan, whatever the credentials hold.
	forbidZoneWrites bool
}

func newFake(t *testing.T) (*fakeCF, *httptest.Server) {
	f := &fakeCF{t: t, token: "good-token", records: map[string][]map[string]any{}, maxPerPage: fakePerPage, forbidRecords: map[string]bool{}}
	f.accounts = []map[string]any{{"id": "acc1", "name": "Acme", "type": "standard"}, {"id": "acc2", "name": "Beta", "type": "standard"}}
	f.zones = []map[string]any{
		{"id": "zone1", "name": "example.com", "status": "active", "paused": false,
			"name_servers": []string{"a.ns.cloudflare.com", "b.ns.cloudflare.com"},
			"account":      map[string]any{"id": "acc1", "name": "Acme"}, "plan": map[string]any{"name": "Free Website"}},
		{"id": "zone2", "name": "example.org", "status": "pending", "paused": true,
			"name_servers": []string{"c.ns.cloudflare.com"},
			"account":      map[string]any{"id": "acc2", "name": "Beta"}, "plan": map[string]any{"name": "Pro Website"}},
	}
	// zone1 gets more records than one page (per_page is forced small by the fake).
	for i := 0; i < 7; i++ {
		f.records["zone1"] = append(f.records["zone1"], map[string]any{
			"id": fmt.Sprintf("rec%d", i), "zone_id": "zone1", "zone_name": "example.com",
			"name": fmt.Sprintf("host%d.example.com", i), "type": "A", "content": fmt.Sprintf("10.0.0.%d", i),
			"ttl": 1, "proxied": i%2 == 0, "proxiable": true,
		})
	}
	f.records["zone1"] = append(f.records["zone1"], map[string]any{
		"id": "mx1", "zone_id": "zone1", "zone_name": "example.com", "name": "example.com", "type": "MX",
		"content": "mail.example.com", "ttl": 3600, "priority": 10, "proxied": false, "proxiable": false,
		"comment": "primary mail", "tags": []string{"mail"},
	})
	f.records["zone2"] = []map[string]any{{
		"id": "r2", "zone_id": "zone2", "zone_name": "example.org", "name": "www.example.org", "type": "CNAME",
		"content": "example.org", "ttl": 300, "proxied": true, "proxiable": true,
	}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

const fakePerPage = 3

func (f *fakeCF) write(w http.ResponseWriter, status int, env map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(env)
}

func (f *fakeCF) ok(w http.ResponseWriter, result any) {
	f.write(w, 200, map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result})
}

func (f *fakeCF) fail(w http.ResponseWriter, status, code int, msg string) {
	f.write(w, status, map[string]any{"success": false, "errors": []map[string]any{{"code": code, "message": msg}}, "messages": []any{}, "result": nil})
}

// page honours the client's per_page (capped by maxPerPage) and page query
// parameters, like the real list endpoints.
func (f *fakeCF) page(w http.ResponseWriter, r *http.Request, items []map[string]any) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if perPage < 1 {
		perPage = 20
	}
	if f.maxPerPage > 0 && perPage > f.maxPerPage {
		perPage = f.maxPerPage
	}
	total := (len(items) + perPage - 1) / perPage
	start := (page - 1) * perPage
	end := start + perPage
	if start > len(items) {
		start = len(items)
	}
	if end > len(items) {
		end = len(items)
	}
	if items == nil {
		items = []map[string]any{}
	}
	info := map[string]any{"page": page, "per_page": perPage, "count": end - start, "total_count": len(items)}
	if !f.noTotalPages {
		info["total_pages"] = total
	}
	f.write(w, 200, map[string]any{
		"success": true, "errors": []any{}, "messages": []any{}, "result": items[start:end],
		"result_info": info,
	})
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	if f.oauth != nil {
		scopes, ok := f.oauth.accessScopes(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !ok {
			status := f.badTokenStatus
			if status == 0 {
				status = 401
			}
			f.fail(w, status, 9109, "Invalid access token")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/tokens/verify") {
			f.fail(w, 401, 1000, "Invalid API Token")
			return
		}
		if need := scopeFor(r.Method, r.URL.Path); need != "" && !containsString(scopes, need) {
			f.fail(w, 403, 10000, "Authentication error")
			return
		}
	} else if r.Header.Get("Authorization") != "Bearer "+f.token {
		f.fail(w, 400, 10000, "Authentication error")
		return
	}
	var body map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	f.lastBody = body
	p := r.URL.Path
	if f.forbidZoneWrites && r.Method != http.MethodGet {
		if parts := strings.Split(strings.Trim(p, "/"), "/"); parts[0] == "zones" && (len(parts) < 3 || parts[2] == "subscription") {
			f.fail(w, 403, 10000, "Authentication error")
			return
		}
	}
	switch {
	case f.accountOwned != "" && (p == "/user/tokens/verify" || p == "/user"):
		f.fail(w, 401, 1000, "Invalid API Token")
	case f.accountOwned != "" && strings.HasPrefix(p, "/accounts/") && strings.HasSuffix(p, "/tokens/verify"):
		if p != "/accounts/"+f.accountOwned+"/tokens/verify" {
			f.fail(w, 401, 1000, "Invalid API Token")
			return
		}
		f.ok(w, map[string]any{"id": "acctok1", "status": "active"})
	case f.accountOwned != "" && p == "/accounts":
		var own []map[string]any
		for _, a := range f.accounts {
			if a["id"] == f.accountOwned {
				own = append(own, a)
			}
		}
		f.page(w, r, own)
	case p == "/user/tokens/verify":
		f.ok(w, map[string]any{"id": "tok123", "status": "active"})
	case p == "/user":
		f.ok(w, map[string]any{"id": "u1", "email": "ops@example.com"})
	case p == "/accounts":
		if f.forbidAccounts {
			f.fail(w, 403, 10000, "Authentication error")
			return
		}
		f.page(w, r, f.accounts)
	case p == "/zones":
		if status := f.failZones[r.URL.Query().Get("account.id")]; status != 0 {
			f.fail(w, status, 1000, "the zones of the account cannot be listed")
			return
		}
		items := f.zones
		if acc := r.URL.Query().Get("account.id"); acc != "" {
			items = nil
			for _, z := range f.zones {
				if z["account"].(map[string]any)["id"] == acc {
					items = append(items, z)
				}
			}
		}
		if name := r.URL.Query().Get("name"); name != "" {
			var m []map[string]any
			for _, z := range items {
				if z["name"] == name {
					m = append(m, z)
				}
			}
			items = m
		}
		f.page(w, r, items)
	case strings.HasPrefix(p, "/zones/"):
		rest := strings.TrimPrefix(p, "/zones/")
		parts := strings.Split(rest, "/")
		zoneID := parts[0]
		var zone map[string]any
		for _, z := range f.zones {
			if z["id"] == zoneID {
				zone = z
			}
		}
		if zone == nil {
			f.fail(w, 404, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
			return
		}
		switch {
		case len(parts) == 1:
			f.ok(w, zone)
		case parts[1] == "dns_records" && len(parts) == 2 && r.Method == http.MethodGet:
			if f.forbidRecords[zoneID] {
				f.fail(w, 403, 10000, "Authentication error")
				return
			}
			if status := f.failRecords[zoneID]; status != 0 {
				f.fail(w, status, 1000, "the records of the zone cannot be listed")
				return
			}
			f.page(w, r, f.records[zoneID])
		case parts[1] == "dns_records" && len(parts) == 2 && r.Method == http.MethodPost:
			f.nextID++
			rec := map[string]any{"id": fmt.Sprintf("new%d", f.nextID), "zone_id": zoneID, "zone_name": zone["name"], "proxiable": true}
			for k, v := range body {
				rec[k] = v
			}
			if _, ok := rec["proxied"]; !ok {
				rec["proxied"] = false
			}
			f.records[zoneID] = append(f.records[zoneID], rec)
			f.ok(w, withoutZone(rec))
		case parts[1] == "dns_records" && len(parts) == 3:
			idx := -1
			for i, rec := range f.records[zoneID] {
				if rec["id"] == parts[2] {
					idx = i
				}
			}
			if idx < 0 {
				f.fail(w, 404, 81044, "Record does not exist.")
				return
			}
			switch r.Method {
			case http.MethodPut:
				// "Overwrite DNS Record": the body replaces the record; only
				// the immutable fields survive.
				old := f.records[zoneID][idx]
				rec := map[string]any{"id": old["id"], "zone_id": old["zone_id"], "zone_name": old["zone_name"], "proxiable": old["proxiable"]}
				for k, v := range body {
					rec[k] = v
				}
				if _, ok := rec["proxied"]; !ok {
					rec["proxied"] = false
				}
				f.records[zoneID][idx] = rec
				f.ok(w, withoutZone(rec))
			case http.MethodPatch:
				// "Update DNS Record": only the fields in the body change.
				rec := map[string]any{}
				for k, v := range f.records[zoneID][idx] {
					rec[k] = v
				}
				for k, v := range body {
					rec[k] = v
				}
				f.records[zoneID][idx] = rec
				f.ok(w, withoutZone(rec))
			case http.MethodDelete:
				f.records[zoneID] = append(f.records[zoneID][:idx], f.records[zoneID][idx+1:]...)
				f.ok(w, map[string]any{"id": parts[2]})
			default:
				http.Error(w, "method", 405)
			}
		case parts[1] == "purge_cache":
			f.ok(w, map[string]any{"id": zoneID})
		case parts[1] == "rulesets":
			// The fake grants no rule permission.
			f.fail(w, 403, 10000, "Authentication error")
		case parts[1] == "settings" && len(parts) == 3:
			val := "full"
			if parts[2] == "development_mode" {
				val = "off"
			}
			if r.Method == http.MethodPatch {
				val = body["value"].(string)
			}
			f.ok(w, map[string]any{"id": parts[2], "value": val, "editable": true})
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeCF) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func openClient(t *testing.T, srv *httptest.Server, token, accountID string) *Client {
	t.Helper()
	p := &provider{baseURL: srv.URL}
	meta := map[string]string{metaMethod: "api_token"}
	if accountID != "" {
		meta[metaAccountID] = accountID
	}
	c, err := p.Open(context.Background(), platform.Profile{Name: "cf", Platform: platform.Cloudflare, Metadata: meta, Secret: map[string]string{secretToken: token}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return c.(*Client)
}

func TestListZonesPaginatesAndMaps(t *testing.T) {
	f, srv := newFake(t)
	// 7 zones -> 3 pages with the fake's page size.
	for i := 0; i < 5; i++ {
		f.zones = append(f.zones, map[string]any{"id": fmt.Sprintf("z%d", i), "name": fmt.Sprintf("extra%d.net", i), "status": "active",
			"account": map[string]any{"id": "acc1", "name": "Acme"}, "plan": map[string]any{"name": "Free Website"}})
	}
	c := openClient(t, srv, "good-token", "")
	zones, err := c.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 7 {
		t.Fatalf("want 7 zones, got %d", len(zones))
	}
	if n := f.count("GET /zones?"); n != 3 {
		t.Fatalf("want 3 page requests, got %d: %v", n, f.requests)
	}
	z := zones[0]
	if z.ID != "zone1" || z.Name != "example.com" || z.Status != "active" {
		t.Fatalf("unexpected zone %+v", z)
	}
	if len(z.Nameservers) != 2 || z.Nameservers[0] != "a.ns.cloudflare.com" {
		t.Fatalf("nameservers: %v", z.Nameservers)
	}
	if z.Extra["plan"] != "Free Website" || z.Extra["paused"] != false || z.Extra["account_id"] != "acc1" {
		t.Fatalf("extra: %v", z.Extra)
	}
}

// --account lists the zones of that account alone, with the filter of the
// API.
func TestListZonesPinnedAccount(t *testing.T) {
	f, srv := newFake(t)
	c := openClient(t, srv, "good-token", "acc1").pin("acc2")
	zones, err := c.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 || zones[0].ID != "zone2" {
		t.Fatalf("want only zone2, got %+v", zones)
	}
	if !strings.Contains(f.requests[0], "account.id=acc2") {
		t.Fatalf("account filter missing: %s", f.requests[0])
	}
}

func TestListRecordsMapping(t *testing.T) {
	f, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	recs, err := c.ListRecords(context.Background(), "zone1")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 8 {
		t.Fatalf("want 8 records, got %d", len(recs))
	}
	if n := f.count("GET /zones/zone1/dns_records?"); n != 3 {
		t.Fatalf("want 3 page requests, got %d", n)
	}
	var mx *platform.Record
	for i := range recs {
		if recs[i].Type == "MX" {
			mx = &recs[i]
		}
	}
	if mx == nil {
		t.Fatal("MX record missing")
	}
	if mx.Name != "example.com" || mx.Value != "mail.example.com" || mx.TTL != 3600 {
		t.Fatalf("mx: %+v", *mx)
	}
	if mx.Priority == nil || *mx.Priority != 10 {
		t.Fatalf("priority: %v", mx.Priority)
	}
	if mx.Proxied == nil || *mx.Proxied {
		t.Fatalf("proxied: %v", mx.Proxied)
	}
	if mx.Extra["comment"] != "primary mail" || mx.Extra["proxiable"] != false {
		t.Fatalf("extra: %v", mx.Extra)
	}
	if tags, ok := mx.Extra["tags"].([]string); !ok || len(tags) != 1 || tags[0] != "mail" {
		t.Fatalf("tags: %v", mx.Extra["tags"])
	}
	a := recs[0]
	if a.ID != "rec0" || a.ZoneID != "zone1" || a.TTL != 1 || a.Proxied == nil || !*a.Proxied {
		t.Fatalf("a: %+v", a)
	}
}

func TestCreateUpdateDeleteRecord(t *testing.T) {
	f, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()

	prio := 20
	px := true
	in := platform.Record{Name: "www.example.com", Type: "a", Value: "1.2.3.4", TTL: 0, Priority: &prio, Proxied: &px, Extra: map[string]any{"comment": "hello", "tags": []any{"x"}}}
	out, err := c.CreateRecord(ctx, "zone1", in)
	if err != nil {
		t.Fatal(err)
	}
	if f.lastBody["ttl"] != float64(1) {
		t.Fatalf("ttl 0 must be sent as 1, body: %v", f.lastBody)
	}
	if f.lastBody["name"] != "www.example.com" || f.lastBody["type"] != "A" || f.lastBody["content"] != "1.2.3.4" {
		t.Fatalf("body: %v", f.lastBody)
	}
	if f.lastBody["priority"] != float64(20) || f.lastBody["proxied"] != true || f.lastBody["comment"] != "hello" {
		t.Fatalf("body: %v", f.lastBody)
	}
	if out.ID == "" || out.Name != "www.example.com" || out.Type != "A" {
		t.Fatalf("out: %+v", *out)
	}

	// Round trip: a record listed from the API and sent back through
	// UpdateRecord keeps proxied/comment/tags across the overwrite.
	listed, err := c.ListRecords(ctx, "zone1")
	if err != nil {
		t.Fatal(err)
	}
	var cur *platform.Record
	for i := range listed {
		if listed[i].ID == out.ID {
			cur = &listed[i]
		}
	}
	if cur == nil {
		t.Fatal("created record not listed")
	}
	rt := *cur
	rt.Value = "9.9.9.9"
	out1, err := c.UpdateRecord(ctx, "zone1", rt)
	if err != nil {
		t.Fatal(err)
	}
	if out1.Value != "9.9.9.9" || out1.Proxied == nil || !*out1.Proxied || out1.Extra["comment"] != "hello" {
		t.Fatalf("round trip lost fields: %+v", *out1)
	}
	if tags, ok := out1.Extra["tags"].([]string); !ok || len(tags) != 1 || tags[0] != "x" {
		t.Fatalf("round trip lost tags: %v", out1.Extra["tags"])
	}
	if f.lastBody["proxied"] != true || f.lastBody["comment"] != "hello" || f.lastBody["priority"] != float64(20) {
		t.Fatalf("update body: %v", f.lastBody)
	}

	// Update without optional fields: priority/proxied/comment are omitted
	// and, since PUT overwrites, the record loses them.
	up := platform.Record{ID: out.ID, Name: "www.example.com", Type: "A", Value: "5.6.7.8", TTL: 120}
	out2, err := c.UpdateRecord(ctx, "zone1", up)
	if err != nil {
		t.Fatal(err)
	}
	if out2.Value != "5.6.7.8" || out2.TTL != 120 || out2.Priority != nil || out2.Extra["comment"] != nil {
		t.Fatalf("out2: %+v", *out2)
	}
	for _, k := range []string{"priority", "proxied", "comment", "tags", "data"} {
		if _, ok := f.lastBody[k]; ok {
			t.Fatalf("%s must be omitted when unset: %v", k, f.lastBody)
		}
	}
	if _, err := c.UpdateRecord(ctx, "zone1", platform.Record{Name: "x"}); err == nil {
		t.Fatal("update without id must fail")
	}

	// SRV: the components travel in `data`; `content` is not sent.
	srvData := map[string]any{"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com"}
	srvRec, err := c.CreateRecord(ctx, "zone1", platform.Record{Name: "_sip._tcp.example.com", Type: "SRV", TTL: 300, Extra: map[string]any{"data": srvData}})
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := f.lastBody["data"].(map[string]any); !ok || d["target"] != "sip.example.com" || d["port"] != float64(5060) {
		t.Fatalf("create body must carry data: %v", f.lastBody)
	}
	if _, ok := f.lastBody["content"]; ok {
		t.Fatalf("content must be omitted when data is sent: %v", f.lastBody)
	}
	// Simulate the inventory JSON round-trip of Extra before updating.
	raw, _ := json.Marshal(srvRec.Extra)
	var extra map[string]any
	_ = json.Unmarshal(raw, &extra)
	extra["data"].(map[string]any)["port"] = float64(5061)
	srvUp := platform.Record{ID: srvRec.ID, Name: srvRec.Name, Type: srvRec.Type, TTL: srvRec.TTL, Extra: extra}
	srv2, err := c.UpdateRecord(ctx, "zone1", srvUp)
	if err != nil {
		t.Fatal(err)
	}
	d, ok := f.lastBody["data"].(map[string]any)
	if !ok || d["port"] != float64(5061) || d["target"] != "sip.example.com" {
		t.Fatalf("update body must carry data: %v", f.lastBody)
	}
	if _, ok := f.lastBody["content"]; ok {
		t.Fatalf("content must be omitted when data is sent: %v", f.lastBody)
	}
	if d2, ok := srv2.Extra["data"].(map[string]any); !ok || d2["port"] != float64(5061) {
		t.Fatalf("data lost on round trip: %+v", srv2.Extra)
	}

	if err := c.DeleteRecord(ctx, "zone1", out.ID); err != nil {
		t.Fatal(err)
	}
	err = c.DeleteRecord(ctx, "zone1", out.ID)
	if !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("second delete: want ErrNotFound, got %v", err)
	}
}

func TestErrorMapping(t *testing.T) {
	_, srv := newFake(t)
	ctx := context.Background()

	bad := openClient(t, srv, "wrong", "")
	_, err := bad.ListZones(ctx)
	if !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("code 10000 must map to ErrUnauthorized, got %v", err)
	}
	if !strings.Contains(err.Error(), "Authentication error") || !strings.Contains(err.Error(), "10000") {
		t.Fatalf("error must surface the Cloudflare message: %v", err)
	}

	good := openClient(t, srv, "good-token", "")
	_, err = good.ListRecords(ctx, "nope")
	if !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("404 must map to ErrNotFound, got %v", err)
	}
	_, err = good.GetZone(ctx, "nope.example")
	if !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("unknown zone name must map to ErrNotFound, got %v", err)
	}

	// success:false with HTTP 200 and a 403 with a plain body.
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user/tokens/verify":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}`))
		case "/zones":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`forbidden`))
		default:
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1004,"message":"DNS Validation Error"}],"result":null}`))
		}
	}))
	defer raw.Close()
	c := openClient(t, raw, "t", "")
	if _, err := c.Verify(ctx); !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("code 9109: %v", err)
	}
	if _, err := c.ListZones(ctx); !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("403: %v", err)
	}
	_, err = c.CreateRecord(ctx, "z", platform.Record{Name: "a", Type: "A"})
	if err == nil || errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("validation error must be a plain error: %v", err)
	}
	if !strings.Contains(err.Error(), "DNS Validation Error (code 1004)") {
		t.Fatalf("message: %v", err)
	}
}

func TestSync(t *testing.T) {
	_, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()

	zones, err := c.Sync(ctx, platform.ResZone)
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 || zones[0].Type != platform.ResZone || zones[0].Domain != "example.com" || zones[0].ID != "zone1" {
		t.Fatalf("zones: %+v", zones)
	}

	recs, err := c.Sync(ctx, platform.ResDNSRecord)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 9 {
		t.Fatalf("want 9 records across zones, got %d", len(recs))
	}
	byZone := map[string]int{}
	for _, r := range recs {
		if r.Type != platform.ResDNSRecord {
			t.Fatalf("type: %s", r.Type)
		}
		byZone[r.ParentID]++
		if (r.ParentID == "zone1" && r.Domain != "example.com") || (r.ParentID == "zone2" && r.Domain != "example.org") {
			t.Fatalf("domain mismatch: %+v", r)
		}
		rec, ok := r.Data.(platform.Record)
		if !ok || rec.ZoneID != r.ParentID || rec.ID != r.ID {
			t.Fatalf("data: %+v", r)
		}
	}
	if byZone["zone1"] != 8 || byZone["zone2"] != 1 {
		t.Fatalf("per zone: %v", byZone)
	}

	if _, err := c.Sync(ctx, platform.ResInstance); !errors.Is(err, platform.ErrNotSupported) {
		t.Fatalf("instance: %v", err)
	}
}

func TestSyncSkipsZonesWithoutDNSPermission(t *testing.T) {
	f, srv := newFake(t)
	f.forbidRecords["zone2"] = true
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()

	var warned []string
	orig := warnf
	warnf = func(format string, args ...any) { warned = append(warned, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { warnf = orig })

	recs, err := c.Sync(ctx, platform.ResDNSRecord)
	if err != nil {
		t.Fatalf("a 403 on one zone must not fail the sync: %v", err)
	}
	if len(recs) != 8 {
		t.Fatalf("want zone1's 8 records, got %d", len(recs))
	}
	for _, r := range recs {
		if r.ParentID != "zone1" {
			t.Fatalf("unexpected record from %s", r.ParentID)
		}
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "example.org") || !strings.Contains(warned[0], "cf") {
		t.Fatalf("want one warning naming the skipped zone and profile, got %v", warned)
	}

	// Every zone forbidden: the error is returned and unwraps to ErrUnauthorized.
	f.forbidRecords["zone1"] = true
	_, err = c.Sync(ctx, platform.ResDNSRecord)
	if !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("all zones forbidden: want ErrUnauthorized, got %v", err)
	}
	if !strings.Contains(err.Error(), "example.com") || !strings.Contains(err.Error(), "example.org") {
		t.Fatalf("error must name both zones: %v", err)
	}
}

func TestListAccountsWithoutTotalPages(t *testing.T) {
	f, srv := newFake(t)
	// /accounts does not report total_pages; the client must stop on a short
	// page. 101 accounts at per_page=50 -> 3 requests.
	f.noTotalPages = true
	f.maxPerPage = 0
	f.accounts = nil
	for i := 0; i < 101; i++ {
		f.accounts = append(f.accounts, map[string]any{"id": fmt.Sprintf("a%d", i), "name": fmt.Sprintf("Account %d", i)})
	}
	c := openClient(t, srv, "good-token", "")
	accs, err := c.api.listAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(accs) != 101 {
		t.Fatalf("want 101 accounts, got %d", len(accs))
	}
	if n := f.count("GET /accounts?"); n != 3 {
		t.Fatalf("want 3 page requests, got %d: %v", n, f.requests)
	}
	if !strings.Contains(f.requests[0], "per_page=50") {
		t.Fatalf("client per_page must be sent: %s", f.requests[0])
	}

	// An exact multiple of the page size costs one extra (empty) request.
	f.requests = nil
	f.accounts = f.accounts[:100]
	accs, err = c.api.listAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(accs) != 100 || f.count("GET /accounts?") != 3 {
		t.Fatalf("want 100 accounts in 3 requests, got %d in %d", len(accs), f.count("GET /accounts?"))
	}
}

func TestVerify(t *testing.T) {
	_, srv := newFake(t)
	c := openClient(t, srv, "good-token", "acc1")
	c.profile.Metadata[metaEmail] = "ops@example.com"
	id, err := c.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.Account != "acc1" || id.User != "ops@example.com" || id.Extra["token_id"] != "tok123" || id.Extra["token_status"] != "active" {
		t.Fatalf("identity: %+v", *id)
	}
}

func TestLoginWithTokenOption(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	var stderr bytes.Buffer
	opened := ""
	in := platform.LoginInput{
		ProfileName: "cf",
		Options:     map[string]string{"token": "good-token", "account_id": "acc2"},
		Stdin:       strings.NewReader(""),
		Stdout:      &bytes.Buffer{},
		Stderr:      &stderr,
		OpenBrowser: func(u string) error { opened = u; return nil },
	}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if opened != "" {
		t.Fatalf("browser must not open when a token is supplied")
	}
	if res.Secret[secretToken] != "good-token" {
		t.Fatalf("secret: %v", res.Secret)
	}
	want := map[string]string{metaMethod: "api_token", metaAccountID: "acc2", metaAccountName: "Beta", metaEmail: "ops@example.com", metaTokenID: "tok123"}
	for k, v := range want {
		if res.Metadata[k] != v {
			t.Fatalf("metadata[%s] = %q, want %q (all: %v)", k, res.Metadata[k], v, res.Metadata)
		}
	}
	if _, leaked := res.Metadata[secretToken]; leaked {
		t.Fatal("token must never be in metadata")
	}
	// The token sees two accounts: the label names the default one.
	if res.Label != "ops@example.com (account Beta)" {
		t.Fatalf("label: %q", res.Label)
	}
	if strings.Contains(stderr.String(), "good-token") {
		t.Fatal("token printed to stderr")
	}
}

func TestLoginAccountOwnedToken(t *testing.T) {
	f, srv := newFake(t)
	f.accountOwned = "acc2"
	p := &provider{baseURL: srv.URL}
	in := platform.LoginInput{
		ProfileName: "cf",
		Options:     map[string]string{"token": "good-token"},
		Stdin:       strings.NewReader(""),
		Stdout:      &bytes.Buffer{},
		Stderr:      &bytes.Buffer{},
	}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatalf("account-owned token must log in: %v", err)
	}
	want := map[string]string{metaAccountID: "acc2", metaAccountName: "Beta", metaTokenID: "acctok1"}
	for k, v := range want {
		if res.Metadata[k] != v {
			t.Fatalf("metadata[%s] = %q, want %q (all: %v)", k, res.Metadata[k], v, res.Metadata)
		}
	}
	if res.Label != "Beta" {
		t.Fatalf("label: %q", res.Label)
	}

	// A client with the account pinned verifies without listing accounts.
	f.requests = nil
	id, err := openClient(t, srv, "good-token", "acc2").Verify(context.Background())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if id.Extra["token_id"] != "acctok1" || id.Extra["token_status"] != "active" {
		t.Fatalf("identity: %+v", *id)
	}
	if n := f.count("GET /accounts?"); n != 0 {
		t.Fatalf("pinned account must not list accounts, got %d requests", n)
	}

	// A wrong token still fails with ErrUnauthorized.
	if _, err := openClient(t, srv, "bad-token", "acc2").Verify(context.Background()); !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("bad token: want ErrUnauthorized, got %v", err)
	}
}

func TestLoginReadsTokenFromEnv(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	t.Setenv(tokenEnv, " good-token ")
	var stderr bytes.Buffer
	opened := ""
	in := platform.LoginInput{
		ProfileName: "cf",
		Options:     map[string]string{"account_id": "acc1"},
		Stdin:       strings.NewReader(""),
		Stdout:      &bytes.Buffer{},
		Stderr:      &stderr,
		OpenBrowser: func(u string) error { opened = u; return nil },
	}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if opened != "" {
		t.Fatal("browser must not open when the env token is used")
	}
	if res.Secret[secretToken] != "good-token" || res.Metadata[metaAccountID] != "acc1" {
		t.Fatalf("result: %v %v", res.Secret, res.Metadata)
	}
	if strings.Contains(stderr.String(), "good-token") {
		t.Fatalf("stderr: %s", stderr.String())
	}
	if !strings.Contains(stderr.String(), tokenEnv) {
		t.Fatalf("must say the token came from the environment: %s", stderr.String())
	}
	// The help names the variable and the stdin form, never a token on the
	// command line, and no longer promises a token piped without --set.
	help := p.LoginHelp()
	if !strings.Contains(help, tokenEnv) || !strings.Contains(help, "--set token=-") ||
		strings.Contains(strings.ReplaceAll(help, "token=-", ""), "token=") || strings.Contains(help, "pipe the token") {
		t.Fatalf("help must advertise the env var and --set token=-, not --set token=<value>: %s", help)
	}
}

// On a terminal --set method=token asks for the API token.
func TestLoginPromptsAndVerifies(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	var stderr bytes.Buffer
	opened := ""
	in := platform.LoginInput{
		ProfileName: "cf",
		Options:     map[string]string{"method": "token", "account_id": "acc1"},
		Interactive: true,
		Stdin:       strings.NewReader("good-token\n"),
		Stdout:      &bytes.Buffer{},
		Stderr:      &stderr,
		OpenBrowser: func(u string) error { opened = u; return errors.New("no browser") },
	}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if opened != tokenPageURL {
		t.Fatalf("browser url: %q", opened)
	}
	if !strings.Contains(stderr.String(), tokenPageURL) || !strings.Contains(stderr.String(), "API token") {
		t.Fatalf("guidance and prompt must go to stderr, got: %s", stderr.String())
	}
	if res.Secret[secretToken] != "good-token" || res.Metadata[metaAccountID] != "acc1" || res.Metadata[metaAccountName] != "Acme" {
		t.Fatalf("result: %v", res.Metadata)
	}

	// --no-browser: the URL is printed, the browser is not launched.
	opened = ""
	in.NoBrowser = true
	in.Stdin = strings.NewReader("good-token\n")
	if _, err := p.Login(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if opened != "" {
		t.Fatal("browser launched despite NoBrowser")
	}
}

func TestLoginRejectsBadToken(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	in := platform.LoginInput{
		Options: map[string]string{"token": "bad"},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
		NoBrowser: true,
	}
	_, err := p.Login(context.Background(), in)
	if !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
}

func TestLoginAmbiguousAccountsNonInteractive(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	in := platform.LoginInput{
		Options: map[string]string{"token": "good-token"},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
		NoBrowser: true,
	}
	_, err := p.Login(context.Background(), in)
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "pass --set account_id=<id> to choose the default of") || strings.Contains(err.Error(), "--set accounts") {
		t.Fatalf("want a usage error naming --set account_id alone, got %v", err)
	}
	for _, cand := range []string{"acc1=Acme", "acc2=Beta"} {
		if !strings.Contains(err.Error(), cand) {
			t.Errorf("the error must list the candidate %q: %v", cand, err)
		}
	}
	// Previous metadata resolves the ambiguity on re-login.
	in.Existing = map[string]string{metaAccountID: "acc1"}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata[metaAccountID] != "acc1" || res.Metadata[metaAccountName] != "Acme" {
		t.Fatalf("metadata: %v", res.Metadata)
	}
}

func TestLoginToleratesMissingAccountRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":{"id":"tokX","status":"active"}}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"result":null}`))
		}
	}))
	defer srv.Close()
	p := &provider{baseURL: srv.URL}
	var stderr bytes.Buffer
	in := platform.LoginInput{
		Options: map[string]string{"token": "t"},
		Stdin:   strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr,
		NoBrowser: true,
	}
	res, err := p.Login(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata[metaAccountID] != "" || res.Metadata[metaTokenID] != "tokX" || res.Label != "token tokX" {
		t.Fatalf("metadata/label: %v %q", res.Metadata, res.Label)
	}
	if !strings.Contains(stderr.String(), "cannot list accounts") {
		t.Fatalf("expected note about accounts, got: %s", stderr.String())
	}
}

func TestToBodyAndToRecord(t *testing.T) {
	px := false
	b := mustBody(t, platform.Record{Name: "Sub.Example.COM.", Type: "txt", Value: "v=spf1", TTL: 0, Proxied: &px, Extra: map[string]any{"tags": []string{"a", "b"}}})
	if b.Name != "sub.example.com" || b.Type != "TXT" || b.TTL != 1 || b.Proxied == nil || *b.Proxied || len(b.Tags) != 2 || b.Comment != nil {
		t.Fatalf("body: %+v", b)
	}
	b = mustBody(t, platform.Record{Name: "a.example.com", Type: "A", Value: "1.1.1.1", TTL: 300})
	if b.TTL != 300 || b.Priority != nil || b.Proxied != nil {
		t.Fatalf("body: %+v", b)
	}
	if got, _ := json.Marshal(b); strings.Contains(string(got), "priority") || strings.Contains(string(got), "proxied") {
		t.Fatalf("unset fields must be omitted: %s", got)
	}

	r := toRecord(apiRecord{ID: "x", Name: "Example.com.", Type: "a", Content: "1.1.1.1", TTL: 1, Data: map[string]any{"k": "v"}})
	if r.Name != "example.com" || r.Type != "A" || r.Priority != nil || r.Extra["data"] == nil {
		t.Fatalf("record: %+v", r)
	}

	// data is only sent for the types whose components live there; an A
	// record with a stray data map keeps its content.
	b = mustBody(t, r)
	if b.Data != nil || b.Content != "1.1.1.1" {
		t.Fatalf("A record must not send data: %+v", b)
	}
	caa := mustBody(t, platform.Record{Name: "example.com", Type: "caa", Value: "0 issue letsencrypt.org", TTL: 1, Extra: map[string]any{"data": map[string]any{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}}})
	got, _ := json.Marshal(caa)
	if caa.Content != "" || caa.Data["tag"] != "issue" || strings.Contains(string(got), `"content"`) || !strings.Contains(string(got), `"data"`) {
		t.Fatalf("CAA body: %s", got)
	}
	// Without data the text is read into data: the API takes the
	// components of these types, not their text.
	caa = mustBody(t, platform.Record{Name: "example.com", Type: "CAA", Value: "0 issue letsencrypt.org", TTL: 1})
	if caa.Content != "" || caa.Data["tag"] != "issue" || caa.Data["value"] != "letsencrypt.org" {
		t.Fatalf("CAA body without data: %+v", caa)
	}
	// Text that cannot be read is refused, not sent for the API to judge.
	if _, err := toBody(platform.Record{Name: "example.com", Type: "CAA", Value: "garbled", TTL: 1}); !errors.Is(err, platform.ErrInvalidInput) {
		t.Fatalf("unreadable CAA body: %v", err)
	}
}

// mustBody is toBody of a record it can convert.
func mustBody(t *testing.T, r platform.Record) recordBody {
	t.Helper()
	b, err := toBody(r)
	if err != nil {
		t.Fatalf("toBody(%+v): %v", r, err)
	}
	return b
}

func TestClassifyCodes(t *testing.T) {
	if err := classify(0, []message{{Code: 1061, Message: "Zone already exists"}}); err != nil {
		t.Fatalf("1061 is a conflict, not not-found: %v", err)
	}
	if err := classify(0, []message{{Code: 1001, Message: "Invalid zone identifier"}}); err != nil {
		t.Fatalf("1001 is unverified and must stay a plain error: %v", err)
	}
	if err := classify(0, []message{{Code: 7003, Message: "Could not route"}}); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("7003: %v", err)
	}
	if err := classify(0, []message{{Code: 81044, Message: "Record does not exist."}}); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("81044: %v", err)
	}
	if err := classify(0, []message{{Code: 9109, Message: "Invalid access token"}}); !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("9109: %v", err)
	}
}

func TestFQDNConversionForNativeCommands(t *testing.T) {
	z := "example.com"
	cases := map[string]string{"www": "www.example.com", "@": "example.com", "": "example.com", "www.example.com": "www.example.com", "a.b": "a.b.example.com"}
	for in, want := range cases {
		if got := platform.FQDN(in, z); got != want {
			t.Errorf("FQDN(%q) = %q, want %q", in, got, want)
		}
	}
	if platform.RelativeName("www.example.com", z) != "www" || platform.RelativeName("example.com", z) != "@" {
		t.Error("RelativeName")
	}
}

func TestMatchZones(t *testing.T) {
	zones := []platform.Zone{{ID: "zone1", Name: "example.com"}, {ID: "zone2", Name: "example.org"}, {ID: "zone3", Name: "example.com"}}
	if zs := matchZones(zones, "Example.ORG."); len(zs) != 1 || zs[0].ID != "zone2" {
		t.Fatalf("by name: %+v", zs)
	}
	if zs := matchZones(zones, "zone3"); len(zs) != 1 || zs[0].ID != "zone3" {
		t.Fatalf("by id: %+v", zs)
	}
	// A name two accounts hold a zone of matches both.
	if zs := matchZones(zones, "example.com"); len(zs) != 2 {
		t.Fatalf("a name held twice: %+v", zs)
	}
	if matchZones(zones, "nope.com") != nil {
		t.Fatal("unexpected match")
	}
}

// What a zone or bucket name held by several accounts does is said once,
// by the group that holds the commands: the cloudflare group for a zone,
// the r2 group for a bucket. Every command that finds a zone or a bucket
// by its name ends with the line that names the page with the rule.
func TestHelpNamesAccountAmbiguity(t *testing.T) {
	root := Command(nil)
	for _, c := range []struct {
		path []string
		want []string
	}{
		{nil, []string{"A zone or bucket name that several accounts hold", "exit code 5", "--account", "the zone id"}},
		{[]string{"r2"}, []string{"A bucket name that several accounts hold", "exit code 5", "--account", "--profile"}},
	} {
		cmd, _, err := root.Find(c.path)
		if err != nil {
			t.Fatal(err)
		}
		long := strings.Join(strings.Fields(cmd.Long), " ")
		for _, w := range c.want {
			if !strings.Contains(long, w) {
				t.Errorf("cloudflare %s: the help does not say %q:\n%s", strings.Join(c.path, " "), w, cmd.Long)
			}
		}
	}
	lookups := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if !c.HasSubCommands() && (strings.Contains(c.Use, "<zone>") || strings.Contains(c.Use, "<bucket>")) {
			lookups++
			if !strings.Contains(c.Long, "\n\nDetails: docs/platforms/cloudflare.md#") {
				t.Errorf("%s: the help does not name the section of docs/platforms/cloudflare.md with the details", c.CommandPath())
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	if lookups != 22 {
		t.Errorf("%d commands take a <zone> or a <bucket>, want 22", lookups)
	}
}

func TestCommandTree(t *testing.T) {
	cmd := Command(nil)
	// The tree is named after the platform id; cf stays as its one alias.
	if cmd.Use != "cloudflare" || !reflect.DeepEqual(cmd.Aliases, []string{"cf"}) {
		t.Fatalf("use: %s, aliases: %v", cmd.Use, cmd.Aliases)
	}
	want := []string{"whoami", "zone list", "zone get", "dns list", "dns create", "dns update", "dns delete", "cache purge", "dev-mode", "ssl-mode", "account list", "account current", "account use", "account add", "account remove"}
	for _, w := range want {
		c, _, err := cmd.Find(strings.Fields(w))
		if err != nil || c == nil || c == cmd {
			t.Errorf("missing command %q: %v", w, err)
			continue
		}
		if strings.Fields(w)[len(strings.Fields(w))-1] != c.Name() {
			t.Errorf("command %q resolved to %q", w, c.Name())
		}
	}
	// --account is on the commands that work on zones and on R2, and only
	// there.
	for path, has := range map[string]bool{"r2 bucket list": true, "r2 domain attach": true, "zone list": true, "zone setting get": true, "dns create": true, "cache purge": true, "cache rule list": true,
		"redirect rule set": true, "dev-mode": true, "ssl-mode": true, "account list": false, "account current": false, "account use": false, "account add": false, "account remove": false, "whoami": false} {
		c, _, err := cmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got := c.Flag("account") != nil; got != has {
			t.Errorf("%s: --account present = %v, want %v", path, got, has)
		}
	}
	for _, flag := range []string{"type", "name", "value", "ttl", "priority", "proxied"} {
		c, _, _ := cmd.Find([]string{"dns", "create"})
		if c.Flags().Lookup(flag) == nil {
			t.Errorf("dns create lacks --%s", flag)
		}
	}
	// update and delete find their record by name; the id is the exact
	// selector --id, and the former <zone> <record-id> still parses.
	for _, verb := range []string{"update", "delete"} {
		c, _, _ := cmd.Find([]string{"dns", verb})
		if c.Flags().Lookup("id") == nil || c.Use != verb+" <zone> [<name> [<type> [<value>]]]" {
			t.Errorf("dns %s: use %q, --id %v", verb, c.Use, c.Flags().Lookup("id") != nil)
		}
		if err := c.Args(c, []string{"example.com"}); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "a record or --id <record-id> is required") {
			t.Errorf("dns %s without a record = %v", verb, err)
		}
		if err := c.Args(c, []string{"example.com", "rec1"}); err != nil {
			t.Errorf("dns %s <zone> <record-id> = %v", verb, err)
		}
	}
	// --proxied is a boolean on create and update.
	for _, verb := range []string{"create", "update"} {
		c, _, _ := cmd.Find([]string{"dns", verb})
		if f := c.Flags().Lookup("proxied"); f == nil || f.Value.Type() != "bool" {
			t.Errorf("dns %s --proxied = %+v, want a boolean flag", verb, f)
		}
	}
	if c, _, _ := cmd.Find([]string{"token"}); c != cmd {
		t.Errorf("`token` still exists: %s", c.CommandPath())
	}
}

func TestContextCancellation(t *testing.T) {
	_, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ListZones(ctx); err == nil {
		t.Fatal("cancelled context must fail")
	}
}

// refusingReader fails the test when the login reads stdin.
type refusingReader struct{ t *testing.T }

func (r refusingReader) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, io.EOF
}

// The non-interactive flow never asks: the token comes from --set or the
// environment, without guidance, label or browser. A missing token is a
// usage error raised without reading stdin, so an idle pipe cannot block it.
func TestLoginNonInteractive(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	t.Setenv(tokenEnv, "")
	run := func(stdin io.Reader, opts map[string]string) (*platform.LoginResult, string, int, error) {
		var stderr bytes.Buffer
		opened := 0
		res, err := p.Login(context.Background(), platform.LoginInput{
			Options: opts, Stdin: stdin, Stdout: &bytes.Buffer{}, Stderr: &stderr,
			// NoBrowser is left unset on purpose: the provider itself must
			// not reach the browser when it is not interactive.
			OpenBrowser: func(string) error { opened++; return nil },
		})
		return res, stderr.String(), opened, err
	}

	// No token: a usage error that names every way to pass it. stdin is not
	// read, whatever it holds: it is data, and it may never deliver a line.
	_, stderr, opened, err := run(refusingReader{t}, map[string]string{"account_id": "acc1"})
	if !errors.Is(err, app.ErrUsage) {
		t.Fatalf("no token = %v, want a usage error", err)
	}
	for _, want := range []string{tokenEnv, "--set token=-", "stdin"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the usage error does not name %q: %v", want, err)
		}
	}
	if opened != 0 || stderr != "" {
		t.Errorf("no token: browser opened %d time(s), stderr %q; want neither", opened, stderr)
	}

	// The environment variable supplies it, again without touching stdin.
	t.Setenv(tokenEnv, " good-token ")
	res, _, opened, err := run(refusingReader{t}, map[string]string{"account_id": "acc1"})
	if err != nil || res.Secret[secretToken] != "good-token" || opened != 0 {
		t.Fatalf("token from %s: %v %+v, browser opened %d time(s)", tokenEnv, err, res, opened)
	}
	t.Setenv(tokenEnv, "")

	// With the token given, stdin is not touched; several accounts are a
	// usage error and not a question.
	_, stderr, opened, err = run(refusingReader{t}, map[string]string{"token": "good-token"})
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set account_id=<id>") {
		t.Errorf("several accounts = %v, want a usage error naming --set account_id", err)
	}
	if opened != 0 || strings.Contains(stderr, "Account") {
		t.Errorf("several accounts: browser opened %d time(s), stderr %q", opened, stderr)
	}
	if res, _, _, err := run(refusingReader{t}, map[string]string{"token": "good-token", "account_id": "acc2"}); err != nil || res.Metadata[metaAccountID] != "acc2" {
		t.Errorf("with --set account_id: %v %+v", err, res)
	}
}

// The interactive flow asks which account to use when the token sees several.
func TestLoginInteractiveChoosesAccount(t *testing.T) {
	_, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	login := func(stdin string, existing map[string]string) (*platform.LoginResult, string, error) {
		var stderr bytes.Buffer
		res, err := p.Login(context.Background(), platform.LoginInput{
			Interactive: true, NoBrowser: true, Existing: existing,
			Options: map[string]string{"token": "good-token"},
			Stdin:   strings.NewReader(stdin), Stdout: &bytes.Buffer{}, Stderr: &stderr,
		})
		return res, stderr.String(), err
	}
	// The default account is asked, and nothing else: every account the
	// token sees is enabled.
	res, stderr, err := login("2\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata[metaAccountID] != "acc2" || res.Metadata[metaAccountName] != "Beta" {
		t.Errorf("the default: %+v", res.Metadata)
	}
	for _, key := range []string{legacyAccounts, metaDisabledAccounts} {
		if _, ok := res.Metadata[key]; ok {
			t.Errorf("a first login stores %s: %+v", key, res.Metadata)
		}
	}
	if !strings.Contains(stderr, "Default account (new zones are created there; every account is synced unless disabled)") || strings.Contains(stderr, "accounts to work on") {
		t.Errorf("the question: stderr %q", stderr)
	}
	if !strings.Contains(stderr, "2 accounts are enabled (everything the token sees); choose which ones stay enabled with polyctl cloudflare account enable") {
		t.Errorf("the login does not say what is enabled: %q", stderr)
	}
	if res.Label != "ops@example.com (account Beta)" {
		t.Errorf("label = %q", res.Label)
	}
	// A later login keeps the default account of the previous one without
	// a question, which is said, and keeps its disabled accounts. The
	// selection of a login made before is dropped.
	prev := map[string]string{metaAccountID: "acc2", legacyAccounts: "acc2,acc1", metaDisabledAccounts: "acc1,acc9"}
	res, stderr, err = login("", prev)
	if err != nil || res.Metadata[metaAccountID] != "acc2" || res.Metadata[metaAccountName] != "Beta" || res.Metadata[metaDisabledAccounts] != "acc1,acc9" {
		t.Fatalf("a later login: %v %+v", err, res)
	}
	if _, ok := res.Metadata[legacyAccounts]; ok {
		t.Errorf("the former selection was kept: %+v", res.Metadata)
	}
	if !strings.Contains(stderr, "default account acc2 kept (change it with polyctl cloudflare account use)") || strings.Contains(stderr, "Default account (") {
		t.Errorf("a later login: stderr %q", stderr)
	}
	if strings.Contains(stderr, "accounts are enabled") {
		t.Errorf("one enabled account is counted: %q", stderr)
	}
	if res.Label != "ops@example.com (account Beta; 2 disabled)" {
		t.Errorf("label = %q", res.Label)
	}
}

// --set account_id names the default account and --set disabled_accounts
// the accounts kept out; what is stored is kept by a login that names
// neither.
func TestLoginSetAccounts(t *testing.T) {
	f, srv := newFake(t)
	p := &provider{baseURL: srv.URL}
	login := func(opts, existing map[string]string) (*platform.LoginResult, string, error) {
		var stderr bytes.Buffer
		o := map[string]string{"token": "good-token"}
		for k, v := range opts {
			o[k] = v
		}
		res, err := p.Login(context.Background(), platform.LoginInput{
			Options: o, Existing: existing, NoBrowser: true,
			Stdin: refusingReader{t}, Stdout: &bytes.Buffer{}, Stderr: &stderr,
		})
		return res, stderr.String(), err
	}
	meta := func(res *platform.LoginResult) string {
		if _, ok := res.Metadata[legacyAccounts]; ok {
			t.Errorf("the former selection is stored: %+v", res.Metadata)
		}
		return res.Metadata[metaAccountID] + "|" + res.Metadata[metaAccountName] + "|" + res.Metadata[metaDisabledAccounts]
	}
	// A first login of a token that sees several accounts has to name the
	// default.
	if _, _, err := login(nil, nil); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "the token sees 2 accounts; pass --set account_id=<id> to choose the default of: acc1=Acme, acc2=Beta") {
		t.Fatalf("several accounts: %v", err)
	}
	res, _, err := login(map[string]string{"account_id": "acc2"}, nil)
	if err != nil || meta(res) != "acc2|Beta|" {
		t.Fatalf("account_id: %v %+v", err, res)
	}
	// disabled_accounts: sorted, an account the token does not see
	// included (it may see it later).
	res, _, err = login(map[string]string{"account_id": "acc2", "disabled_accounts": "acc9, acc1"}, nil)
	if err != nil || meta(res) != "acc2|Beta|acc1,acc9" {
		t.Fatalf("disabled_accounts: %v %+v", err, res)
	}
	// What is stored is kept by a login that names nothing.
	prev := map[string]string{metaAccountID: "acc2", metaAccountName: "Beta", metaDisabledAccounts: "acc1", legacyAccounts: "acc2,acc1"}
	res, stderr, err := login(nil, prev)
	if err != nil || meta(res) != "acc2|Beta|acc1" {
		t.Fatalf("stored accounts: %v %+v", err, res)
	}
	if !strings.Contains(stderr, "default account acc2 kept") {
		t.Errorf("stored accounts: stderr %q", stderr)
	}
	if res.Label != "ops@example.com (account Beta; 1 disabled)" {
		t.Errorf("label = %q", res.Label)
	}
	// account_id alone: the default; a disabled account that becomes the
	// default is enabled.
	if res, _, err = login(map[string]string{"account_id": "acc1"}, prev); err != nil || meta(res) != "acc1|Acme|" {
		t.Fatalf("account_id of a disabled account: %v %+v", err, res)
	}
	// disabled_accounts replaces the stored list; given empty it clears it.
	if res, _, err = login(map[string]string{"disabled_accounts": "acc7"}, prev); err != nil || meta(res) != "acc2|Beta|acc7" {
		t.Fatalf("disabled_accounts replaces: %v %+v", err, res)
	}
	if res, _, err = login(map[string]string{"disabled_accounts": ""}, prev); err != nil || meta(res) != "acc2|Beta|" {
		t.Fatalf("disabled_accounts cleared: %v %+v", err, res)
	}
	// What is not an id is refused, and so is disabling the default.
	if _, _, err = login(map[string]string{"account_id": "acc1", "disabled_accounts": "acc2,a/b"}, nil); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set disabled_accounts=<id>,<id>,...") {
		t.Errorf("bad id = %v", err)
	}
	if _, _, err = login(map[string]string{"account_id": "a b"}, nil); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set account_id=<id>") {
		t.Errorf("bad default id = %v", err)
	}
	if _, _, err = login(map[string]string{"account_id": "acc1", "disabled_accounts": "acc2,acc1"}, nil); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--set disabled_accounts names acc1, the default account, which is always enabled") {
		t.Errorf("the default disabled = %v", err)
	}
	if _, _, err = login(map[string]string{"account_id": "acc9"}, nil); err == nil || !strings.Contains(err.Error(), `account "acc9" is not visible to this token`) {
		t.Errorf("unknown account = %v", err)
	}
	// A disabled account the token no longer sees stays disabled; the
	// default account must still be there.
	f.accounts = f.accounts[:1]
	res, _, err = login(nil, map[string]string{metaAccountID: "acc1", metaDisabledAccounts: "acc2"})
	if err != nil || meta(res) != "acc1|Acme|acc2" {
		t.Fatalf("disabled account gone: %v %+v", err, res)
	}
	if _, _, err = login(nil, prev); err == nil || !strings.Contains(err.Error(), `account "acc2" is not visible to this token`) {
		t.Errorf("default account gone = %v", err)
	}
	// An account-owned token sees its account alone.
	f.accounts = append(f.accounts, map[string]any{"id": "acc2", "name": "Beta", "type": "standard"})
	f.accountOwned = "acc2"
	if res, _, err = login(nil, nil); err != nil || meta(res) != "acc2|Beta|" {
		t.Fatalf("account-owned token: %v %+v", err, res)
	}
	if _, _, err = login(map[string]string{"account_id": "acc1"}, nil); err == nil || !strings.Contains(err.Error(), `account "acc1" is not visible to this token`) {
		t.Errorf("account-owned token with another account = %v", err)
	}
	// A token that cannot list accounts makes a login without a default
	// account, which may still name one, and its disabled accounts.
	f.accountOwned, f.forbidAccounts = "", true
	if res, _, err = login(nil, nil); err != nil || meta(res) != "||" {
		t.Fatalf("cannot list: %v %+v", err, res)
	}
	if res, _, err = login(map[string]string{"account_id": "acc5", "disabled_accounts": "acc6"}, nil); err != nil || meta(res) != "acc5||acc6" {
		t.Fatalf("cannot list, named: %v %+v", err, res)
	}
}

func TestErrorWithoutCode(t *testing.T) {
	e := newError(400, "PUT", "/zones/x/rulesets", []message{{Message: "unknown field"}, {Code: 1004, Message: "bad"}})
	if got := e.Error(); strings.Contains(got, "code 0") || !strings.Contains(got, "unknown field; bad (code 1004)") {
		t.Errorf("Error() = %q", got)
	}
}

// PatchRecord sends only the changed fields: an apex CNAME whose value
// changes is one PATCH that keeps ttl, proxied, comment and tags, with no
// delete and re-create.
func TestPatchRecordSendsChangedFieldsOnly(t *testing.T) {
	f, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()
	f.records["zone1"] = append(f.records["zone1"], map[string]any{
		"id": "apex", "zone_id": "zone1", "zone_name": "example.com", "name": "example.com", "type": "CNAME",
		"content": "old.example.net", "ttl": 300, "proxied": true, "proxiable": true, "comment": "keep me", "tags": []string{"t:1"},
		"created_on": "2024-01-01T00:00:00Z",
	})
	recs, err := c.ListRecords(ctx, "zone1")
	if err != nil {
		t.Fatal(err)
	}
	var cur platform.Record
	for _, r := range recs {
		if r.ID == "apex" {
			cur = r
		}
	}
	if cur.Extra["created_on"] != "2024-01-01T00:00:00Z" {
		t.Errorf("created_on not kept: %+v", cur.Extra)
	}
	v := "new.example.net"
	out, err := c.PatchRecord(ctx, "zone1", cur, platform.RecordPatch{Value: &v})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.lastBody) != 1 || f.lastBody["content"] != "new.example.net" {
		t.Errorf("patch body = %v, want content only", f.lastBody)
	}
	if out.Value != "new.example.net" || out.TTL != 300 || out.Proxied == nil || !*out.Proxied || out.Extra["comment"] != "keep me" {
		t.Errorf("patched record = %+v", *out)
	}
	if f.count("PATCH /zones/zone1/dns_records/apex") != 1 || f.count("DELETE") != 0 || f.count("PUT") != 0 || f.count("POST") != 0 {
		t.Errorf("requests = %v", f.requests)
	}
	// Proxied and TTL alone.
	px, ttl := false, 0
	if _, err := c.PatchRecord(ctx, "zone1", cur, platform.RecordPatch{Proxied: &px, TTL: &ttl}); err != nil {
		t.Fatal(err)
	}
	if len(f.lastBody) != 2 || f.lastBody["proxied"] != false || f.lastBody["ttl"] != float64(1) {
		t.Errorf("patch body = %v", f.lastBody)
	}
	// A data type travels as its components.
	srvRec := platform.Record{ID: "rec1", Type: "SRV"}
	sv := "10 5 5060 sip.example.com."
	if _, err := c.PatchRecord(ctx, "zone1", srvRec, platform.RecordPatch{Value: &sv}); err != nil {
		t.Fatal(err)
	}
	if d, ok := f.lastBody["data"].(map[string]any); !ok || d["target"] != "sip.example.com" || d["priority"] != float64(10) || d["port"] != float64(5060) {
		t.Errorf("srv patch body = %v", f.lastBody)
	}
	if _, err := c.PatchRecord(ctx, "zone1", srvRec, platform.RecordPatch{Value: ptr("nonsense")}); !errors.Is(err, platform.ErrInvalidInput) {
		t.Errorf("bad SRV text = %v", err)
	}
}

func ptr(s string) *string { return &s }

// A new record of a data type given as text is sent as data.
func TestCreateDataRecordFromText(t *testing.T) {
	f, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()
	if _, err := c.CreateRecord(ctx, "zone1", platform.Record{Name: "example.com", Type: "CAA", Value: `0 issue "letsencrypt.org"`}); err != nil {
		t.Fatal(err)
	}
	if d, ok := f.lastBody["data"].(map[string]any); !ok || d["tag"] != "issue" || d["value"] != "letsencrypt.org" || d["flags"] != float64(0) {
		t.Errorf("caa body = %v", f.lastBody)
	}
	if _, ok := f.lastBody["content"]; ok {
		t.Errorf("content sent with data: %v", f.lastBody)
	}
	for typ, text := range map[string]string{
		"TLSA":   "3 1 0 abcd",
		"URI":    `10 1 "https://example.com/"`,
		"NAPTR":  `100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!" .`,
		"DS":     "2371 13 2 1F987CC6" + strings.Repeat("0", 56),
		"DNSKEY": "257 3 13 AbCd",
		"CERT":   "1 0 0 AbCd",
	} {
		if d, _, err := dataFromText(typ, text, nil); err != nil || len(d) == 0 {
			t.Errorf("dataFromText(%s, %q) = %v, %v", typ, text, d, err)
		}
	}
}

// An update of a listed SRV record sends its new value, not the old
// components it carries in Extra; text that cannot be read falls back to
// them.
func TestDataBodyPrefersTheValue(t *testing.T) {
	old := map[string]any{"data": map[string]any{"priority": 10, "weight": 5, "port": 5060, "target": "old.example.com"}}
	b := mustBody(t, platform.Record{Name: "_sip._tcp.example.com", Type: "SRV", Value: "6 5061 new.example.com", Priority: intp(20), Extra: old})
	if b.Data["target"] != "new.example.com" || b.Data["port"] != 5061 || b.Data["priority"] != 20 || b.Content != "" {
		t.Errorf("body = %+v", b)
	}
	b = mustBody(t, platform.Record{Name: "_sip._tcp.example.com", Type: "SRV", Value: "unreadable", Extra: old})
	if b.Data["target"] != "old.example.com" || b.Content != "" {
		t.Errorf("fallback body = %+v", b)
	}
}

// Every page is read, by total_pages; a page past the end is an empty
// result, not an error.
func TestListRecordsReadsEveryPage(t *testing.T) {
	f, srv := newFake(t)
	f.maxPerPage = 0
	c := openClient(t, srv, "good-token", "")
	f.records["zone1"] = nil
	for i := 0; i < 203; i++ {
		f.records["zone1"] = append(f.records["zone1"], map[string]any{
			"id": fmt.Sprintf("p%d", i), "name": fmt.Sprintf("h%d.example.com", i), "type": "A", "content": "203.0.113.1", "ttl": 1,
		})
	}
	recs, err := c.ListRecords(context.Background(), "zone1")
	if err != nil || len(recs) != 203 || recs[100].ID != "p100" || recs[202].ID != "p202" {
		t.Fatalf("records = %d, %v", len(recs), err)
	}
	if n := f.count("GET /zones/zone1/dns_records"); n != 3 {
		t.Errorf("pages read = %d, want 3", n)
	}
	// Without total_pages, a full last page is followed by an empty one.
	f.noTotalPages = true
	f.records["zone1"] = f.records["zone1"][:200]
	recs, err = c.ListRecords(context.Background(), "zone1")
	if err != nil || len(recs) != 200 {
		t.Fatalf("records = %d, %v", len(recs), err)
	}
}

func intp(n int) *int { return &n }

// withoutZone is a record as a single-record response returns it: Cloudflare
// dropped zone_id and zone_name from DNS record responses on 2024-11-30.
func withoutZone(rec map[string]any) map[string]any {
	out := make(map[string]any, len(rec))
	for k, v := range rec {
		if k != "zone_id" && k != "zone_name" {
			out[k] = v
		}
	}
	return out
}

// The records Create, Update and Patch return carry the zone the request
// named, though the response no longer has zone_id.
func TestWrittenRecordsCarryZoneID(t *testing.T) {
	_, srv := newFake(t)
	c := openClient(t, srv, "good-token", "")
	ctx := context.Background()
	created, err := c.CreateRecord(ctx, "zone1", platform.Record{Name: "new.example.com", Type: "A", Value: "203.0.113.10", TTL: 300})
	if err != nil {
		t.Fatal(err)
	}
	if created.ZoneID != "zone1" {
		t.Errorf("create zone_id = %q, want zone1", created.ZoneID)
	}
	created.Value = "203.0.113.11"
	updated, err := c.UpdateRecord(ctx, "zone1", *created)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ZoneID != "zone1" {
		t.Errorf("update zone_id = %q, want zone1", updated.ZoneID)
	}
	v := "203.0.113.12"
	patched, err := c.PatchRecord(ctx, "zone1", *updated, platform.RecordPatch{Value: &v})
	if err != nil {
		t.Fatal(err)
	}
	if patched.ZoneID != "zone1" {
		t.Errorf("patch zone_id = %q, want zone1", patched.ZoneID)
	}
}

// The usage line of account enable (and add) shows the accounts as
// optional, since without them it opens the list of enabled accounts;
// disable (and remove) never opens it and shows them as required.
func TestAccountUsageLinesShowWhichCommandOpensTheList(t *testing.T) {
	root := Command(nil)
	for sub, list := range map[string]bool{"enable": true, "add": true, "disable": false, "remove": false} {
		c, _, err := root.Find([]string{"account", sub})
		if err != nil || c.Name() != sub {
			t.Errorf("account %s: %v", sub, err)
			continue
		}
		want := sub + " <account>..."
		if list {
			want = sub + " [<account>...]"
		}
		if c.Use != want {
			t.Errorf("account %s: usage %q, want %q", sub, c.Use, want)
		}
	}
}
