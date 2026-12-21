package spaceship

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const testKey, testSecret = "abc123def456", "secret-XYZ-789"

var testCred = credentials{key: testKey, secret: testSecret}

// allScopes are the scopes of a key that does everything polyctl does.
var allScopes = []string{scopeDomainsRead, scopeDomainsWrite, scopeDomainsTransfer, scopeRecordsRead, scopeRecordsWrite}

// object is a JSON object as the API has it. The fake keeps domains and
// records in that form, so that the tests meet the API document and not the
// types of this package.
type object = map[string]any

// fakeSpaceship is an in-memory stand-in for the Spaceship REST API: it
// refuses what the API refuses of the requests polyctl makes.
type fakeSpaceship struct {
	t *testing.T

	mu      sync.Mutex
	scopes  []string
	domains map[string]object
	records map[string][]object
	// stale holds the settings back: an answer after a write still has the
	// former value.
	stale bool
	// refuseSame refuses a setting the domain has already.
	refuseSame bool
	refusals   []*refusal
	requests   []request
}

// refusal is an answer the fake gives instead of its own.
type refusal struct {
	// call is the method and the path of the requests it answers.
	call string
	// times is how many of them it answers, 0 for every one.
	times, served int
	status        int
	code, detail  string
	retryAfter    string
}

type request struct{ method, path, query, body string }

func newFake(t *testing.T) (*fakeSpaceship, *httptest.Server) {
	t.Helper()
	f := &fakeSpaceship{t: t, scopes: allScopes, domains: map[string]object{}, records: map[string][]object{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// addDomain adds a registered domain. Without ns it uses the nameservers of
// Spaceship.
func (f *fakeSpaceship) addDomain(name string, ns ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	servers := object{"provider": "basic", "hosts": []string{"launch1.spaceship.net", "launch2.spaceship.net"}}
	if len(ns) > 0 {
		servers = object{"provider": "custom", "hosts": ns}
	}
	f.domains[name] = object{
		"name": name, "unicodeName": name, "isPremium": false, "autoRenew": false,
		"registrationDate": "2025-01-02T03:04:05.000Z", "expirationDate": "2030-01-02T03:04:05.000Z",
		"lifecycleStatus": "registered", "verificationStatus": "success", "eppStatuses": []string{"clientTransferProhibited"},
		"suspensions": []object{}, "privacyProtection": object{"contactForm": true, "level": "high"},
		"nameservers": servers, "contacts": object{"registrant": "1ZdMXpapqp9sle5dl8BlppTJXAzf5"},
	}
}

// setRecords sets the records of a domain, written in JSON as the API gives
// them. One without a group is a custom record.
func (f *fakeSpaceship) setRecords(domain string, recs ...string) {
	f.t.Helper()
	var out []object
	for _, r := range recs {
		var o object
		if err := json.Unmarshal([]byte(r), &o); err != nil {
			f.t.Fatalf("record %s: %v", r, err)
		}
		if o["group"] == nil {
			o["group"] = object{"type": "custom"}
		}
		out = append(out, o)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[domain] = out
}

// list is the records of a domain, each as "TYPE name field=value... ttl",
// sorted.
func (f *fakeSpaceship) list(domain string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records[domain] {
		s := fmt.Sprintf("%v %v", r["type"], r["name"])
		for _, k := range slices.Sorted(maps.Keys(r)) {
			if !slices.Contains([]string{"type", "name", "ttl", "group"}, k) {
				s += fmt.Sprintf(" %s=%v", k, r[k])
			}
		}
		out = append(out, fmt.Sprintf("%s %v", s, r["ttl"]))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func (f *fakeSpaceship) refuse(r refusal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refusals = append(f.refusals, &r)
}

// forget drops the requests and the refusals so far.
func (f *fakeSpaceship) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests, f.refusals = nil, nil
}

// calls are the requests so far, as "METHOD path?query".
func (f *fakeSpaceship) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		s := r.method + " " + r.path
		if r.query != "" {
			s += "?" + r.query
		}
		out = append(out, s)
	}
	return out
}

// writes are the requests so far that change something, as "METHOD path
// body".
func (f *fakeSpaceship) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		if r.method == http.MethodPut || r.method == http.MethodDelete {
			out = append(out, r.method+" "+r.path+" "+r.body)
		}
	}
	return out
}

// sent are the writes of records so far: "PUT" or "DELETE" with the items,
// and "force" in front of those of a forced write.
func (f *fakeSpaceship) sent() []string {
	var out []string
	for _, w := range f.writes() {
		method, rest, _ := strings.Cut(w, " ")
		_, body, _ := strings.Cut(rest, " ")
		if items, ok := strings.CutPrefix(body, `{"force":true,"items":`); ok {
			method, body = method+" force", strings.TrimSuffix(items, "}")
		} else if items, ok := strings.CutPrefix(body, `{"items":`); ok {
			body = strings.TrimSuffix(items, "}")
		}
		out = append(out, method+" "+body)
	}
	return out
}

func answer(w http.ResponseWriter, status int, v any) {
	if v == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem answers with an error of the API. fields are pairs of a field and
// what is wrong with it.
func problem(w http.ResponseWriter, status int, code, detail string, fields ...string) {
	body := object{"detail": detail, "data": object{}}
	if status == http.StatusUnauthorized {
		delete(body, "data")
	}
	if len(fields) > 0 {
		var data []object
		for i := 0; i+1 < len(fields); i += 2 {
			data = append(data, object{"field": fields[i], "details": fields[i+1]})
		}
		body["data"] = data
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("spaceship-error-code", code)
	w.Header().Set("spaceship-operation-id", "op-1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeSpaceship) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	path := r.URL.EscapedPath()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request{r.Method, path, r.URL.RawQuery, strings.TrimSpace(string(raw))})
	if r.Header.Get("X-API-Key") != testKey || r.Header.Get("X-API-Secret") != testSecret {
		problem(w, http.StatusUnauthorized, "application.auth.unauthorized", "Unauthorized")
		return
	}
	for _, x := range f.refusals {
		if x.call != r.Method+" "+path || x.times > 0 && x.served >= x.times {
			continue
		}
		x.served++
		if x.retryAfter != "" {
			w.Header().Set("Retry-After", x.retryAfter)
		}
		problem(w, x.status, x.code, x.detail)
		return
	}
	scoped := func(scope string) bool {
		if slices.Contains(f.scopes, scope) {
			return true
		}
		problem(w, http.StatusForbidden, "application.auth.forbidden", "Forbidden")
		return false
	}
	var body any
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			problem(w, http.StatusBadRequest, "application.request.malformed", err.Error())
			return
		}
	}
	call := r.Method + " " + strings.TrimPrefix(path, "/v1")
	switch {
	case call == "GET /domains":
		if scoped(scopeDomainsRead) {
			f.listDomains(w, r.URL.Query())
		}
	case call == "POST /domains/available":
		if scoped(scopeDomainsRead) {
			f.available(w, body)
		}
	case call == "POST /domains/pricing/query":
		if scoped(scopeDomainsRead) {
			f.pricing(w, body)
		}
	case strings.HasPrefix(path, "/v1/domains/"):
		name, setting, _ := strings.Cut(strings.TrimPrefix(path, "/v1/domains/"), "/")
		scope := map[string]string{"GET ": scopeDomainsRead, "PUT autorenew": scopeDomainsWrite, "PUT nameservers": scopeDomainsWrite, "PUT transfer/lock": scopeDomainsTransfer}[r.Method+" "+setting]
		if scope == "" {
			f.t.Errorf("the API has no %s %s", r.Method, path)
			http.NotFound(w, r)
			return
		}
		if !scoped(scope) {
			return
		}
		f.domain(w, name, setting, body)
	case strings.HasPrefix(path, "/v1/dns/records/"):
		name := strings.TrimPrefix(path, "/v1/dns/records/")
		scope := scopeRecordsWrite
		if r.Method == http.MethodGet {
			scope = scopeRecordsRead
		}
		if !scoped(scope) {
			return
		}
		f.zone(w, r, name, body)
	default:
		f.t.Errorf("the API has no %s %s", r.Method, path)
		http.NotFound(w, r)
	}
}

// paged is the page of a list of n that q asks for. It answers a request out
// of the limits of the API.
func paged(w http.ResponseWriter, q url.Values, n, maxTake int, orders ...string) (from, to int, ok bool) {
	take, err := strconv.Atoi(q.Get("take"))
	skip, err2 := strconv.Atoi(q.Get("skip"))
	if err != nil || err2 != nil || take < 1 || take > maxTake || skip < 0 {
		problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "take", fmt.Sprintf("must be between 1 and %d", maxTake))
		return 0, 0, false
	}
	if o := q.Get("orderBy"); o != "" && !slices.Contains(orders, strings.TrimPrefix(o, "-")) {
		problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "orderBy", "unknown order")
		return 0, 0, false
	}
	from = min(skip, n)
	return from, min(from+take, n), true
}

func (f *fakeSpaceship) listDomains(w http.ResponseWriter, q url.Values) {
	names := slices.Sorted(maps.Keys(f.domains))
	from, to, ok := paged(w, q, len(names), 100, "name", "unicodeName", "registrationDate", "expirationDate")
	if !ok {
		return
	}
	items := []object{}
	for _, n := range names[from:to] {
		items = append(items, f.domains[n])
	}
	answer(w, http.StatusOK, object{"items": items, "total": len(names)})
}

// nameList reads the names of a check.
func nameList(w http.ResponseWriter, body any) ([]string, bool) {
	o, _ := body.(object)
	list, _ := o["domains"].([]any)
	var out []string
	for _, n := range list {
		s, _ := n.(string)
		if s != strings.ToLower(s) || strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
			problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "domains", s+" is not an A-label")
			return nil, false
		}
		out = append(out, s)
	}
	if len(out) < 1 || len(out) > 20 {
		problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "domains", "must hold 1 to 20 names")
		return nil, false
	}
	return out, true
}

// available answers a check: a name that starts with "free" or "rare" is
// available, .example is no TLD Spaceship sells.
func (f *fakeSpaceship) available(w http.ResponseWriter, body any) {
	names, ok := nameList(w, body)
	if !ok {
		return
	}
	out := []object{}
	for _, n := range names {
		result := "taken"
		switch {
		case strings.HasPrefix(n, "free"), strings.HasPrefix(n, "rare"):
			result = "available"
		case strings.HasSuffix(n, ".example"):
			result = "tldNotSupported"
		case strings.HasPrefix(n, "-"):
			result = "invalidDomainName"
		case strings.HasPrefix(n, "lost"):
			result = "unexpectedError"
		case strings.HasPrefix(n, "unanswered"):
			continue
		}
		out = append(out, object{"domain": n, "result": result, "premiumPricing": []object{}})
	}
	answer(w, http.StatusOK, object{"domains": out})
}

// pricing prices names as the examples of the API document do.
func (f *fakeSpaceship) pricing(w http.ResponseWriter, body any) {
	names, ok := nameList(w, body)
	if !ok {
		return
	}
	price := func(final, regular string) []object {
		money := func(s string) object { return object{"amount": s, "currency": "USD"} }
		return []object{{"period": object{"value": 1, "unit": "y"}, "priceInDefaultCurrency": object{"finalPrice": money(final), "regularPrice": money(regular)}}}
	}
	out := []object{}
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "free"):
			out = append(out, object{"domain": n, "priceClass": "standard", "prices": object{"register": price("5.98", "10.98"), "renew": price("10.98", "10.98")}})
		case strings.HasPrefix(n, "rare"):
			out = append(out, object{"domain": n, "priceClass": "premium", "prices": object{"register": price("999.99", "999.99"), "renew": price("999.99", "999.99")}})
		default:
			out = append(out, object{"domain": n, "errorCode": "tldNotSupported"})
		}
	}
	answer(w, http.StatusOK, object{"domains": out})
}

// domain answers the requests about one domain: its details, or one of its
// settings in the body.
func (f *fakeSpaceship) domain(w http.ResponseWriter, name, setting string, body any) {
	d, ok := f.domains[name]
	if !ok {
		problem(w, http.StatusNotFound, "business.notFound.userDomainNotFound", fmt.Sprintf("Domain '%s' not found for User 'user1'", name))
		return
	}
	if setting == "" {
		answer(w, http.StatusOK, d)
		return
	}
	in, _ := body.(object)
	next := maps.Clone(d)
	result := in
	same := false
	switch setting {
	case "autorenew":
		on, ok := in["isEnabled"].(bool)
		if !ok || len(in) != 1 {
			problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "isEnabled", "is required")
			return
		}
		same, next["autoRenew"] = d["autoRenew"] == on, on
	case "transfer/lock":
		on, ok := in["isLocked"].(bool)
		if !ok || len(in) != 1 {
			problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "isLocked", "is required")
			return
		}
		statuses, _ := d["eppStatuses"].([]string)
		same = slices.Contains(statuses, "clientTransferProhibited") == on
		statuses = slices.DeleteFunc(slices.Clone(statuses), func(s string) bool { return s == "clientTransferProhibited" })
		if on {
			statuses = append(statuses, "clientTransferProhibited")
		}
		next["eppStatuses"] = statuses
	case "nameservers":
		var hosts []string
		list, _ := in["hosts"].([]any)
		for _, h := range list {
			hosts = append(hosts, fmt.Sprint(h))
		}
		switch p := in["provider"]; {
		case p == "basic" && in["hosts"] == nil:
			hosts = []string{"launch1.spaceship.net", "launch2.spaceship.net"}
			result = object{"provider": "basic"}
		case p == "custom" && len(hosts) >= 2 && len(hosts) <= 12:
		default:
			problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "hosts", "must hold 2 to 12 hosts with custom, none with basic")
			return
		}
		before, _ := d["nameservers"].(object)
		same = before["provider"] == in["provider"] && slices.Equal(before["hosts"].([]string), hosts)
		next["nameservers"] = object{"provider": in["provider"], "hosts": hosts}
	}
	if same && f.refuseSame {
		problem(w, http.StatusUnprocessableEntity, "business.domain.sameSetting", "The domain has this setting already.")
		return
	}
	if !f.stale {
		f.domains[name] = next
	}
	answer(w, http.StatusOK, result)
}

// itemFields are the fields of a record of each type besides its type, name
// and ttl, by the API document: n is a number and s text, and ? marks one
// that may be left out.
var itemFields = map[string]map[string]string{
	"A":     {"address": "s"},
	"AAAA":  {"address": "s"},
	"ALIAS": {"aliasName": "s"},
	"CNAME": {"cname": "s"},
	"NS":    {"nameserver": "s"},
	"PTR":   {"pointer": "s"},
	"MX":    {"exchange": "s", "preference": "n"},
	"TXT":   {"value": "s"},
	"CAA":   {"flag": "n", "tag": "s", "value": "s"},
	"SRV":   {"service": "s", "protocol": "s", "priority": "n", "weight": "n", "port": "n", "target": "s"},
	"TLSA":  {"port": "s", "protocol": "s", "usage": "n", "selector": "n", "matching": "n", "associationData": "s"},
	"HTTPS": {"port": "s?", "scheme": "s?", "svcPriority": "n", "targetName": "s", "svcParams": "s"},
	"SVCB":  {"port": "s?", "scheme": "s?", "svcPriority": "n", "targetName": "s", "svcParams": "s"},
}

// checkItem says what is wrong with a record of a write, "" when nothing is.
// A delete takes no ttl.
func checkItem(item object, del bool) string {
	typ, _ := item["type"].(string)
	fields, ok := itemFields[typ]
	if !ok {
		return fmt.Sprintf("type %v is unknown", item["type"])
	}
	if name, _ := item["name"].(string); name == "" {
		return "name is required"
	}
	for k, v := range item {
		kind := strings.TrimSuffix(fields[k], "?")
		switch k {
		case "type", "name":
			kind = "s"
		case "ttl":
			kind = "n"
			if del {
				return "ttl is not a field of a delete"
			}
			if n, err := strconv.Atoi(fmt.Sprint(v)); err != nil || n < 60 || n > 3600 {
				return "ttl must be between 60 and 3600"
			}
		}
		_, number := v.(json.Number)
		_, text := v.(string)
		if kind == "" || kind == "n" && !number || kind == "s" && !text {
			return fmt.Sprintf("%s %v is not a field of a %s record", k, v, typ)
		}
	}
	for k, kind := range fields {
		if _, ok := item[k]; !ok && !strings.HasSuffix(kind, "?") {
			return k + " is required"
		}
	}
	if item["port"] != nil && item["scheme"] == nil && (typ == "HTTPS" || typ == "SVCB") {
		return "a port needs a scheme"
	}
	return ""
}

// identity tells records apart as the API does: by type, name and values.
func identity(r object) string {
	c := maps.Clone(r)
	delete(c, "ttl")
	delete(c, "group")
	b, _ := json.Marshal(c)
	return string(b)
}

// conflict says why the API does not put r beside have, "" when it does.
func conflict(have []object, r object) string {
	alone := func(o object) bool { return o["type"] == "CNAME" }
	for _, h := range have {
		if h["name"] != r["name"] || h["type"] == "NS" && r["name"] == "@" {
			continue
		}
		if alone(h) || alone(r) || h["type"] == "ALIAS" && r["type"] == "ALIAS" {
			return fmt.Sprintf("%v %v conflicts with the %v record of the name", r["type"], r["name"], h["type"])
		}
	}
	return ""
}

// zone answers the requests about the records of a domain.
func (f *fakeSpaceship) zone(w http.ResponseWriter, r *http.Request, name string, body any) {
	if f.domains[name] == nil {
		problem(w, http.StatusNotFound, "business.notFound", "SOA record for domain "+name+" not found.")
		return
	}
	var items []any
	force := false
	switch r.Method {
	case http.MethodGet:
		recs := f.records[name]
		from, to, ok := paged(w, r.URL.Query(), len(recs), 500, "type", "name")
		if ok {
			answer(w, http.StatusOK, object{"items": append([]object{}, recs[from:to]...), "total": len(recs)})
		}
		return
	case http.MethodPut:
		o, _ := body.(object)
		items, _ = o["items"].([]any)
		force, _ = o["force"].(bool)
	case http.MethodDelete:
		items, _ = body.([]any)
	}
	if len(items) < 1 || len(items) > 500 {
		problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", "items", "must hold 1 to 500 records")
		return
	}
	// The records of a request are written together or not at all.
	next := slices.Clone(f.records[name])
	for i, x := range items {
		item, _ := x.(object)
		if why := checkItem(item, r.Method == http.MethodDelete); why != "" {
			problem(w, http.StatusUnprocessableEntity, "business.validation", "Validation failed.", fmt.Sprintf("items[%d]", i), why)
			return
		}
		at := slices.IndexFunc(next, func(h object) bool { return identity(h) == identity(item) })
		if at >= 0 && next[at]["group"].(object)["type"] != "custom" {
			f.t.Errorf("%s of a record that is not a custom one: %v", r.Method, next[at])
		}
		if r.Method == http.MethodDelete {
			if at < 0 {
				problem(w, http.StatusNotFound, "business.record.notFound", "Record not found.")
				return
			}
			next = slices.Delete(next, at, at+1)
			continue
		}
		if item["ttl"] == nil {
			f.t.Errorf("a record is written without a TTL: %v", item)
		}
		if at >= 0 {
			c := maps.Clone(next[at])
			c["ttl"] = item["ttl"]
			next[at] = c
			continue
		}
		if why := conflict(next, item); why != "" && !force {
			problem(w, http.StatusUnprocessableEntity, "business.record.conflict", "Validation failed.", fmt.Sprintf("items[%d]", i), why)
			return
		}
		c := maps.Clone(item)
		c["group"] = object{"type": "custom"}
		next = append(next, c)
	}
	f.records[name] = next
	answer(w, http.StatusNoContent, nil)
}
