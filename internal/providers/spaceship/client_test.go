package spaceship

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

func TestVerify(t *testing.T) {
	f, c := newTestClient(t)
	f.addDomain("other.example")
	id, err := c.Verify(context.Background())
	if err != nil || id.Account != "API key abc123..." || id.Extra["domains"] != "2" || id.Extra["first_domain"] != "example.com" {
		t.Errorf("Verify = %+v, %v", id, err)
	}
	if calls := f.calls(); len(calls) != 1 || !strings.Contains(calls[0], "take=1") {
		t.Errorf("one domain is enough to verify a key: %v", calls)
	}
	if strings.Contains(fmt.Sprint(id), testKey) || strings.Contains(fmt.Sprint(id), testSecret) {
		t.Errorf("the identity shows the credentials: %+v", id)
	}
	f.domains = map[string]object{}
	if id, err := c.Verify(context.Background()); err != nil || id.Extra["domains"] != "0" || id.Extra["first_domain"] != "" {
		t.Errorf("an account without domains: %+v, %v", id, err)
	}
}

// The inventory holds every domain, and the zones and records of those whose
// DNS Spaceship serves.
func TestSync(t *testing.T) {
	f, c := newTestClient(t)
	f.addDomain("elsewhere.example", "ns1.example.net", "ns2.example.net")
	f.addDomain("parked.example")
	f.domains["parked.example"]["lifecycleStatus"] = "grace2"
	for _, d := range []string{"example.com", "elsewhere.example", "parked.example"} {
		f.setRecords(d, `{"type":"A","name":"www","address":"203.0.113.1","ttl":600}`)
	}
	for typ, want := range map[platform.ResourceType][]string{
		platform.ResDomain:    {"elsewhere.example", "example.com", "parked.example"},
		platform.ResZone:      {"example.com"},
		platform.ResDNSRecord: {"example.com|A|www|203.0.113.1"},
	} {
		rs, err := c.Sync(context.Background(), typ)
		var ids []string
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
		if slices.Sort(ids); err != nil || !slices.Equal(ids, want) {
			t.Errorf("%s: %v, %v; want %v", typ, ids, err, want)
		}
	}
	zones, err := c.ListZones(context.Background())
	if err != nil || len(zones) != 3 || zones[0].Status != registrar.ZoneInactive || zones[1].Status != registrar.ZoneActive {
		t.Errorf("ListZones = %+v, %v", zones, err)
	}
}

// The settings of a domain, each with what it sends.
var settingsOf = []struct {
	name string
	set  func(context.Context, *client) error
	is   func(platform.Domain) bool
	sent string
}{
	{"nameservers", func(ctx context.Context, c *client) error {
		return c.SetNameservers(ctx, "Example.com", []string{"ns2.example.net", "ns1.example.net"})
	}, func(d platform.Domain) bool {
		return slices.Equal(d.Nameservers, []string{"ns2.example.net", "ns1.example.net"}) && d.Extra[extraNSProvider] == nsCustom
	}, `PUT /v1/domains/example.com/nameservers {"provider":"custom","hosts":["ns2.example.net","ns1.example.net"]}`},
	{"automatic renewal", func(ctx context.Context, c *client) error { return c.SetAutoRenew(ctx, "Example.com", true) },
		func(d platform.Domain) bool { return d.AutoRenew != nil && *d.AutoRenew },
		`PUT /v1/domains/example.com/autorenew {"isEnabled":true}`},
	{"transfer lock", func(ctx context.Context, c *client) error { return c.SetLocked(ctx, "Example.com", false) },
		func(d platform.Domain) bool { return d.Locked != nil && !*d.Locked },
		`PUT /v1/domains/example.com/transfer/lock {"isLocked":false}`},
}

// A setting that was written shows in what is read after it, also while
// Spaceship still answers with the former value, and by every client of the
// run.
func TestSettingsShowAtOnce(t *testing.T) {
	ctx := context.Background()
	for _, stale := range []bool{false, true} {
		for _, s := range settingsOf {
			f, srv := newFake(t)
			f.addDomain("example.com")
			f.stale = stale
			p := &provider{}
			if err := s.set(ctx, p.client(srv.URL, testCred)); err != nil {
				t.Errorf("%s: %v", s.name, err)
				continue
			}
			if w := f.writes(); !slices.Equal(w, []string{s.sent}) {
				t.Errorf("%s: sent %v, want %s", s.name, w, s.sent)
			}
			next := p.client(srv.URL, testCred)
			d, err := next.GetDomain(ctx, "example.com")
			if err != nil || !s.is(*d) {
				t.Errorf("%s, stale %v: GetDomain = %+v, %v", s.name, stale, d, err)
			}
			list, err := next.ListDomains(ctx)
			if err != nil || len(list) != 1 || !s.is(list[0]) {
				t.Errorf("%s, stale %v: ListDomains = %+v, %v", s.name, stale, list, err)
			}
			// Another account, and another run, do not see it.
			if d, err := (&provider{}).client(srv.URL, testCred).GetDomain(ctx, "example.com"); stale && (err != nil || s.is(*d)) {
				t.Errorf("%s: the next run reads %+v, %v", s.name, d, err)
			}
		}
	}
}

// Back to Spaceship's nameservers: they are set by name, and the domain is a
// zone of Spaceship again.
func TestSetNameserversOfSpaceship(t *testing.T) {
	f, c := newTestClient(t)
	f.addDomain("example.com", "ns1.example.net", "ns2.example.net")
	f.stale = true
	ctx := context.Background()
	if err := c.SetNameservers(ctx, "example.com", basicHosts); err != nil || !slices.Equal(f.writes(), []string{`PUT /v1/domains/example.com/nameservers {"provider":"basic"}`}) {
		t.Fatalf("SetNameservers: %v, %v", err, f.writes())
	}
	d, err := c.GetDomain(ctx, "example.com")
	if err != nil || !slices.Equal(d.Nameservers, basicHosts) || zoneFromDomain(*d).Status != registrar.ZoneActive {
		t.Errorf("GetDomain = %+v, %v", d, err)
	}
	f.forget()
	if err := c.SetNameservers(ctx, "example.com", []string{"ns1.example.net"}); !errors.Is(err, platform.ErrInvalidInput) || len(f.calls()) != 0 {
		t.Errorf("one nameserver: %v, %v", err, f.calls())
	}
}

// A setting the domain has already is as good as set, even where Spaceship
// refuses to set it again; another refusal is an error.
func TestSettingsThatAreInPlace(t *testing.T) {
	ctx := context.Background()
	for _, s := range settingsOf {
		f, c := newTestClient(t)
		if err := s.set(ctx, c); err != nil {
			t.Fatal(err)
		}
		f.refuseSame = true
		c.written = &settings{}
		if err := s.set(ctx, c); err != nil {
			t.Errorf("%s again: %v", s.name, err)
		}

		f, c = newTestClient(t)
		path := strings.Fields(s.sent)
		f.refuse(refusal{call: path[0] + " " + path[1], status: http.StatusUnprocessableEntity, detail: "The domain is on hold."})
		if err := s.set(ctx, c); err == nil || !strings.Contains(err.Error(), "HTTP 422: The domain is on hold") {
			t.Errorf("%s refused: %v", s.name, err)
		}
		if d, err := c.GetDomain(ctx, "example.com"); err != nil || s.is(*d) {
			t.Errorf("%s was refused and still shows: %+v, %v", s.name, d, err)
		}
	}
}

func TestCheckAvailable(t *testing.T) {
	ctx := context.Background()
	f, c := newTestClient(t)
	names := []string{"Free.com", "taken.com", "shop.example", "rare.io", "free.com", "lost.com", "unanswered.com"}
	got, err := c.CheckAvailable(ctx, names, t.Fatalf)
	if err != nil || len(got) != 6 {
		t.Fatalf("CheckAvailable = %+v, %v", got, err)
	}
	var lines []string
	for _, a := range got {
		lines = append(lines, fmt.Sprintf("%s %v premium=%v %q %q %q", a.Domain, a.Available, a.Premium, a.Register.String(), a.Renew.String(), a.reason()))
	}
	want := []string{
		`free.com true premium=false "5.98 USD for 1 year (regular 10.98)" "10.98 USD for 1 year" ""`,
		`taken.com false premium=false "" "" "taken"`,
		`shop.example false premium=false "" "" "Spaceship does not sell this TLD"`,
		`rare.io true premium=true "999.99 USD for 1 year" "999.99 USD for 1 year" ""`,
		`lost.com false premium=false "" "" "Spaceship could not tell: try again"`,
		`unanswered.com false premium=false "" "" "Spaceship could not tell: try again"`,
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	// The prices are asked of the available names only.
	if body := f.requests[1].body; f.requests[1].path != "/v1/domains/pricing/query" || body != `{"domains":["free.com","rare.io"]}` {
		t.Errorf("prices: %+v", f.requests)
	}

	// Without the prices the answer is still one.
	f.forget()
	f.refuse(refusal{call: "POST /v1/domains/pricing/query", status: http.StatusUnprocessableEntity, detail: "No prices today."})
	var warned []string
	got, err = c.CheckAvailable(ctx, []string{"free.com"}, func(format string, args ...any) { warned = append(warned, fmt.Sprintf(format, args...)) })
	if err != nil || len(got) != 1 || !got[0].Available || got[0].Register != nil || len(warned) != 1 || !strings.Contains(warned[0], "the prices are not known: spaceship: get the prices of free.com: HTTP 422: No prices today") {
		t.Errorf("without prices: %+v, %v, %v", got, err, warned)
	}

	// No more names are asked about at once than the API takes.
	f.forget()
	names = nil
	for i := range checkBatch + 1 {
		names = append(names, fmt.Sprintf("taken%d.com", i))
	}
	if got, err := c.CheckAvailable(ctx, names, t.Fatalf); err != nil || len(got) != len(names) || len(f.calls()) != 2 {
		t.Errorf("%d names: %d answers, %v, %v", len(names), len(got), err, f.calls())
	}
}

func intp(n int) *int { return &n }

const (
	www1  = `{"type":"A","name":"www","address":"203.0.113.1","ttl":600}`
	www2  = `{"type":"A","name":"www","address":"203.0.113.2","ttl":900}`
	other = `{"type":"TXT","name":"www","value":"hello","ttl":600}`
	// redirect is a record of a URL redirect, which only the website changes.
	redirect = `{"type":"A","name":"go","address":"198.51.100.1","ttl":1800,"group":{"type":"product"}}`
)

func TestCreateRecord(t *testing.T) {
	ctx := context.Background()
	f, c := newTestClient(t)
	f.setRecords("example.com", www1, other, redirect)
	rec, err := c.CreateRecord(ctx, "Example.com", platform.Record{Name: "www.example.com", Type: "a", Value: "203.0.113.2"})
	if err != nil || rec.ID != "example.com|A|www|203.0.113.2" || rec.Name != "www.example.com" || rec.TTL != defaultTTL {
		t.Fatalf("CreateRecord = %+v, %v", rec, err)
	}
	// No record is written without a TTL, and only the new one is.
	if got := f.sent(); !slices.Equal(got, []string{`PUT [{"address":"203.0.113.2","name":"www","ttl":3600,"type":"A"}]`}) {
		t.Errorf("sent %v", got)
	}
	want := "A go address=198.51.100.1 1800\nA www address=203.0.113.1 600\nA www address=203.0.113.2 3600\nTXT www value=hello 600"
	if got := f.list("example.com"); got != want {
		t.Errorf("records:\n%s\nwant\n%s", got, want)
	}

	// Spaceship would take a record that is there already as a change of its
	// TTL: it is refused instead, whoever set it up.
	f.forget()
	for _, r := range []platform.Record{
		{Name: "www", Type: "A", Value: "203.0.113.1", TTL: 900},
		{Name: "go", Type: "A", Value: "198.51.100.1"},
	} {
		if _, err := c.CreateRecord(ctx, "example.com", r); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if w := f.writes(); len(w) != 0 {
		t.Errorf("sent %v", w)
	}
	// What the name cannot hold beside its records is refused by Spaceship.
	if _, err := c.CreateRecord(ctx, "example.com", platform.Record{Name: "www", Type: "CNAME", Value: "target.example.net"}); err == nil || !strings.Contains(err.Error(), "HTTP 422") || f.list("example.com") != want {
		t.Errorf("a CNAME beside other records: %v", err)
	}
	if _, err := c.CreateRecord(ctx, "gone.example", platform.Record{Name: "www", Type: "A", Value: "203.0.113.1"}); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("a domain of another account: %v", err)
	}
}

func TestUpdateRecord(t *testing.T) {
	ctx := context.Background()
	const id1 = "example.com|A|www|203.0.113.1"
	for _, tc := range []struct {
		name string
		rec  platform.Record
		id   string
		ttl  int
		sent []string
		list string
	}{
		{"the TTL alone", platform.Record{ID: id1, Name: "www", Type: "A", Value: "203.0.113.1", TTL: 1200}, id1, 1200,
			[]string{`PUT force [{"address":"203.0.113.1","name":"www","ttl":1200,"type":"A"}]`},
			"A www address=203.0.113.1 1200\nA www address=203.0.113.2 900\nTXT www value=hello 600"},
		// The TTL stays when none is given. The new record comes before the
		// old one goes.
		{"the value", platform.Record{ID: id1, Name: "www", Type: "A", Value: "203.0.113.9"}, "example.com|A|www|203.0.113.9", 600,
			[]string{`PUT [{"address":"203.0.113.9","name":"www","ttl":600,"type":"A"}]`, `DELETE [{"address":"203.0.113.1","name":"www","type":"A"}]`},
			"A www address=203.0.113.2 900\nA www address=203.0.113.9 600\nTXT www value=hello 600"},
		{"the name", platform.Record{ID: id1, Name: "api", Type: "A", Value: "203.0.113.1", TTL: 300}, "example.com|A|api|203.0.113.1", 300,
			[]string{`PUT [{"address":"203.0.113.1","name":"api","ttl":300,"type":"A"}]`, `DELETE [{"address":"203.0.113.1","name":"www","type":"A"}]`},
			"A api address=203.0.113.1 300\nA www address=203.0.113.2 900\nTXT www value=hello 600"},
	} {
		f, c := newTestClient(t)
		f.setRecords("example.com", www1, www2, other)
		got, err := c.UpdateRecord(ctx, "example.com", tc.rec)
		if err != nil || got.ID != tc.id || got.TTL != tc.ttl {
			t.Errorf("%s: %+v, %v", tc.name, got, err)
		}
		if !slices.Equal(f.sent(), tc.sent) || f.list("example.com") != tc.list {
			t.Errorf("%s: sent %v, records\n%s", tc.name, f.sent(), f.list("example.com"))
		}
	}

	// Errors write nothing.
	f, c := newTestClient(t)
	f.setRecords("example.com", www1, www2, redirect)
	for _, tc := range []struct {
		name string
		rec  platform.Record
		want string
		is   error
	}{
		{"no such record", platform.Record{ID: "example.com|A|www|203.0.113.7", Name: "www", Type: "A", Value: "203.0.113.8"}, "record example.com|A|www|203.0.113.7 in zone example.com", platform.ErrNotFound},
		{"the value of another record", platform.Record{ID: id1, Name: "www", Type: "A", Value: "203.0.113.2"}, "the record www.example.com A 203.0.113.2 already exists", nil},
		{"a record of a product", platform.Record{ID: "example.com|A|go|198.51.100.1|group=product", Name: "go", Type: "A", Value: "203.0.113.2"},
			"go.example.com A 198.51.100.1 is a record of a Spaceship product (such as a URL redirect), which the DNS API does not change: change or remove it on spaceship.com where it was set up", platform.ErrNotSupported},
		{"a TTL out of range", platform.Record{ID: id1, Name: "www", Type: "A", Value: "203.0.113.1", TTL: 86400}, "takes 60 to 3600 seconds", platform.ErrInvalidInput},
	} {
		if _, err := c.UpdateRecord(ctx, "example.com", tc.rec); err == nil || !strings.Contains(err.Error(), tc.want) || tc.is != nil && !errors.Is(err, tc.is) || len(f.writes()) != 0 {
			t.Errorf("%s: %v, sent %v", tc.name, err, f.writes())
		}
	}
}

// A CNAME cannot stand beside the one it replaces: the old one is deleted
// first, and written back when Spaceship refuses the new one.
func TestUpdateRecordThatClashes(t *testing.T) {
	ctx := context.Background()
	const cname = `{"type":"CNAME","name":"www","cname":"old.example.net","ttl":600}`
	change := platform.Record{ID: "example.com|CNAME|www|old.example.net", Name: "www", Type: "CNAME", Value: "new.example.net"}
	old, put := `[{"cname":"old.example.net","name":"www","type":"CNAME"}]`, `PUT [{"cname":"new.example.net","name":"www","ttl":600,"type":"CNAME"}]`
	back := `PUT [{"cname":"old.example.net","name":"www","ttl":600,"type":"CNAME"}]`

	f, c := newTestClient(t)
	f.setRecords("example.com", cname)
	if _, err := c.UpdateRecord(ctx, "example.com", change); err != nil || !slices.Equal(f.sent(), []string{"DELETE " + old, put}) || f.list("example.com") != "CNAME www cname=new.example.net 600" {
		t.Errorf("UpdateRecord: %v, sent %v, records %s", err, f.sent(), f.list("example.com"))
	}

	const puts = "PUT /v1/dns/records/example.com"
	f, c = newTestClient(t)
	f.setRecords("example.com", cname)
	f.refuse(refusal{call: puts, times: 1, status: http.StatusUnprocessableEntity, detail: "No."})
	_, err := c.UpdateRecord(ctx, "example.com", change)
	if err == nil || !strings.Contains(err.Error(), "HTTP 422: No; what it replaces was written back: www.example.com CNAME old.example.net") {
		t.Errorf("refused: %v", err)
	}
	if !slices.Equal(f.sent(), []string{"DELETE " + old, put, back}) || f.list("example.com") != "CNAME www cname=old.example.net 600" {
		t.Errorf("refused: sent %v, records %s", f.sent(), f.list("example.com"))
	}

	// Should that fail too, the message says what is lost.
	f, c = newTestClient(t)
	f.setRecords("example.com", cname)
	f.refuse(refusal{call: puts, status: http.StatusUnprocessableEntity, detail: "No."})
	_, err = c.UpdateRecord(ctx, "example.com", change)
	if err == nil || !strings.Contains(err.Error(), "could not be written back") || !strings.Contains(err.Error(), "add www.example.com CNAME old.example.net again with `polyctl dns add`") {
		t.Errorf("refused twice: %v", err)
	}
}

// An interrupted command still puts back what it deleted.
func TestRecordsAreWrittenBackAfterAnInterrupt(t *testing.T) {
	f, c := newTestClient(t)
	f.setRecords("example.com", `{"type":"CNAME","name":"www","cname":"old.example.net","ttl":600}`)
	ctx, cancel := context.WithCancel(context.Background())
	// The command is cancelled after the delete, before the new record.
	prepare := c.api.http.Prepare
	puts := 0
	c.api.http.Prepare = func(r *http.Request) {
		prepare(r)
		if r.Method == http.MethodPut {
			if puts++; puts == 1 {
				cancel()
			}
		}
	}
	_, err := c.UpdateRecord(ctx, "example.com", platform.Record{ID: "example.com|CNAME|www|old.example.net", Name: "www", Type: "CNAME", Value: "new.example.net"})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "was written back") || f.list("example.com") != "CNAME www cname=old.example.net 600" {
		t.Errorf("interrupted: %v, records %s", err, f.list("example.com"))
	}
}

// When only the old record cannot be deleted, both are there and the message
// says so.
func TestUpdateRecordWhoseOldOneStays(t *testing.T) {
	f, c := newTestClient(t)
	f.setRecords("example.com", www1)
	f.refuse(refusal{call: "DELETE /v1/dns/records/example.com", status: http.StatusUnprocessableEntity, detail: "No."})
	_, err := c.UpdateRecord(context.Background(), "example.com", platform.Record{ID: "example.com|A|www|203.0.113.1", Name: "www", Type: "A", Value: "203.0.113.9"})
	if err == nil || !strings.Contains(err.Error(), "www.example.com A 203.0.113.9 written, but what it replaces was not deleted (delete www.example.com A 203.0.113.1 with `polyctl dns delete`)") {
		t.Errorf("UpdateRecord: %v", err)
	}
	if got := f.list("example.com"); got != "A www address=203.0.113.1 600\nA www address=203.0.113.9 600" {
		t.Errorf("records:\n%s", got)
	}
}

func TestDeleteRecord(t *testing.T) {
	ctx := context.Background()
	f, c := newTestClient(t)
	f.setRecords("example.com", www1, www2, redirect)
	if err := c.DeleteRecord(ctx, "example.com", "example.com|A|www|203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	// The TTL is no part of what is deleted, and the zone is not read.
	if calls := f.sent(); len(f.calls()) != 1 || calls[0] != `DELETE [{"address":"203.0.113.1","name":"www","type":"A"}]` || strings.Contains(f.list("example.com"), "203.0.113.1 ") {
		t.Errorf("sent %v, records\n%s", f.calls(), f.list("example.com"))
	}
	if err := c.DeleteRecord(ctx, "example.com", "example.com|A|www|203.0.113.1"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("a record that is gone: %v", err)
	}
	f.forget()
	if err := c.DeleteRecord(ctx, "example.com", "example.com|A|go|198.51.100.1|group=product"); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("a record of a product: %v", err)
	}
	if err := c.DeleteRecord(ctx, "example.com", "123"); !errors.Is(err, platform.ErrInvalidInput) {
		t.Errorf("not an id: %v", err)
	}
	if len(f.calls()) != 0 {
		t.Errorf("sent %v", f.calls())
	}
}

func TestReplaceRecords(t *testing.T) {
	ctx := context.Background()
	a := func(ttl int, values ...string) []platform.Record {
		var out []platform.Record
		for _, v := range values {
			out = append(out, platform.Record{Name: "www.example.com", Type: "A", Value: v, TTL: ttl})
		}
		return out
	}
	for _, tc := range []struct {
		name string
		recs []platform.Record
		sent []string
		list string
	}{
		{"one stays, one goes, one comes", a(0, "203.0.113.2", "203.0.113.3"),
			[]string{`PUT [{"address":"203.0.113.3","name":"www","ttl":3600,"type":"A"}]`, `DELETE [{"address":"203.0.113.1","name":"www","type":"A"}]`},
			"A www address=203.0.113.2 900\nA www address=203.0.113.3 3600\nTXT www value=hello 600"},
		{"as they are", a(0, "203.0.113.2", "203.0.113.1", "203.0.113.1"), nil, "A www address=203.0.113.1 600\nA www address=203.0.113.2 900\nTXT www value=hello 600"},
		{"another TTL", a(900, "203.0.113.1", "203.0.113.2"),
			[]string{`PUT force [{"address":"203.0.113.1","name":"www","ttl":900,"type":"A"}]`},
			"A www address=203.0.113.1 900\nA www address=203.0.113.2 900\nTXT www value=hello 600"},
		{"a name without records of the type", []platform.Record{{Name: "@", Type: "MX", Value: "mail.example.com", Priority: intp(10), TTL: 300}},
			[]string{`PUT [{"exchange":"mail.example.com","name":"@","preference":10,"ttl":300,"type":"MX"}]`},
			"A www address=203.0.113.1 600\nA www address=203.0.113.2 900\nMX @ exchange=mail.example.com preference=10 300\nTXT www value=hello 600"},
		{"a value given twice", []platform.Record{{Name: "@", Type: "MX", Value: "mail.example.com", Priority: intp(10)}, {Name: "@", Type: "MX", Value: "MAIL.example.com.", Priority: intp(10)}},
			[]string{`PUT [{"exchange":"mail.example.com","name":"@","preference":10,"ttl":3600,"type":"MX"}]`},
			"A www address=203.0.113.1 600\nA www address=203.0.113.2 900\nMX @ exchange=mail.example.com preference=10 3600\nTXT www value=hello 600"},
	} {
		f, c := newTestClient(t)
		f.setRecords("example.com", www1, www2, other)
		got, err := c.ReplaceRecords(ctx, "example.com", tc.recs)
		if err != nil || !slices.Equal(f.sent(), tc.sent) || f.list("example.com") != tc.list {
			t.Errorf("%s: %v, sent %v, records\n%s", tc.name, err, f.sent(), f.list("example.com"))
		}
		// What is returned is what the zone holds, each record once.
		ids := map[string]bool{}
		for _, r := range got {
			if ids[r.ID] {
				t.Errorf("%s: %s is returned twice", tc.name, r.ID)
			}
			ids[r.ID] = true
			if !strings.Contains(f.list("example.com"), fmt.Sprintf("%s %d", r.Value, r.TTL)) && r.Type == "A" {
				t.Errorf("%s: returned %+v", tc.name, r)
			}
		}
	}
}

// Of the records to delete some may be gone when the request arrives: the
// others go all the same, and a failure of one of them is reported.
func TestReplaceRecordsSomeOfWhichAreGone(t *testing.T) {
	want := []platform.Record{{Name: "www", Type: "A", Value: "203.0.113.9"}}
	gone := refusal{call: "DELETE /v1/dns/records/example.com", times: 1, status: http.StatusNotFound, code: "business.record.notFound", detail: "Record not found."}
	f, c := newTestClient(t)
	f.setRecords("example.com", www1, www2)
	f.refuse(gone)
	if _, err := c.ReplaceRecords(t.Context(), "example.com", want); err != nil || f.list("example.com") != "A www address=203.0.113.9 3600" {
		t.Errorf("%v, sent %v, records\n%s", err, f.sent(), f.list("example.com"))
	}

	f, c = newTestClient(t)
	f.setRecords("example.com", www1, www2)
	f.refuse(gone)
	f.refuse(refusal{call: gone.call, status: http.StatusForbidden, detail: "Forbidden."})
	if _, err := c.ReplaceRecords(t.Context(), "example.com", want); !errors.Is(err, platform.ErrForbidden) || !strings.Contains(err.Error(), "what it replaces was not deleted") {
		t.Errorf("a refusal after it = %v", err)
	}
}

func TestReplaceRecordsRefuses(t *testing.T) {
	ctx := context.Background()
	f, c := newTestClient(t)
	f.setRecords("example.com", www1, redirect)
	for _, tc := range []struct {
		name string
		recs []platform.Record
		is   error
		want string
	}{
		{"two CNAMEs of a name", []platform.Record{{Name: "a", Type: "CNAME", Value: "x.example.net"}, {Name: "a", Type: "CNAME", Value: "y.example.net"}},
			platform.ErrInvalidInput, "a name has at most one CNAME record, not 2"},
		{"a record of a product that would go", []platform.Record{{Name: "go", Type: "A", Value: "203.0.113.9"}}, platform.ErrNotSupported, "go.example.com A 198.51.100.1 is a record of a Spaceship product"},
		{"a record of a product with another TTL", []platform.Record{{Name: "go", Type: "A", Value: "198.51.100.1", TTL: 60}}, platform.ErrNotSupported, "go.example.com A 198.51.100.1 is a record of a Spaceship product"},
		{"a value that is none", []platform.Record{{Name: "www", Type: "A", Value: "nope"}}, platform.ErrInvalidInput, "nope"},
	} {
		if _, err := c.ReplaceRecords(ctx, "example.com", tc.recs); !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if len(f.writes()) != 0 {
		t.Errorf("sent %v", f.writes())
	}
	// A record of a product that has the value already is as wanted.
	if got, err := c.ReplaceRecords(ctx, "example.com", []platform.Record{{Name: "go", Type: "A", Value: "198.51.100.1"}}); err != nil || len(got) != 1 || got[0].TTL != 1800 || len(f.writes()) != 0 {
		t.Errorf("as it is: %+v, %v, sent %v", got, err, f.writes())
	}
}

// Only custom records are yours to change: every other group says what its
// records are.
func TestSystemRecord(t *testing.T) {
	_, c := newTestClient(t)
	for group, want := range map[string]string{
		"":           "",
		"custom":     "",
		"product":    "record of a Spaceship product (such as a URL redirect)",
		"personalNs": "record of a personal nameserver",
		"mxe":        "record of the MXE mail service",
		"dynamicDns": "dynamic DNS record",
		"later":      `record of the group "later" of Spaceship`,
	} {
		rec := recordFromAPI("example.com", apiRecord{Type: "A", Name: "@", Group: group, Fields: map[string]string{"address": "203.0.113.1"}})
		if got, ok := c.SystemRecord(platform.Zone{}, rec); got != want || ok != (want != "") {
			t.Errorf("group %q: %q, %v; want %q", group, got, ok, want)
		}
	}
}

// A record of yours is found before one of a product with the same values,
// which is found when there is no other.
func TestFindRecord(t *testing.T) {
	yours := apiRecord{Type: "A", Name: "go", Group: customGroup, Fields: map[string]string{"address": "198.51.100.1"}}
	product := yours
	product.Group = "product"
	another := apiRecord{Type: "A", Name: "go", Fields: map[string]string{"address": "198.51.100.2"}}
	for _, tc := range []struct {
		recs []apiRecord
		want int
	}{
		{[]apiRecord{another, product, yours}, 2},
		{[]apiRecord{yours, product}, 0},
		{[]apiRecord{another, product, product}, 1},
		{[]apiRecord{another}, -1},
	} {
		if got := findRecord(tc.recs, "example.com", yours); got != tc.want {
			t.Errorf("findRecord(%v) = %d, want %d", tc.recs, got, tc.want)
		}
	}
}

// Records with one name that cannot stand side by side.
func TestClash(t *testing.T) {
	r := func(typ, name, value string) apiRecord {
		return apiRecord{Type: typ, Name: name, Fields: map[string]string{typeFields[typ][0]: value}}
	}
	for _, tc := range []struct {
		gone, add apiRecord
		want      bool
	}{
		{r("A", "www", "203.0.113.1"), r("A", "www", "203.0.113.2"), false},
		{r("CNAME", "www", "a.example.net"), r("CNAME", "www", "b.example.net"), true},
		{r("CNAME", "www", "a.example.net"), r("CNAME", "api", "a.example.net"), false},
		{r("CNAME", "www", "a.example.net"), r("A", "www", "203.0.113.1"), true},
		{r("ALIAS", "www", "a.example.net"), r("ALIAS", "www", "b.example.net"), true},
		{r("ALIAS", "www", "a.example.net"), r("AAAA", "www", "2001:db8::1"), true},
		{r("TXT", "www", "a"), r("A", "www", "203.0.113.1"), false},
	} {
		if got := clash("example.com", []apiRecord{tc.gone}, []apiRecord{tc.add}); got != tc.want {
			t.Errorf("%s by %s: %v, want %v", describe("example.com", tc.gone), describe("example.com", tc.add), got, tc.want)
		}
	}
}
