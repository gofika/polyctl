package platform

import "testing"

func TestRecordUpdateNote(t *testing.T) {
	yes, ten, twenty := true, 10, 20
	a := Record{Name: "www.example.com", Type: "A", Value: "192.0.2.1", TTL: 1}
	mx := Record{Name: "example.com", Type: "MX", Value: "mail.example.com", Priority: &ten, TTL: 300}
	with := func(r Record, f func(*Record)) Record { f(&r); return r }
	for _, c := range []struct {
		name     string
		p        ID
		old, new Record
		want     string
	}{
		{"nothing", Cloudflare, a, a, "no change"},
		{"the value alone", Cloudflare, a, with(a, func(r *Record) { r.Value = "192.0.2.2" }), "192.0.2.1 -> 192.0.2.2"},
		{"several fields", Cloudflare, a, with(a, func(r *Record) { r.Value, r.TTL, r.Proxied = "192.0.2.2", 300, &yes }),
			"value 192.0.2.1 -> 192.0.2.2, ttl auto -> 300, proxied false -> true"},
		{"ttl 0 is the automatic one", Cloudflare, a, with(a, func(r *Record) { r.TTL = 0 }), "no change"},
		{"the ttl alone", NameCom, mx, with(mx, func(r *Record) { r.TTL = 600 }), "ttl 300 -> 600"},
		{"name and priority", NameCom, mx, with(mx, func(r *Record) { r.Name, r.Priority = "m.example.com", &twenty }),
			"name example.com -> m.example.com, priority 10 -> 20"},
		{"the comment", Cloudflare, a, with(a, func(r *Record) { r.Extra = map[string]any{"comment": "web"} }), `comment "" -> "web"`},
		{"the resolution line", Aliyun, a, with(a, func(r *Record) { r.Extra = map[string]any{"line": "telecom"} }), "line default -> telecom"},
	} {
		if got := RecordUpdateNote(c.p, c.old, c.new); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRecordShown(t *testing.T) {
	ten := 10
	if got := (Record{Type: "MX", Value: "mail.example.com", Priority: &ten}).Shown(); got != "10 mail.example.com" {
		t.Errorf("MX = %q", got)
	}
	if got := (Record{Type: "A", Value: "192.0.2.1"}).Shown(); got != "192.0.2.1" {
		t.Errorf("A = %q", got)
	}
}
