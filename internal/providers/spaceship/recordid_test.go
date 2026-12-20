package spaceship

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// The id of a record says all there is of it: what it names can be deleted
// without reading the zone.
func TestRecordIDRoundTrip(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range wireForms {
		for _, group := range []string{"", "product"} {
			r := decode[apiRecord](t, `{`+tc.item+`,"type":"`+tc.typ+`"}`)
			r.Group = group
			id := recordID("example.com", r)
			if seen[id] {
				t.Errorf("two records have the id %s", id)
			}
			seen[id] = true
			got, err := parseRecordID(id, "Example.com.")
			if err != nil || !reflect.DeepEqual(got, r) {
				t.Errorf("%s = %+v, %v; want %+v", id, got, err, r)
			}
			if rec := recordFromAPI("example.com", r); rec.ID != id || !sameRecord(id, rec) {
				t.Errorf("the record of %s has the id %s", id, rec.ID)
			}
		}
	}
}

func TestRecordIDForm(t *testing.T) {
	for want, r := range map[string]apiRecord{
		"example.com|MX|@|mail.example.com|10": {Type: "MX", Name: "@", Fields: map[string]string{"exchange": "mail.example.com", "preference": "10"}},
		// "|" and "%" of a value do not divide the id.
		"example.com|TXT|www|a%7Cb%20%25": {Type: "TXT", Name: "www", Fields: map[string]string{"value": "a|b %"}},
		// A value that looks like a group is one.
		"example.com|TXT|www|group=product": {Type: "TXT", Name: "www", Fields: map[string]string{"value": "group=product"}},
	} {
		if got := recordID("Example.com", r); got != want {
			t.Errorf("id %s, want %s", got, want)
		}
		if got, err := parseRecordID(want, ""); err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%s = %+v, %v", want, got, err)
		}
	}
}

func TestParseRecordIDRefuses(t *testing.T) {
	for _, tc := range []struct {
		id   string
		is   error
		want string
	}{
		{"", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"1234", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"A|www|203.0.113.1", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"example.com|A||203.0.113.1", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"example.com|A|www|203.0.113.1|7", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"example.com|MX|@|mail.example.com", platform.ErrInvalidInput, "expected zone|TYPE|name|value"},
		{"example.com|MX|@|mail.example.com|ten", platform.ErrInvalidInput, `the preference "ten" is not a number`},
		{"example.com|TXT|www|%zz", platform.ErrInvalidInput, "invalid URL escape"},
		{"example.net|A|www|203.0.113.1", platform.ErrInvalidInput, "belongs to zone example.net, not example.com"},
		{"example.com|SSHFP|www|abc", platform.ErrNotSupported, "polyctl does not change SSHFP records of Spaceship"},
	} {
		if _, err := parseRecordID(tc.id, "example.com"); !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.id, err, tc.want)
		}
	}
}

// An id names its record also when its values are written another way, and no
// other record.
func TestSameRecord(t *testing.T) {
	rec := func(json string) platform.Record { return recordFromAPI("example.com", decode[apiRecord](t, json)) }
	mx := rec(`{"type":"MX","name":"@","exchange":"mail.example.com","preference":10}`)
	aaaa := rec(`{"type":"AAAA","name":"www","address":"2001:db8::10"}`)
	txt := rec(`{"type":"TXT","name":"www","value":"Hello"}`)
	managed := rec(`{"type":"A","name":"@","address":"203.0.113.1","group":{"type":"product"}}`)
	for _, tc := range []struct {
		id   string
		r    platform.Record
		want bool
	}{
		{mx.ID, mx, true},
		{"EXAMPLE.com|mx|@|Mail.Example.com.|10", mx, true},
		{"example.com|MX|@|mail.example.com|20", mx, false},
		{"example.com|MX|www|mail.example.com|10", mx, false},
		{"example.com|AAAA|www|2001:0db8:0:0:0:0:0:10", aaaa, true},
		{"example.com|A|www|203.0.113.1", aaaa, false},
		// Text is as it is written.
		{"example.com|TXT|www|hello", txt, false},
		{managed.ID, managed, true},
		// An id without the group is that of a record of yours.
		{"example.com|A|@|203.0.113.1", managed, false},
		{"not an id", mx, false},
	} {
		if got := sameRecord(tc.id, tc.r); got != tc.want {
			t.Errorf("sameRecord(%q, %s) = %v", tc.id, tc.r.ID, got)
		}
	}
}
