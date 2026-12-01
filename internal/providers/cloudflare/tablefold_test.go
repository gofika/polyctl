package cloudflare

import (
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// What the tables of this package fold: the account type every account
// shares, and the columns that are blank on every row.
func TestTablesFold(t *testing.T) {
	g, folded := accountGrid([]accountRow{{ID: "acc1", Name: "Acme", Type: "standard", Enabled: true}, {ID: "acc2", Name: "Beta", Type: "standard"}}).Fold()
	if want := []string{"NAME", "ID", "ENABLED"}; !reflect.DeepEqual(g.Headers, want) || folded != "type standard" {
		t.Errorf("accounts of one type: %v, %q", g.Headers, folded)
	}
	g, folded = accountGrid([]accountRow{{ID: "acc1", Name: "Acme", Type: "standard"}, {ID: "acc2", Name: "Beta", Type: "enterprise"}}).Fold()
	if want := []string{"NAME", "TYPE", "ID", "ENABLED"}; !reflect.DeepEqual(g.Headers, want) || folded != "" {
		t.Errorf("accounts of two types: %v, %q", g.Headers, folded)
	}

	g, _ = settingGrid([]settingRow{{ID: "ssl", Value: "strict", Editable: true}}).Fold()
	if want := []string{"SETTING", "VALUE", "EDITABLE"}; !reflect.DeepEqual(g.Headers, want) {
		t.Errorf("settings never modified: %v", g.Headers)
	}
	g, _ = settingGrid([]settingRow{{ID: "ssl", Value: "strict"}, {ID: "tls_1_3", Value: "on", ModifiedOn: "2026-01-02T03:04:05Z"}}).Fold()
	if want := []string{"SETTING", "VALUE", "EDITABLE", "MODIFIED_ON"}; !reflect.DeepEqual(g.Headers, want) {
		t.Errorf("one setting modified: %v", g.Headers)
	}

	// Cache rules that only switch the cache off have no TTL columns,
	// with --wide either.
	rules := []Rule{{Description: "a", Enabled: true, Expression: "true", ActionParameters: map[string]any{"cache": false}}}
	g, _ = cacheGrid(rules, true).Fold()
	if want := []string{"#", "ENABLED", "DESCRIPTION", "EXPRESSION", "CACHE"}; !reflect.DeepEqual(g.Headers, want) {
		t.Errorf("cache rules without a TTL: %v", g.Headers)
	}
	g, _ = redirectGrid([]Rule{{Description: "a", Enabled: true, Expression: "true", Ref: "r1"}}, true).Fold()
	if want := []string{"#", "ENABLED", "DESCRIPTION", "EXPRESSION", "REF"}; !reflect.DeepEqual(g.Headers, want) {
		t.Errorf("redirect rule without parameters: %v", g.Headers)
	}

	// Records without a proxy setting (TXT, MX) have no PROXIED column.
	g, _ = recordGrid([]platform.Record{{Name: "example.com", Type: "TXT", Value: "v=spf1 -all", ID: "r1"}}).Fold()
	if want := []string{"NAME", "TYPE", "VALUE", "TTL", "ID"}; !reflect.DeepEqual(g.Headers, want) {
		t.Errorf("records without a proxy setting: %v", g.Headers)
	}
}
