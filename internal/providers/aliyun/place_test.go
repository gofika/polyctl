package aliyun

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
)

// Every message of the commands names the login with the account that holds
// the thing, once, and json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	// The account of the profile b of the aliyun CLI.
	const b = "via aliyun/ali, account b (1002)"
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"1 record in b.example " + b, []string{"dns", "record", "list", "b.example"}},
		{"created api.b.example A -> 192.0.2.9 (id r-new) " + b, []string{"dns", "record", "create", "b.example", "api", "A", "192.0.2.9"}},
		{"updated www.b.example A (id r-LTAIb): value 192.0.2.1 -> 192.0.2.9, ttl 600 -> 900 " + b,
			[]string{"dns", "record", "update", "b.example", "www", "--value", "192.0.2.9", "--ttl", "900"}},
		{"dry run: would update record/www.b.example/A (192.0.2.1 -> 192.0.2.9) " + b,
			[]string{"dns", "record", "update", "b.example", "www", "--value", "192.0.2.9", "--dry-run"}},
		{"nameservers of b.example are ns1.example.net, ns2.example.net already " + b + "; nothing changed", []string{"domain", "ns", "set", "b.example", "ns1.example.net", "ns2.example.net"}},
		{"nameservers of b.example " + b, []string{"domain", "ns", "get", "b.example"}},
		{"stop of n-i-LTAIb requested " + b + ", region cn-shanghai (was Running)", []string{"ecs", "instance", "stop", "n-i-LTAIb"}},
		{"instance i-LTAIb " + b + ", region cn-shanghai", []string{"ecs", "instance", "get", "n-i-LTAIb"}},
	} {
		h := newMultiHarness(t, app.Flags{Yes: true, NonInteractive: true}, nil)
		updated := false
		h.api.on("AddDomainRecord", func(url.Values) (int, any) { return 200, map[string]any{"RecordId": "r-new"} })
		h.api.on("UpdateDomainRecord", func(url.Values) (int, any) { updated = true; return 200, map[string]any{} })
		h.api.on("DescribeDomainRecordInfo", func(q url.Values) (int, any) {
			if q.Get("RecordId") == "r-new" {
				return 200, map[string]any{"RecordId": "r-new", "RR": "api", "Type": "A", "Value": "192.0.2.9", "TTL": 600, "Line": "default"}
			}
			return 200, map[string]any{"RecordId": q.Get("RecordId"), "RR": "www", "Type": "A", "Value": "192.0.2.9", "TTL": 900, "Line": "default"}
		})
		h.api.on("QueryDomainList", func(q url.Values) (int, any) {
			return 200, domainListBody(map[string]string{"LTAIa": "a.example", "LTAIb": "b.example"}[q.Get("AccessKeyId")])
		})
		h.api.on("QueryDomainByDomainName", func(q url.Values) (int, any) {
			return 200, map[string]any{"DomainName": q.Get("DomainName"), "DnsList": map[string]any{"Dns": []string{"ns1.example.net", "ns2.example.net"}}}
		})
		h.api.on("SaveBatchTaskForModifyingDomainDns", func(url.Values) (int, any) { return 200, map[string]any{"TaskNo": "t9"} })
		h.api.on("QueryTaskDetailList", func(url.Values) (int, any) {
			return 200, map[string]any{"TotalItemNum": 1, "TotalPageNum": 1, "Data": map[string]any{"TaskDetail": []map[string]any{{"TaskStatusCode": 2, "DomainName": "b.example"}}}}
		})
		h.api.on("StopInstance", func(url.Values) (int, any) { return 200, map[string]any{} })
		args := tc.args
		if args[len(args)-1] == "--dry-run" {
			h.rt.Flags.DryRun, args = true, args[:len(args)-1]
		}
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if h.rt.Flags.DryRun && updated {
			t.Errorf("%v: written", tc.args)
		}
		if got := h.stderr.String(); !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "aliyun/ali") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		type held struct {
			Account string `json:"account"`
			Name    string `json:"account_name"`
		}
		var out struct {
			held
			Target held `json:"target"`
		}
		if err := json.Unmarshal(h.stdout.Bytes(), &out); err != nil {
			// A list prints its rows.
			var rows []held
			h.jsonOut(&rows)
			out.held = rows[0]
		}
		if out.Account == "" {
			out.held = out.Target
		}
		if out.Account != "1002" || out.Name != "b" {
			t.Errorf("%v: account %+v in %s", tc.args, out.held, h.stdout.String())
		}
	}
}

// A login of one account names its account by the id, in the title of a
// list too; a list over several accounts names the login, and its rows
// their account.
func TestListTitlesNameTheAccount(t *testing.T) {
	h := newHarness(t, app.Flags{})
	cfg, err := h.rt.Config()
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range cfg.Profiles["ali"].Platforms {
		acct.Metadata[metaAccountID] = "1009"
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	h.api.on("DescribeInstances", func(q url.Values) (int, any) { return 200, instancesBody(q.Get("RegionId"), "i-1") })
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if got := h.stderr.String(); got != "1 instance via aliyun/ali, account 1009, region cn-shanghai\n" {
		t.Errorf("title %q", got)
	}

	h = newMultiHarness(t, app.Flags{}, nil)
	if err := h.run("dns", "domain", "list"); err != nil {
		t.Fatal(err)
	}
	if got := h.stderr.String(); got != "2 domains via aliyun/ali\n" {
		t.Errorf("title %q", got)
	}
	var rows []struct{ Name, Account string }
	h.jsonOut(&rows)
	if len(rows) != 2 || rows[0].Account != "1001" || rows[1].Account != "1002" {
		t.Errorf("rows %+v", rows)
	}
	if err := h.run("ecs", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if got := h.stderr.String(); got != "2 instances via aliyun/ali, regions cn-beijing, cn-shanghai\n" {
		t.Errorf("title %q", got)
	}
}
