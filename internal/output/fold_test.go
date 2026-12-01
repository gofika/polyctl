package output_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/output"
)

func indexGrid(rows ...[]string) output.Grid {
	return output.Grid{
		Headers:  []string{"DOMAIN", "KIND", "PLATFORM", "PROFILE", "NOTE"},
		Rows:     rows,
		Context:  []string{"KIND", "PLATFORM", "PROFILE"},
		Optional: []string{"NOTE"},
	}
}

func TestFold(t *testing.T) {
	cases := []struct {
		name    string
		in      output.Grid
		headers []string
		rows    [][]string
		folded  string
	}{
		{
			name: "uniform context folds into the heading",
			in: indexGrid(
				[]string{"example.com", "zone", "cloudflare", "default", "-"},
				[]string{"example.org", "zone", "cloudflare", "default", ""},
			),
			headers: []string{"DOMAIN"},
			rows:    [][]string{{"example.com"}, {"example.org"}},
			folded:  "kind zone, via cloudflare/default",
		},
		{
			name: "a context column that differs stays",
			in: indexGrid(
				[]string{"example.com", "zone", "cloudflare", "default", "x"},
				[]string{"example.org", "domain", "cloudflare", "work", ""},
			),
			headers: []string{"DOMAIN", "KIND", "PROFILE", "NOTE"},
			rows:    [][]string{{"example.com", "zone", "default", "x"}, {"example.org", "domain", "work", ""}},
			folded:  "via cloudflare",
		},
		{
			name: "only the profile folds",
			in: indexGrid(
				[]string{"example.com", "zone", "cloudflare", "default", "x"},
				[]string{"example.org", "domain", "aws", "default", "y"},
			),
			headers: []string{"DOMAIN", "KIND", "PLATFORM", "NOTE"},
			rows:    [][]string{{"example.com", "zone", "cloudflare", "x"}, {"example.org", "domain", "aws", "y"}},
			folded:  "profile default",
		},
		{
			name:    "one row folds its context",
			in:      indexGrid([]string{"example.com", "zone", "cloudflare", "default", "kept"}),
			headers: []string{"DOMAIN", "NOTE"},
			rows:    [][]string{{"example.com", "kept"}},
			folded:  "kind zone, via cloudflare/default",
		},
		{
			name:    "no rows: nothing folds",
			in:      indexGrid(),
			headers: []string{"DOMAIN", "KIND", "PLATFORM", "PROFILE", "NOTE"},
		},
		{
			name: "wide characters compare as text",
			in: output.Grid{
				Headers: []string{"NAME", "REGION"},
				Rows:    [][]string{{"网站", "华东1（杭州）"}, {"ウェブ", "华东1（杭州）"}},
				Context: []string{"REGION"},
			},
			headers: []string{"NAME"},
			rows:    [][]string{{"网站"}, {"ウェブ"}},
			folded:  "region 华东1（杭州）",
		},
		{
			name: "a blank context column leaves without a word",
			in: output.Grid{
				Headers: []string{"NAME", "REGION"},
				Rows:    [][]string{{"a", "-"}, {"b", "-"}},
				Context: []string{"REGION"},
			},
			headers: []string{"NAME"},
			rows:    [][]string{{"a"}, {"b"}},
		},
		{
			name: "undeclared columns stay, uniform or blank",
			in: output.Grid{
				Headers: []string{"NAME", "STATUS", "COMMENT"},
				Rows:    [][]string{{"a", "active", ""}, {"b", "active", ""}},
			},
			headers: []string{"NAME", "STATUS", "COMMENT"},
			rows:    [][]string{{"a", "active", ""}, {"b", "active", ""}},
		},
		{
			name: "the last column never leaves",
			in: output.Grid{
				Headers:  []string{"PLATFORM", "NOTE"},
				Rows:     [][]string{{"aws", ""}, {"aws", ""}},
				Context:  []string{"PLATFORM"},
				Optional: []string{"NOTE"},
			},
			headers: []string{"NOTE"},
			rows:    [][]string{{""}, {""}},
			folded:  "via aws",
		},
		{
			name: "short rows count as blank cells",
			in: output.Grid{
				Headers:  []string{"NAME", "NOTE"},
				Rows:     [][]string{{"a"}, {"b"}},
				Optional: []string{"NOTE"},
			},
			headers: []string{"NAME"},
			rows:    [][]string{{"a"}, {"b"}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := append([]string(nil), c.in.Headers...)
			g, folded := c.in.Fold()
			if !reflect.DeepEqual(g.Headers, c.headers) {
				t.Errorf("headers = %q, want %q", g.Headers, c.headers)
			}
			if !reflect.DeepEqual(g.Rows, c.rows) {
				t.Errorf("rows = %q, want %q", g.Rows, c.rows)
			}
			if folded != c.folded {
				t.Errorf("folded = %q, want %q", folded, c.folded)
			}
			if !reflect.DeepEqual(c.in.Headers, before) {
				t.Errorf("Fold changed the grid it was called on: %q", c.in.Headers)
			}
		})
	}
}

// A context column under another one (the account of a profile) leaves the
// table when it only repeats that column, and stays when one value of the
// outer column has several of it.
func TestFoldUnder(t *testing.T) {
	grid := func(rows ...[]string) output.Grid {
		return output.Grid{Headers: []string{"PROFILE", "ACCOUNT", "BUCKET"}, Rows: rows,
			Context: []string{"PROFILE", "ACCOUNT"}, Under: map[string]string{"ACCOUNT": "PROFILE"}}
	}
	cases := []struct {
		name    string
		in      output.Grid
		headers []string
		folded  string
	}{
		{"one account for each profile", grid([]string{"acme", "acc1", "a"}, []string{"beta", "acc2", "b"}, []string{"acme", "acc1", "c"}), []string{"PROFILE", "BUCKET"}, ""},
		{"a profile of two accounts", grid([]string{"acme", "acc1", "a"}, []string{"acme", "acc2", "b"}, []string{"beta", "acc3", "c"}), []string{"PROFILE", "ACCOUNT", "BUCKET"}, ""},
		{"one profile, two accounts", grid([]string{"acme", "acc1", "a"}, []string{"acme", "acc2", "b"}), []string{"ACCOUNT", "BUCKET"}, "profile acme"},
		{"one profile, one account", grid([]string{"acme", "acc1", "a"}, []string{"acme", "acc1", "b"}), []string{"BUCKET"}, "account acc1, profile acme"},
	}
	for _, c := range cases {
		got, folded := c.in.Fold()
		if !reflect.DeepEqual(got.Headers, c.headers) || folded != c.folded {
			t.Errorf("%s: headers %v, folded %q; want %v, %q", c.name, got.Headers, folded, c.headers, c.folded)
		}
	}
}

func TestHeadingAndCount(t *testing.T) {
	for _, c := range []struct{ title, folded, want string }{
		{"2 zones", "via aws/default", "2 zones, via aws/default"},
		{"2 zones", "", "2 zones"},
		{"", "via aws/default", "via aws/default"},
		{"", "", ""},
	} {
		if got := output.Heading(c.title, c.folded); got != c.want {
			t.Errorf("Heading(%q, %q) = %q, want %q", c.title, c.folded, got, c.want)
		}
	}
	if got := output.Count(1, "entry", "entries"); got != "1 entry" {
		t.Errorf("Count(1) = %q", got)
	}
	if got := output.Count(0, "entry", "entries"); got != "0 entries" {
		t.Errorf("Count(0) = %q", got)
	}
}

// The heading goes to its own writer: the title in every format, the folded
// values only where columns were folded (a table). json keeps every field.
func TestRenderHeading(t *testing.T) {
	type row struct {
		Domain   string `json:"domain" yaml:"domain"`
		Platform string `json:"platform" yaml:"platform"`
	}
	rows := []row{{"example.com", "aws"}, {"example.org", "aws"}}
	grid := func() output.Grid {
		g := output.Grid{Headers: []string{"DOMAIN", "PLATFORM"}, Context: []string{"PLATFORM"}, Empty: "nothing"}
		for _, r := range rows {
			g.Rows = append(g.Rows, []string{r.Domain, r.Platform})
		}
		return g
	}
	var out, head bytes.Buffer
	if err := output.Render(&out, &head, output.Table, "2 entries", rows, grid); err != nil {
		t.Fatal(err)
	}
	if head.String() != "2 entries, via aws\n" || out.String() != "DOMAIN\nexample.com\nexample.org\n" {
		t.Errorf("table: heading %q, output %q", head.String(), out.String())
	}

	out.Reset()
	head.Reset()
	if err := output.Render(&out, &head, output.JSON, "2 entries", rows, grid); err != nil {
		t.Fatal(err)
	}
	if head.String() != "2 entries\n" || bytes.Count(out.Bytes(), []byte(`"platform": "aws"`)) != 2 {
		t.Errorf("json: heading %q, output %q", head.String(), out.String())
	}

	// No title and nothing folded: no line at all. No rows: the Empty text.
	out.Reset()
	head.Reset()
	rows = nil
	if err := output.Render(&out, &head, output.Table, "", rows, grid); err != nil {
		t.Fatal(err)
	}
	if head.String() != "" || out.String() != "nothing\n" {
		t.Errorf("empty: heading %q, output %q", head.String(), out.String())
	}

	// No title: folded values alone would not say what they are about, so
	// the context column stays in the table, unless it is blank.
	out.Reset()
	head.Reset()
	rows = []row{{"example.com", "aws"}}
	if err := output.Render(&out, &head, output.Table, "", rows, grid); err != nil {
		t.Fatal(err)
	}
	if head.String() != "" || out.String() != "DOMAIN       PLATFORM\nexample.com  aws\n" {
		t.Errorf("untitled: heading %q, output %q", head.String(), out.String())
	}
	out.Reset()
	head.Reset()
	rows = []row{{"example.com", ""}}
	if err := output.Render(&out, &head, output.Table, "", rows, grid); err != nil {
		t.Fatal(err)
	}
	if head.String() != "" || out.String() != "DOMAIN\nexample.com\n" {
		t.Errorf("untitled, blank context: heading %q, output %q", head.String(), out.String())
	}

	// RenderGrid puts the title and the folded values above the table, on
	// the one writer; the title is not printed when nothing folds.
	out.Reset()
	rows = []row{{"example.com", "aws"}}
	if err := output.RenderGrid(&out, "1 entry", grid()); err != nil {
		t.Fatal(err)
	}
	if out.String() != "1 entry, via aws\nDOMAIN\nexample.com\n" {
		t.Errorf("RenderGrid = %q", out.String())
	}
	out.Reset()
	if err := output.RenderGrid(&out, "", grid()); err != nil {
		t.Fatal(err)
	}
	if out.String() != "DOMAIN       PLATFORM\nexample.com  aws\n" {
		t.Errorf("RenderGrid without a title = %q", out.String())
	}
	out.Reset()
	rows = []row{{"example.com", "aws"}, {"example.org", "gcp"}}
	if err := output.RenderGrid(&out, "2 entries", grid()); err != nil {
		t.Fatal(err)
	}
	if out.String() != "DOMAIN       PLATFORM\nexample.com  aws\nexample.org  gcp\n" {
		t.Errorf("RenderGrid, nothing folded = %q", out.String())
	}
}

// A context column whose value the title says already folds without a
// second word in the heading; when its rows differ it stays.
func TestFoldSaid(t *testing.T) {
	grid := func(rows ...[]string) output.Grid {
		return output.Grid{Headers: []string{"NAME", "PROJECT", "REGION"}, Rows: rows,
			Context: []string{"PROJECT", "REGION"}, Said: []string{"PROJECT"}}
	}
	g, folded := grid([]string{"a", "p1", "r1"}, []string{"b", "p1", "r1"}).Fold()
	if !reflect.DeepEqual(g.Headers, []string{"NAME"}) || folded != "region r1" {
		t.Errorf("uniform: headers %v, folded %q", g.Headers, folded)
	}
	g, folded = grid([]string{"a", "p1", "r1"}, []string{"b", "p2", "r1"}).Fold()
	if !reflect.DeepEqual(g.Headers, []string{"NAME", "PROJECT"}) || folded != "region r1" {
		t.Errorf("differing: headers %v, folded %q", g.Headers, folded)
	}
}
