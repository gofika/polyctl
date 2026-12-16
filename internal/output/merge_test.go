package output_test

import (
	"bytes"
	"io"
	"reflect"
	"testing"

	"github.com/gofika/polyctl/internal/output"
)

type zone struct {
	Name  string   `json:"name" yaml:"name"`
	Tags  []string `json:"tags" yaml:"tags"`
	Owner string   `json:"profile,omitempty" yaml:"profile,omitempty"`
}

type zoneList struct {
	Profile string `json:"profile" yaml:"profile"`
	Cached  bool   `json:"cached" yaml:"cached"`
	Zones   []zone `json:"zones" yaml:"zones"`
}

func (z zoneList) ListRows() any { return z.Zones }

func profileField(p string) []output.Field { return []output.Field{{Key: "profile", Value: p}} }

// The rows of every part, in order, each with the fields of its part in
// front; an object around its rows gives its rows and its scalar fields;
// a row that has a field keeps its own; a row that is not an object is a
// value.
func TestRowsMarshal(t *testing.T) {
	rows := output.Rows{
		{Fields: profileField("a"), Value: []zone{{Name: "x"}, {Name: "y", Owner: "own"}}},
		{Fields: profileField("b"), Value: zoneList{Profile: "b", Cached: true, Zones: []zone{{Name: "z", Tags: []string{"t"}}}}},
		{Fields: profileField("c"), Value: zoneList{Profile: "c"}},
		{Fields: profileField("d"), Value: "plain"},
		{Fields: profileField("e"), Value: zone{Name: "one"}},
	}
	var b bytes.Buffer
	if err := output.Render(&b, io.Discard, output.JSON, "", rows, nil); err != nil {
		t.Fatal(err)
	}
	want := `[
  {
    "profile": "a",
    "name": "x",
    "tags": []
  },
  {
    "name": "y",
    "tags": [],
    "profile": "own"
  },
  {
    "profile": "b",
    "cached": true,
    "name": "z",
    "tags": [
      "t"
    ]
  },
  {
    "profile": "d",
    "value": "plain"
  },
  {
    "profile": "e",
    "name": "one",
    "tags": []
  }
]
`
	if b.String() != want {
		t.Errorf("json:\n%s", b.String())
	}
	b.Reset()
	if err := output.Render(&b, io.Discard, output.YAML, "", rows, nil); err != nil {
		t.Fatal(err)
	}
	wantYAML := `- profile: a
  name: x
  tags: []
- name: "y"
  tags: []
  profile: own
- profile: b
  cached: true
  name: z
  tags:
    - t
- profile: d
  value: plain
- profile: e
  name: one
  tags: []
`
	if b.String() != wantYAML {
		t.Errorf("yaml:\n%s", b.String())
	}
	b.Reset()
	if err := output.Render(&b, io.Discard, output.JSON, "", output.Rows{{Fields: profileField("a"), Value: []zone(nil)}}, nil); err != nil || b.String() != "[]\n" {
		t.Errorf("no rows: %q, %v", b.String(), err)
	}
}

// The tables of several sources are one table: the columns of the parts
// that have rows, a PROFILE column when the rows are of several profiles,
// the account of a profile under it.
func TestMergeGrids(t *testing.T) {
	part := func(p string, headers []string, rows ...[]string) output.GridPart {
		return output.GridPart{Value: p, Grid: output.Grid{Headers: headers, Rows: rows, Context: []string{"ACCOUNT"}, Empty: "no zones"}}
	}
	g := output.MergeGrids(output.HeaderProfile, []output.GridPart{
		part("a", []string{"NAME", "ACCOUNT"}, []string{"x", "acc1"}),
		part("b", []string{"NAME"}),
		part("c", []string{"NAME", "ACCOUNT", "NOTE"}, []string{"y", "acc2", "n"}),
	})
	want := output.Grid{
		Headers: []string{"PROFILE", "NAME", "ACCOUNT", "NOTE"},
		Rows:    [][]string{{"a", "x", "acc1", ""}, {"c", "y", "acc2", "n"}},
		Context: []string{"ACCOUNT", "PROFILE"},
		Under:   map[string]string{"ACCOUNT": "PROFILE"},
		Empty:   "no zones",
	}
	if !reflect.DeepEqual(g, want) {
		t.Errorf("merged = %+v", g)
	}
	// The account folds: each profile has one.
	if f, _ := g.Fold(); !reflect.DeepEqual(f.Headers, []string{"PROFILE", "NAME", "NOTE"}) {
		t.Errorf("folded headers = %v", f.Headers)
	}

	// Rows of one profile: no PROFILE column.
	g = output.MergeGrids(output.HeaderProfile, []output.GridPart{
		part("a", []string{"NAME"}),
		part("b", []string{"NAME"}, []string{"x"}),
	})
	if !reflect.DeepEqual(g.Headers, []string{"NAME"}) || !reflect.DeepEqual(g.Rows, [][]string{{"x"}}) {
		t.Errorf("one profile = %+v", g)
	}

	// No rows: the Empty texts, each once.
	g = output.MergeGrids(output.HeaderProfile, []output.GridPart{
		{Value: "a", Grid: output.Grid{Headers: []string{"NAME"}, Empty: "no zones"}},
		{Value: "b", Grid: output.Grid{Headers: []string{"NAME"}, Empty: "no zones"}},
		{Value: "c", Grid: output.Grid{Headers: []string{"NAME"}, Empty: "none in c"}},
	})
	if g.Empty != "no zones; none in c" || len(g.Rows) != 0 {
		t.Errorf("empty = %+v", g)
	}
}

// An empty list whose title says there is none prints that line alone; any
// other title leaves the Empty text to say it.
func TestRenderEmptyListOnce(t *testing.T) {
	grid := func() output.Grid { return output.Grid{Headers: []string{"NAME"}, Empty: "no zones"} }
	for _, c := range []struct{ title, out, head string }{
		{output.CountOrNo(0, "zone", "zones", "zones") + " via p/a", "", "no zones via p/a\n"},
		{"zone example.com via p/a", "no zones\n", "zone example.com via p/a\n"},
		{"", "no zones\n", ""},
	} {
		var out, head bytes.Buffer
		if err := output.Render(&out, &head, output.Table, c.title, []string{}, grid); err != nil || out.String() != c.out || head.String() != c.head {
			t.Errorf("title %q: out %q, head %q, %v", c.title, out.String(), head.String(), err)
		}
	}
	var out bytes.Buffer
	if err := output.Render(&out, io.Discard, output.JSON, "no zones via p/a", []string(nil), grid); err != nil || out.String() != "[]\n" {
		t.Errorf("json = %q, %v", out.String(), err)
	}
}
