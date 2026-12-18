package output

import (
	"slices"
	"testing"
)

type fieldSample struct {
	Name    string            `json:"name"`
	Size    int64             `json:"size_gb"`
	On      bool              `json:"on"`
	Tags    []string          `json:"tags"`
	Labels  map[string]string `json:"labels,omitempty"`
	Disks   []struct{ A int } `json:"disks"`
	Skipped string            `json:"-"`
	Plain   string
	hidden  string
}

func TestField(t *testing.T) {
	v := fieldSample{Name: "web-1", Size: 10, Tags: []string{"a", "b"}, Labels: map[string]string{"team": "ops", "env": "prod"}, hidden: "x"}
	for name, want := range map[string]string{"name": "web-1", "size_gb": "10", "on": "false", "tags": "a,b", "labels": "env=prod,team=ops", "Plain": ""} {
		if got, ok := FieldValue(v, name); !ok || got != want {
			t.Errorf("FieldValue(%s) = %q, %v; want %q", name, got, ok, want)
		}
	}
	if got, ok := FieldValue(&v, "name"); !ok || got != "web-1" {
		t.Errorf("FieldValue of a pointer = %q, %v", got, ok)
	}
	// Lists of objects, fields JSON leaves out and unexported ones are no
	// fields.
	for _, name := range []string{"disks", "Skipped", "-", "hidden", "bogus"} {
		if _, ok := FieldValue(v, name); ok {
			t.Errorf("FieldValue(%s) is a field", name)
		}
	}
	if got, want := FieldNames(v), []string{"name", "size_gb", "on", "tags", "labels", "Plain"}; !slices.Equal(got, want) {
		t.Errorf("FieldNames = %v, want %v", got, want)
	}
	if _, ok := FieldValue("text", "name"); ok || FieldNames(3) != nil {
		t.Error("a value that is no struct has fields")
	}
}
