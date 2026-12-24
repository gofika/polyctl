package platform

import (
	"strings"
	"testing"
)

// What is wrong with a records file is said in the words of the file, never
// with the names of Go types.
func TestRecordFileProblems(t *testing.T) {
	for doc, want := range map[string]string{
		"records:\n  - name: www\n    typo: A\n":         "records file: line 3: unknown field typo",
		"- name: www\n  type: A\n":                       "records file: line 1: the records go in a list under a records: key",
		"records:\n  - name: www\n    priority: often\n": "records file: line 3: cannot read this str `often` into int",
		"records:\n  www: A\n":                           "records file: line 2: a mapping does not belong here",
		"records: [\n":                                   "records file: line ",
	} {
		_, err := ParseRecordFile(strings.NewReader(doc))
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "platform.") || strings.Contains(err.Error(), "yaml:") {
			t.Errorf("%q: %v\nwant %q", doc, err, want)
		}
	}
}
