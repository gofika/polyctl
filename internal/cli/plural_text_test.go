package cli

import (
	"go/scanner"
	gotoken "go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// bracketPlural is a noun that leaves the number to the reader:
// "2 record(s)", "address(es)".
var bracketPlural = regexp.MustCompile(`[a-z%]\((s|es|ies)\)`)

// A text polyctl prints says "1 record" or "2 records" (output.Count).
func TestTextsCountInWords(t *testing.T) {
	texts := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := gotoken.NewFileSet()
		var sc scanner.Scanner
		sc.Init(fset.AddFile(path, -1, len(src)), src, nil, 0)
		for {
			pos, tok, lit := sc.Scan()
			if tok == gotoken.EOF {
				return nil
			}
			if tok != gotoken.STRING {
				continue
			}
			texts++
			// "arg(s)" is cobra's own wording, which argsError replaces.
			if m := bracketPlural.FindString(strings.ReplaceAll(lit, "arg(s)", "")); m != "" {
				t.Errorf("%s: %q in %s; count with output.Count", filepath.ToSlash(fset.Position(pos).String()), m, lit)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if texts < 5000 {
		t.Errorf("only %d texts read", texts)
	}
}
