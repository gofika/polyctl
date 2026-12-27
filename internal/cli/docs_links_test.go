package cli

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// docLinkRE is a link of a document: [text](target).
var docLinkRE = regexp.MustCompile(`\]\(([^()\s]+)\)`)

// docHeadingLinkRE is a link in a heading, of which the text is what the
// heading reads.
var docHeadingLinkRE = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)

// docAnchors are the anchors of the headings of a document, as GitHub and
// the website make them: lower case, without anything but letters, digits,
// hyphens and underscores, a hyphen for each space, and a number after one
// that is there already.
func docAnchors(text string) map[string]bool {
	anchors, fenced := map[string]bool{}, false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		heading := strings.TrimLeft(line, "#")
		if fenced || heading == line || !strings.HasPrefix(heading, " ") {
			continue
		}
		heading = docHeadingLinkRE.ReplaceAllString(strings.TrimSpace(heading), "$1")
		slug := strings.Map(func(r rune) rune {
			switch {
			case r == ' ':
				return '-'
			case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r):
				return unicode.ToLower(r)
			}
			return -1
		}, heading)
		anchor := slug
		for n := 1; anchors[anchor]; n++ {
			anchor = slug + "-" + strconv.Itoa(n)
		}
		anchors[anchor] = true
	}
	return anchors
}

// Every link of a document to a place in the repository leads somewhere: a
// file that is there, and a heading that file has. A heading that is
// renamed, and a link written from memory, would break it for a reader and
// for the website alike.
func TestDocsLinksResolve(t *testing.T) {
	docs := []string{"README.md"}
	for _, glob := range []string{"docs/*.md", "docs/platforms/*.md"} {
		found, err := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(glob)))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			rel, err := filepath.Rel(filepath.Join("..", ".."), f)
			if err != nil {
				t.Fatal(err)
			}
			// A record that is kept on one machine alone is no document.
			if rel = filepath.ToSlash(rel); rel != "docs/flow-review.md" {
				docs = append(docs, rel)
			}
		}
	}
	if len(docs) < 10 {
		t.Fatalf("found %d documents: %v", len(docs), docs)
	}
	anchors := map[string]map[string]bool{}
	for _, doc := range docs {
		anchors[doc] = docAnchors(readDoc(t, doc))
	}
	links := 0
	for _, doc := range docs {
		fenced := false
		for n, line := range strings.Split(readDoc(t, doc), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
			}
			if fenced {
				continue
			}
			for _, m := range docLinkRE.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				links++
				file, anchor, _ := strings.Cut(target, "#")
				to := doc
				if file != "" {
					to = path.Join(path.Dir(doc), file)
					if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(to))); err != nil {
						t.Errorf("%s:%d: the link to %s leads to no file", doc, n+1, target)
						continue
					}
				}
				if anchor == "" {
					continue
				}
				of, known := anchors[to]
				if !known && strings.HasSuffix(to, ".md") {
					of = docAnchors(readDoc(t, to))
					anchors[to] = of
				}
				if strings.HasSuffix(to, ".md") && !of[anchor] {
					t.Errorf("%s:%d: the link to %s leads to no heading of %s", doc, n+1, target, to)
				}
			}
		}
	}
	if links < 50 {
		t.Errorf("found %d links only", links)
	}
}
