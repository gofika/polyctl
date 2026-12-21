package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// visiblePrompt is a call that asks for a line shown as it is typed, with
// its label.
var visiblePrompt = regexp.MustCompile(`\.(?:Required|Line|Input|AskInput)\((?:"[^"]*", )?(?:fmt\.Sprintf\()?"([^"]*)"`)

// credentialLabel is a label that asks for a credential or a part of one,
// the public half of a key pair included; filePath one that asks for a file.
var (
	credentialLabel = regexp.MustCompile(`(?i)\b(api key|access ?key|secret|token|password|passphrase|authorization code|client id|credentials?)\b`)
	filePath        = regexp.MustCompile(`(?i)^path (of|to) `)
)

// A credential typed on a terminal is never shown: its prompt is
// prompt.IO.Secret or RequiredSecret, also for an access key id or an API
// key whose secret is asked for separately.
func TestCredentialPromptsAreHidden(t *testing.T) {
	seen := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range visiblePrompt.FindAllStringSubmatch(string(b), -1) {
			seen++
			if credentialLabel.MatchString(m[1]) && !filePath.MatchString(m[1]) {
				t.Errorf("%s: %q is shown as it is typed; ask for it with RequiredSecret", filepath.ToSlash(path), m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 20 {
		t.Errorf("only %d prompts found: the pattern no longer matches them", seen)
	}
}
