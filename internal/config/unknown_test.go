package config

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

func unknownOf(t *testing.T, doc string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	var out []string
	for _, u := range c.Unknown() {
		out = append(out, u.String())
	}
	return out
}

func TestUnknownKeys(t *testing.T) {
	got := unknownOf(t, `credental_store: file
ttl: { dns_records: 5m, instance: 1m }
profiles:
  acme:
    platforms:
      cf:
        metadata: { anything: goes }
        credential_backnd: file
    defaults:
      aws: { instance_typ: t3.small }
defaults: &d
  aws:
    rds: { default_clas: db.t3.micro, default_tags: { my: tag } }
    tags: { team: ops }
    qqq: 1
  cloudflare: { sssl: strict }
cert:
  dns: { resolver: ["1.1.1.1:53"] }
  dns_accounts: { example.com: acme }
`)
	want := []string{
		"line 1: unknown key credental_store, which is ignored (did you mean credential_store?)",
		"line 2: unknown key ttl.dns_records, which is ignored (did you mean dns_record?)",
		"line 8: unknown key profiles.acme.platforms.cf.credential_backnd, which is ignored (did you mean credential_backend?)",
		"line 10: unknown key profiles.acme.defaults.aws.instance_typ, which is ignored (did you mean instance_type?)",
		"line 13: unknown key defaults.aws.rds.default_clas, which is ignored (did you mean default_class?)",
		"line 15: unknown key defaults.aws.qqq, which is ignored",
		"line 16: unknown key defaults.cloudflare.sssl, which is ignored (did you mean ssl?)",
		"line 18: unknown key cert.dns.resolver, which is ignored (did you mean resolvers?)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestKnownKeysAreQuiet(t *testing.T) {
	for _, doc := range []string{
		"", "# nothing\n", "{}\n",
		// What earlier versions wrote.
		"current_profile: acme\nprofiles:\n  acme:\n    platform: cloudflare\n    metadata: { x: y }\n    credential_backend: file\n",
		// Anchors, aliases and merge keys.
		"defaults:\n  aws: &a { tags: { a: b } }\nprofiles:\n  p:\n    defaults:\n      aws:\n        <<: *a\n        key_name: ops\n",
	} {
		if got := unknownOf(t, doc); len(got) != 0 {
			t.Errorf("%q: %v", doc, got)
		}
	}
}

// The keys the documentation shows are read, and the keys that are read are
// documented.
func TestDocumentedKeysAreKnown(t *testing.T) {
	b, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(doc, -1)
	if len(blocks) < 2 {
		t.Fatalf("%d yaml blocks", len(blocks))
	}
	for _, m := range blocks {
		if !strings.Contains(m[1], "profiles:") {
			continue
		}
		if got := unknownOf(t, m[1]); len(got) != 0 {
			t.Errorf("the documentation shows keys nothing reads: %v", got)
		}
	}
	for id, keys := range DefaultKeys {
		for _, k := range keys {
			if last := k[strings.LastIndex(k, ".")+1:]; !regexp.MustCompile(`(?m)^ {4,}` + last + `:`).MatchString(doc) {
				t.Errorf("defaults.%s.%s is not in the example of docs/configuration.md", id, k)
			}
		}
	}
}

// Every key a command asks for is in DefaultKeys, or a user who sets it
// would be told that nothing reads it.
func TestDefaultKeysReadAreListed(t *testing.T) {
	var known []string
	for _, keys := range DefaultKeys {
		known = append(known, keys...)
	}
	call := regexp.MustCompile(`(?:Setting|SettingList|DefaultString|DefaultStrings|DefaultMap)\((?:[^"()\n]|\([^"()\n]*\))*"([a-z_.]+)"`)
	read := map[string]bool{}
	for _, dir := range []string{"../app", "../cli", "../providers"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			for _, m := range call.FindAllStringSubmatch(string(b), -1) {
				read[m[1]] = true
				if !slices.Contains(known, m[1]) {
					t.Errorf("%s reads defaults.<platform>.%s, which DefaultKeys does not list", path, m[1])
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(read) < 20 {
		t.Errorf("found only %v", slices.Sorted(maps.Keys(read)))
	}
}

func TestNegativeTTL(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte("ttl: { instance: -5m }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "ttl.instance: must not be negative, got -5m0s") {
		t.Errorf("err = %v", err)
	}
}

func TestDefaultKeysNamePlatforms(t *testing.T) {
	for id := range DefaultKeys {
		if got, err := platform.Parse(string(id)); err != nil || got != id {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// A value of the wrong kind is told without the names of Go types.
func TestWrongKindOfValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte("ttl: 5m\ncert:\n  renew_days: soon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	want := "parse " + path + ": line 1: cannot read this str `5m`; line 3: cannot read this str `soon` into int"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}
