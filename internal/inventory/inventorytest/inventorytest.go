// Package inventorytest fails tests that leave an inventory database open.
//
// Windows cannot remove an open file: a test that leaves the inventory of
// its temporary directory open fails there when the directory is removed,
// while macOS and Linux remove it without a word. These checks make the
// leak fail on every OS.
package inventorytest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/inventory"
)

// Main runs the tests of a package and fails the run when an inventory
// database is still open after them. Every package whose tests reach the
// inventory calls it from its TestMain (scripts/ci-local.sh checks it):
//
//	func TestMain(m *testing.M) { os.Exit(inventorytest.Main(m)) }
func Main(m *testing.M) int {
	code := m.Run()
	if paths := inventory.OpenPaths(); len(paths) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: inventory databases left open after the tests (Windows cannot remove them):\n  %s\n",
			strings.Join(paths, "\n  "))
		if code == 0 {
			code = 1
		}
	}
	if paths := inventory.RemovedWhileOpen(); len(paths) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: inventory databases closed after their temporary directory was removed (Windows cannot remove an open file; close them before t.TempDir's cleanup, i.e. register the close after t.TempDir):\n  %s\n",
			strings.Join(paths, "\n  "))
		if code == 0 {
			code = 1
		}
	}
	return code
}

// TempDir returns t.TempDir() and fails the test when an inventory
// database under it is still open at the end of the test. The check runs
// before the directory is removed, as the removal fails on Windows.
func TempDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() { CheckClosed(t, dir) })
	return dir
}

// CheckClosed fails t when an inventory database under dir is open.
func CheckClosed(t testing.TB, dir string) {
	t.Helper()
	dir = filepath.Clean(dir)
	for _, p := range inventory.OpenPaths() {
		if p = filepath.Clean(p); p == dir || strings.HasPrefix(p, dir+string(filepath.Separator)) {
			t.Errorf("inventory %s is still open at the end of the test (close the Runtime or DB that opened it; Windows cannot remove an open file)", p)
		}
	}
}
