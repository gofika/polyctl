// Package browser opens URLs in the user's default browser.
package browser

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"testing"
)

// Open launches the default browser for url. A test binary never launches
// one: there Open fails, and a test that needs a browser passes its own
// opener to the login.
func Open(url string) error {
	if testing.Testing() {
		return errors.New("open browser: not available in a test")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}
	go cmd.Wait() //nolint:errcheck
	return nil
}
