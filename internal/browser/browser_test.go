package browser

import "testing"

// No test can launch the browser of the machine it runs on.
func TestOpenIsRefusedInATest(t *testing.T) {
	if err := Open("http://127.0.0.1:1/"); err == nil {
		t.Fatal("Open launched a browser in a test")
	}
}
