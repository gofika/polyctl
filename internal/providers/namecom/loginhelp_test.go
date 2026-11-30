package namecom

import (
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform/helptest"
)

// The login help follows "Writing help", says where the token is created
// and what the test environment needs.
func TestLoginHelp(t *testing.T) {
	p := &provider{}
	helptest.CheckLogin(t, p)
	h := strings.Join(strings.Fields(p.LoginHelp()), " ")
	for _, want := range []string{apiTokenURL, "test is api.dev.name.com", `with "` + testUserSuffix + `" appended`, "Pass --set username=<user> and --set token=-"} {
		if !strings.Contains(h, want) {
			t.Errorf("the login help lacks %q: %s", want, h)
		}
	}
}
