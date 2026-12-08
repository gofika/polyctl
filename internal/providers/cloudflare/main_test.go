package cloudflare

import (
	"os"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/inventory/inventorytest"
)

// TestMain clears the ambient API token so tests never pick up (or send to a
// fake server) a real credential from the developer's environment. It also
// keeps a browser login away from Cloudflare and from the 5 minutes a
// person has: a test that reaches one without a fake authorization server
// and a browser of its own fails within seconds. The run fails when a test
// leaves an inventory database open.
func TestMain(m *testing.M) {
	os.Unsetenv(tokenEnv)
	if oauthWait != 5*time.Minute {
		panic("oauthWait is not the 5 minutes the help and the docs name")
	}
	oauthWait = 3 * time.Second
	const nowhere = "http://127.0.0.1:1/oauth2/"
	oauthEP = oauthEndpoints{Auth: nowhere + "auth", Token: nowhere + "token", Revoke: nowhere + "revoke", Userinfo: nowhere + "userinfo"}
	os.Exit(inventorytest.Main(m))
}
