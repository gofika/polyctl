package godaddy

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// GoDaddy does not say which customer a credential belongs to: the
// account of a login is named by its credential, as auth status names it.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	for _, tc := range []struct {
		meta map[string]string
		want string
	}{
		{map[string]string{metaMethod: methodPAT, metaKeyPref: "1a2b3c4d"}, "token 1a2b3c4d"},
		{map[string]string{metaMethod: methodAPIKey, metaKeyPref: "abcd1234"}, "key abcd1234"},
		// A login stored by an earlier version names its method "sso-key".
		{map[string]string{metaMethod: "sso-key", metaKeyPref: "abcd1234"}, "key abcd1234"},
		{map[string]string{metaMethod: methodPAT}, ""},
		{nil, ""},
	} {
		if got := p.OwnerAccount(tc.meta, platform.ResDomain, "example.com", "", nil).ID; got != tc.want {
			t.Errorf("OwnerAccount(%v) = %q, want %q", tc.meta, got, tc.want)
		}
	}
}
