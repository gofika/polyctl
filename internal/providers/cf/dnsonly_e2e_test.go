package cf_test

import (
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/cli"
)

// Whoever logged in to Cloudflare alone has no account at a registrar and
// none with machines: the common commands say so in plain words.
func TestCommonCommandsWithCloudflareAlone(t *testing.T) {
	e := newZoneEnv(t)
	e.f.addZone("example.com", "acc1", "free", "active")
	for _, c := range []struct {
		args []string
		code int
		want string // the end of stderr
	}{
		{[]string{"domain", "info", "example.com"}, cli.ExitOK, "\nnote: none of your accounts holds the registration of example.com\n"},
		{[]string{"domain", "info", "example.com", "--profile", "acme"}, cli.ExitOK, "note: none of the selected accounts holds the registration of example.com\n"},
		{[]string{"domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net"}, cli.ExitNotFound,
			"error: domain not found in local index: \"example.com\", and no account can hold registered domains; " +
				"if it is at namecom, godaddy, spaceship, aws or aliyun, log in there with `polyctl auth login`\n"},
		{[]string{"domain", "ns", "get", "example.com"}, cli.ExitOK, "domain not found in local index: \"example.com\", and no account can hold registered domains; " +
			"if it is at namecom, godaddy, spaceship, aws or aliyun, log in there with `polyctl auth login`\n"},
		{[]string{"domain", "ns", "get", "example.com", "--platform", "aws"}, cli.ExitNotFound,
			"error: domain not found in local index: \"example.com\", and no account selected by --profile / --platform can hold registered domains\n"},
		{[]string{"find", "203.0.113.10", "--platform", "cf"}, cli.ExitNotFound,
			"error: not found: no account selected by --profile / --platform can hold what find searches: instances, load balancers, public addresses and databases\n"},
		{[]string{"find", "203.0.113.10"}, cli.ExitOK, "and these accounts hold none: cf/acme, cf/beta\nThe DNS records that may point to it are not searched.\n"},
		{[]string{"find", "www.example.com"}, cli.ExitOK, "\nwww.example.com is a name in the DNS zone example.com. To see its records:\n  polyctl dns list example.com www\n"},
	} {
		if code, _, stderr := e.run(c.args...); code != c.code || !strings.HasSuffix(stderr, c.want) {
			t.Errorf("%s: exit %d, stderr %q\nwant %q", strings.Join(c.args, " "), code, stderr, c.want)
		}
	}
}
