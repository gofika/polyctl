package aws

import (
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/route53domains"
	r53dtypes "github.com/aws/aws-sdk-go-v2/service/route53domains/types"

	"github.com/gofika/polyctl/internal/app"
)

// Every message of the commands names the login with the account that holds
// the thing, once, and json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	// The account of the profile prod of the shared files; the login is of
	// the profile default.
	const prod = "via aws/lab, account prod (" + acctProd + "), region eu-west-1"
	const main = "via aws/lab, account default (" + acctMain + "), region ap-east-1"
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"stop of api (i-0bbbbbbbbbbbbbbb2) requested " + prod + " (was running)", []string{"ec2", "instance", "stop", "api"}},
		{"dry run: would update instance/api (stop) " + prod, []string{"ec2", "instance", "stop", "api", "--dry-run"}},
		{"instance api " + prod, []string{"ec2", "instance", "delete", "api"}},
		{"volume vol-0777 (old-data) " + main, []string{"ec2", "volume", "delete", "vol-0777"}},
	} {
		h := newMultiHarness(t, app.Flags{Yes: true})
		h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
		h.addVolume("ap-east-1", &fakeVol{id: "vol-0777", name: "old-data", size: 8, typ: "gp3", state: "available"})
		args := tc.args
		if args[len(args)-1] == "--dry-run" {
			h.rt.Flags.DryRun, args = true, args[:len(args)-1]
		}
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if got := h.stderr.String(); !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "aws/lab") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		if rep := h.report(); rep.Target.Account == "" || rep.Target.AccountName == "" {
			t.Errorf("%v: target %+v", tc.args, rep.Target)
		}
	}

	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0ccccccccccccccc3", "web"))
	err := h.run("ec2", "instance", "get", "web")
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || !strings.Contains(err.Error(), strings.TrimPrefix(prod, "via ")+" (i-0ccccccccccccccc3, running)") ||
		!strings.Contains(err.Error(), strings.TrimPrefix(main, "via ")+" (i-0aaaaaaaaaaaaaaa1, running)") {
		t.Errorf("same name in two accounts = %v", err)
	}
}

func TestRecordMessagesNameTheAccount(t *testing.T) {
	const where = "via aws/lab, account " + acctMain
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"zone other.org " + where, []string{"route53", "zone", "get", "other.org"}},
		{"zone other.org " + where, []string{"route53", "record", "list", "other.org"}},
		{"set www.other.org A to 192.0.2.1, 192.0.2.2 in zone other.org " + where, []string{"route53", "record", "upsert", "other.org", "www", "A", "192.0.2.1", "192.0.2.2"}},
		{"nameservers of example.com " + where, []string{"route53domains", "ns", "get", "example.com"}},
		{"nameservers of example.com set to ns1.example.net,ns2.example.net " + where, []string{"route53domains", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net"}},
	} {
		h, r53, r53d := dnsPickHarness(t)
		r53.zones = []r53types.HostedZone{hostedZone("Z3", "other.org", false)}
		r53d.summaries = []r53dtypes.DomainSummary{{DomainName: awssdk.String("example.com")}}
		r53d.details = map[string]*route53domains.GetDomainDetailOutput{"example.com": {DomainName: awssdk.String("example.com")}}
		(&multiHarness{awsHarness: h}).setMeta(metaAccountID, acctMain)
		if err := h.run(tc.args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if got := h.stderr.String(); !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "aws/lab") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		if got := h.stdout.String(); !strings.Contains(got, `"account": "`+acctMain+`"`) {
			t.Errorf("%v: no account in %s", tc.args, got)
		}
	}
}
