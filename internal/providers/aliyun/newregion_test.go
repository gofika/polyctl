package aliyun

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// create takes no region of the login: a script names it (--region or
// defaults.aliyun.region), a terminal picks it of the enabled regions.
func TestInstanceCreateAsksTheRegion(t *testing.T) {
	t.Setenv(app.EnvNonInteractive, "")
	line := testKey(t, "ed25519")
	withLocalKey(t, line)
	h, f, _ := sizeHarness(t, app.Flags{NonInteractive: true, NonInteractiveSet: true})
	siteNet(f)
	f.addKeyPair("laptop", md5Hex(t, line), "2026-11-17T13:54Z")
	if err := h.run("ecs", "instance", "create", "site-a", "--type", "2H4G", "--security-group", "sg-1", "--key-pair", "laptop", "--no-wait"); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "--region") {
		t.Fatalf("script without a region = %v", err)
	}
	if n := len(h.api.callsFor("RunInstances")); n != 0 {
		t.Fatalf("RunInstances calls = %d", n)
	}

	h.api.on("DescribeRegions", func(url.Values) (int, any) {
		return 200, map[string]any{"Regions": map[string]any{"Region": []map[string]any{{"RegionId": "cn-hongkong"}, {"RegionId": "cn-shanghai"}}}}
	})
	h.rt.Flags.NonInteractive = false
	p := prompttest.New(t, "cn-shanghai")
	h.rt.Picker = p
	if err := h.run("ecs", "instance", "create", "site-a", "--type", "2H4G", "--security-group", "sg-1", "--key-pair", "laptop", "--no-wait"); err != nil {
		t.Fatalf("create: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	reg := p.Find("Region of the new instance")
	if v := prompttest.Values(reg.Options); v != "cn-hongkong cn-shanghai" || reg.Default != "cn-shanghai" {
		t.Errorf("regions %q (default %q): the login region is preselected without instances", v, reg.Default)
	}
	if run := h.api.callsFor("RunInstances"); len(run) != 1 || run[0].Get("RegionId") != "cn-shanghai" {
		t.Errorf("RunInstances = %v", run)
	}
}
