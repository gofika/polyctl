package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

func loadYAML(t *testing.T, body string) (*config.Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), config.FileName)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(p)
}

const settingsYAML = `
naming:
  aws_elbv2_load_balancer: "{name}-nlb"
hooks:
  on_failure: https://hooks.example.com/polyctl
cert:
  email: ops@example.com
  key_type: rsa2048
  dns:
    min_resolvers: 3
  aws:
    regions: [us-east-1, eu-west-1]
defaults:
  aws:
    instance_type: t3.small
    security_group_ids: [sg-1, sg-2]
    tags:
      team: ops
      cost: 7
    rds:
      default_class: db.t3.micro
  gcp:
    zone: europe-west1-b
profiles:
  acme:
    platforms:
      aws:
        metadata:
          region: eu-west-1
    defaults:
      aws:
        instance_type: t3.large
`

func TestSettingsLoadAndRoundTrip(t *testing.T) {
	cfg, err := loadYAML(t, settingsYAML)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hooks.OnFailure != "https://hooks.example.com/polyctl" || cfg.Cert.Email != "ops@example.com" {
		t.Errorf("hooks/cert = %+v %+v", cfg.Hooks, cfg.Cert)
	}
	// The profile overrides the top-level default; other profiles do not.
	if v, _ := cfg.DefaultString("acme", platform.AWS, "instance_type"); v != "t3.large" {
		t.Errorf("profile override = %q", v)
	}
	if v, _ := cfg.DefaultString("other", platform.AWS, "instance_type"); v != "t3.small" {
		t.Errorf("top-level default = %q", v)
	}
	if v, _ := cfg.DefaultString("acme", platform.AWS, "rds.default_class"); v != "db.t3.micro" {
		t.Errorf("nested default = %q", v)
	}
	if v, _ := cfg.DefaultString("acme", platform.AWS, "vpc_id"); v != "" {
		t.Errorf("unset default = %q", v)
	}
	if l, err := cfg.DefaultStrings("acme", platform.AWS, "security_group_ids"); err != nil || strings.Join(l, ",") != "sg-1,sg-2" {
		t.Errorf("list = %v, %v", l, err)
	}
	if m, err := cfg.DefaultMap("acme", platform.AWS, "tags"); err != nil || m["team"] != "ops" || m["cost"] != "7" {
		t.Errorf("map = %v, %v", m, err)
	}
	if _, err := cfg.DefaultString("acme", platform.AWS, "tags"); err == nil {
		t.Error("a mapping is not a single value")
	}
	// Saving keeps every key.
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := config.Load(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := again.DefaultString("acme", platform.AWS, "instance_type"); v != "t3.large" || again.Naming["aws_elbv2_load_balancer"] != "{name}-nlb" ||
		again.Cert.DNS.MinResolvers != 3 || len(again.Cert.AWS.Regions) != 2 || again.Hooks.OnFailure == "" {
		t.Errorf("round trip lost keys: %+v", again)
	}
	// An empty config writes none of the new sections.
	empty, _ := config.Load(filepath.Join(t.TempDir(), config.FileName))
	if err := empty.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(empty.Path())
	for _, k := range []string{"naming", "hooks", "cert", "defaults"} {
		if strings.Contains(string(raw), k+":") {
			t.Errorf("empty config writes %s:\n%s", k, raw)
		}
	}
}

func TestCertSettingsDefaults(t *testing.T) {
	cfg, err := loadYAML(t, "cert:\n  email: a@example.com\n")
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.CertSettings()
	if s.ACMEDirectory != config.DefaultACMEDirectory || s.KeyType != "ec256" || s.RenewDays != 30 || s.DNS.MinResolvers != 2 ||
		len(s.DNS.Resolvers) != 4 || s.Dir != filepath.Join(filepath.Dir(cfg.Path()), "certs") || s.AgreeTOS || s.ReuseKey {
		t.Errorf("cert settings = %+v", s)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	cfg, err = loadYAML(t, "cert:\n  dir: ~/certs\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.CertDir(); got != filepath.Join(home, "certs") {
		t.Errorf("cert.dir with ~ = %q", got)
	}
}

func TestNamingTemplates(t *testing.T) {
	cfg, err := loadYAML(t, settingsYAML)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := cfg.Name("aws_elbv2_load_balancer", map[string]string{"name": "site"}); err != nil || n != "site-nlb" {
		t.Errorf("configured template = %q, %v", n, err)
	}
	if n, err := cfg.Name("aws_elbv2_target_group", map[string]string{"name": "site", "port": "443"}); err != nil || n != "site-443-target" {
		t.Errorf("default template = %q, %v", n, err)
	}
	if n, _ := cfg.Name("aliyun_ecs_security_group", nil); n != "sg-common" {
		t.Errorf("neutral default = %q", n)
	}
	if n, _ := cfg.Name("gcp_instance_external_ip", map[string]string{"name": "web-1"}); n != "web-1-external-ip" {
		t.Errorf("gcp external ip default = %q", n)
	}
	if n, _ := cfg.Name("gcp_instance_internal_ip", map[string]string{"name": "web-1"}); n != "web-1-internal-ip" {
		t.Errorf("gcp internal ip default = %q", n)
	}
	if n, _ := cfg.Name("gcp_lb_firewall", map[string]string{"network": "net-a"}); n != "allow-lb-health-check-net-a" {
		t.Errorf("gcp lb firewall default = %q", n)
	}
	if _, err := cfg.Name("aws_elbv2_target_group", map[string]string{"name": "site"}); err == nil || !strings.Contains(err.Error(), "{port}") {
		t.Errorf("missing variable = %v", err)
	}
	if _, err := cfg.Name("nope", nil); err == nil {
		t.Error("unknown key")
	}
	for _, bad := range []string{"{name", "name}", "a{b}c{"} {
		if _, err := config.RenderTemplate(bad, map[string]string{"name": "x", "b": "y"}); err == nil {
			t.Errorf("RenderTemplate(%q) accepted", bad)
		}
	}
}

func TestSettingsValidation(t *testing.T) {
	for body, want := range map[string]string{
		"naming:\n  aws_elb_lb: x\n":                        "unknown naming key",
		"naming:\n  aliyun_vpc: \"{regoin}-vpc\"\n":         "unknown variable {regoin}",
		"naming:\n  aliyun_vpc: \"{region-vpc\"\n":          "unbalanced",
		"cert:\n  key_type: ec521\n":                        "cert.key_type",
		"defaults:\n  amazon:\n    vpc_id: v\n":             "defaults.amazon: unknown platform",
		"profiles:\n  a:\n    defaults:\n      azure: {}\n": "profiles.a.defaults.azure",
		"defaults:\n  \"\":\n    vpc_id: v\n":               "defaults.: unknown platform",
		"defaults:\n  cf:\n    ssl: full_strict\n":          "defaults.cf.ssl",
		// The former name of cf is taken, with the same checks, and named as
		// the file spells it.
		"defaults:\n  cloudflare:\n    ssl: full_strict\n":                                       "defaults.cloudflare.ssl",
		"defaults:\n  cf: {}\n  cloudflare: {}\n":                                                "defaults.cloudflare: defaults.cf is set too, and cloudflare is its former name; keep only cf",
		"profiles:\n  a:\n    defaults:\n      cloudflare: {ssl: full}\n      cf: {ssl: full}\n": "profiles.a.defaults.cloudflare: profiles.a.defaults.cf is set too",
	} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
	}
}

// Up to polyctl 0.11 Cloudflare is "cloudflare" in the config file. Such a
// file loads as it is, aliases and merge keys included, and the next save
// writes the name of today.
func TestLoadFormerCloudflare(t *testing.T) {
	cfg, err := loadYAML(t, `profiles:
    acme:
        platforms:
            cloudflare:
                metadata:
                    account: acc-1
        defaults:
            cloudflare:
                ssl: flexible
    lab:
        platforms:
            aws: {}
        defaults: &lab
            cloudflare:
                ssl: strict
    lab2:
        platforms:
            aws: {}
        defaults: *lab
defaults:
    cloudflare:
        ssl: full
`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string, cfg *config.Config) {
		t.Helper()
		if a, err := cfg.Account("acme", platform.Cloudflare); err != nil || a.Metadata["account"] != "acc-1" {
			t.Errorf("%s: account = %+v, %v", when, a, err)
		}
		for profile, want := range map[string]string{"acme": "flexible", "lab": "strict", "lab2": "strict", "": "full"} {
			if v, err := cfg.DefaultString(profile, platform.Cloudflare, "ssl"); err != nil || v != want {
				t.Errorf("%s: ssl of profile %q = %q, %v; want %q", when, profile, v, err, want)
			}
		}
	}
	check("loaded", cfg)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); strings.Contains(s, "cloudflare") || strings.Count(s, " cf:\n") != 5 {
		t.Errorf("saved config:\n%s", s)
	}
	again, err := config.Load(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}
	check("saved and loaded again", again)
}

// The keys with a neutral default have it when nothing is configured; a
// configured value wins.
func TestBuiltinDefaults(t *testing.T) {
	cfg, err := loadYAML(t, "defaults:\n  cf:\n    ssl: full\n")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := cfg.DefaultString("", platform.GCP, "lb_network_tag"); v != "lb-health-check" {
		t.Errorf("gcp lb_network_tag = %q", v)
	}
	if v, _ := cfg.DefaultString("", platform.Cloudflare, "ssl"); v != "full" {
		t.Errorf("configured cf ssl = %q", v)
	}
	if v, _ := cfg.DefaultString("", platform.AWS, "vpc_id"); v != "" {
		t.Errorf("aws vpc_id = %q, want no default", v)
	}
}

func TestDefaultTTLsCoverEveryType(t *testing.T) {
	cfg, _ := config.Load(filepath.Join(t.TempDir(), config.FileName))
	for _, info := range platform.ResourceTypes() {
		if got := cfg.TTLFor(info.Type); got != info.DefaultTTL {
			t.Errorf("TTLFor(%s) = %s, want %s", info.Type, got, info.DefaultTTL)
		}
	}
}

func TestDNSSettings(t *testing.T) {
	cfg, err := loadYAML(t, "profiles: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.NSResolvers(); strings.Join(got, ",") != "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4" || cfg.NSTimeout() != platform.DefaultNSTimeout {
		t.Errorf("defaults = %v %v", got, cfg.NSTimeout())
	}
	cfg, err = loadYAML(t, "dns:\n  resolvers: [223.5.5.5, \"127.0.0.1:5353\"]\n  timeout: 2s\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.NSResolvers(); strings.Join(got, ",") != "223.5.5.5,127.0.0.1:5353" || cfg.NSTimeout().String() != "2s" {
		t.Errorf("configured = %v %v", got, cfg.NSTimeout())
	}
	for _, body := range []string{"dns:\n  resolvers: [dns.google]\n", "dns:\n  timeout: -1s\n"} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), "dns.") {
			t.Errorf("%q loaded: %v", body, err)
		}
	}
}

func TestFindSettings(t *testing.T) {
	c, err := loadYAML(t, "find:\n  concurrency: 3\n  detail_timeout: 2s\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.FindConcurrency() != 3 || c.FindDetailTimeout().String() != "2s" {
		t.Errorf("find = %d, %s", c.FindConcurrency(), c.FindDetailTimeout())
	}
	c, err = loadYAML(t, "output: json\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.FindConcurrency() != config.DefaultFindConcurrency || c.FindDetailTimeout() != config.DefaultFindDetailTimeout {
		t.Errorf("defaults = %d, %s", c.FindConcurrency(), c.FindDetailTimeout())
	}
	for _, body := range []string{"find:\n  concurrency: -1\n", "find:\n  detail_timeout: -1s\n"} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), "find.") {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}
