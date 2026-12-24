package aliyun

import (
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// The account of an Alibaba Cloud login is the account id the login
// stored; a login stored without one names none.
func TestOwnerAccount(t *testing.T) {
	p := &provider{}
	for _, kind := range []platform.ResourceType{platform.ResZone, platform.ResDomain} {
		if got := p.OwnerAccount(map[string]string{metaAccountID: "1234567890123456", metaPrincipal: "ops"}, kind, "example.com", "", nil).ID; got != "1234567890123456" {
			t.Errorf("%s: account = %q", kind, got)
		}
	}
	if got := p.OwnerAccount(map[string]string{metaRegion: "cn-hangzhou"}, platform.ResZone, "example.com", "", nil).ID; got != "" {
		t.Errorf("without an account id: account = %q", got)
	}
}

func TestLoginHolder(t *testing.T) {
	if kind, name := (&provider{}).LoginHolder(map[string]string{metaAccountID: "1234567890123456"}); kind != "account" || name != "1234567890123456" {
		t.Errorf("LoginHolder = %q %q", kind, name)
	}
}
