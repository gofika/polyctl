package aliyun

import (
	"strings"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// A login of several accounts (aliyun_profile) stores the rows of every
// account it covers under one polyctl profile. The parent of a row says
// which: a regional row has the parent "<account>/<region>", a DNS domain,
// a registered domain or a certificate "<account>", and a record the id of
// its domain. A login of one account keeps the parents it always had: the
// region of a regional row, none for the others. A sync that cannot read
// an account keeps the rows of that tree (platform.RegionError.Tree).

// isAccountID reports whether s is an Alibaba Cloud account id: digits
// only.
func isAccountID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parentOf is the inventory parent of a row of account in region:
// "<account>/<region>", the account alone for a row without a region, and
// the region alone for a login of one account (account "").
func parentOf(account, region string) string {
	switch {
	case account == "":
		return region
	case region == "":
		return account
	}
	return account + "/" + region
}

// locationOf splits an inventory parent into its account and region: a
// parent of a login of one account is a region alone (account "").
func locationOf(parent string) (account, region string) {
	if i := strings.Index(parent, "/"); i >= 0 {
		return parent[:i], parent[i+1:]
	}
	if isAccountID(parent) {
		return parent, ""
	}
	return "", parent
}

// regionOfRow is the region of a cached regional row.
func regionOfRow(r inventory.Resource) string {
	_, region := locationOf(r.ParentID)
	return region
}

// rowAccount is the account of a cached row: the account its data
// carries, else the one of its parent ("" for a login of one account).
func rowAccount(r inventory.Resource) string {
	var v struct {
		Account   string         `json:"account"`
		Extra     map[string]any `json:"extra"`
		AccountID string         `json:"account_id"`
	}
	if r.Decode(&v) == nil {
		if v.Account != "" {
			return v.Account
		}
		if id, _ := v.Extra["account_id"].(string); id != "" {
			return id
		}
	}
	a, _ := locationOf(r.ParentID)
	return a
}

// withAccountExtra returns extra with the account of a zone or a domain
// set.
func withAccountExtra(extra map[string]any, account string) map[string]any {
	out := make(map[string]any, len(extra)+1)
	for k, v := range extra {
		out[k] = v
	}
	out["account_id"] = account
	return out
}

// stamp makes the rows read with a client bound to one account of a login
// of several accounts rows of that account (see above), and the regions a
// sync of it failed to read regions of that account. The rows of a login of
// one account are returned as they are.
func (c *client) stamp(res []platform.Resource, err error) ([]platform.Resource, error) {
	if c.cov == nil || c.account == "" {
		return res, err
	}
	account := c.account
	for i := range res {
		r := &res[i]
		switch d := r.Data.(type) {
		case platform.Zone:
			d.Extra = withAccountExtra(d.Extra, account)
			r.Data, r.ParentID = d, account
		case platform.Domain:
			d.Extra = withAccountExtra(d.Extra, account)
			r.Data, r.ParentID = d, account
		case casCertificate:
			d.Account = account
			r.Data, r.ParentID = d, account
		case Instance:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case securityGroup:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case keyPairInfo:
			d.Account = account
			r.Data, r.ParentID, r.ID = d, parentOf(account, d.Region), parentOf(account, d.Region)+"/"+d.Name
		case eipAddress:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case albLoadBalancer:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		}
	}
	if rse := platform.AsRegionSyncError(err); rse != nil {
		for i := range rse.Failures {
			if !rse.Failures[i].Tree {
				rse.Failures[i].Region = parentOf(account, rse.Failures[i].Region)
			}
		}
	}
	return res, err
}
