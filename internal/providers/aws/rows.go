package aws

import (
	"strings"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// An AWS profile login covers every account the profiles of the shared
// files reach, so the inventory rows of one polyctl profile come from
// several AWS accounts. The parent of a row says which: a regional row has
// the parent "<account>/<region>", a hosted zone or a registered domain
// "<account>", and a record the id of its zone. A sync that cannot read an
// account keeps the rows of that tree (platform.RegionError.Tree), one that
// cannot read a region of an account the rows of that region.

// isAccountID reports whether s is an AWS account id: twelve digits.
func isAccountID(s string) bool {
	if len(s) != 12 {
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
// "<account>/<region>", the account alone for a global row, and the region
// alone when the account is not known.
func parentOf(account, region string) string {
	switch {
	case account == "":
		return region
	case region == "":
		return account
	}
	return account + "/" + region
}

// locationOf splits an inventory parent into its account and region. A
// parent stored before the rows carried their account is a region alone:
// its account is "", which the callers read as the account of the home
// profile.
func locationOf(parent string) (account, region string) {
	if i := strings.Index(parent, "/"); i >= 0 {
		return parent[:i], parent[i+1:]
	}
	if isAccountID(parent) {
		return parent, ""
	}
	return "", parent
}

// rowAccount is the account of a cached row: the account its data
// carries, else the one of its parent ("" for a row stored before rows
// carried it).
func rowAccount(r inventory.Resource) string {
	var v struct {
		Account string `json:"account"`
	}
	if r.Decode(&v) == nil && v.Account != "" {
		return v.Account
	}
	a, _ := locationOf(r.ParentID)
	return a
}

// stampRows makes rows read of account rows of that account: the data of
// the regional ones carries the account and their parent is
// "<account>/<region>", a hosted zone or a registered domain without a
// parent gets the account. Records keep the id of their zone. Nothing
// changes when the account is not known ("").
func stampRows(account string, res []platform.Resource) []platform.Resource {
	for i := range res {
		r := &res[i]
		switch d := r.Data.(type) {
		case platform.Zone:
			if r.ParentID == "" {
				r.ParentID = extraAccount(d.Extra, account)
			}
			continue
		case platform.Domain:
			if r.ParentID == "" {
				r.ParentID = extraAccount(d.Extra, account)
			}
			continue
		}
		if account == "" {
			continue
		}
		switch d := r.Data.(type) {
		case instanceInfo:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case volumeInfo:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case loadBalancer:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case address:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case dbInstance:
			d.Account = account
			r.Data, r.ParentID, r.ID = d, parentOf(account, d.Region), dbKey(account, d.Region, d.ID)
		case acmCertificate:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case keyPairInfo:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, d.Region)
		case distribution:
			d.Account = account
			r.Data, r.ParentID = d, parentOf(account, "")
		case platform.SecurityGroup:
			r.ParentID = parentOf(account, d.Region)
		}
	}
	return res
}

// extraAccount is the account a hosted zone or a registered domain listed
// over several accounts carries (Extra["account_id"]), else account.
func extraAccount(extra map[string]any, account string) string {
	if id, _ := extra["account_id"].(string); id != "" {
		return id
	}
	return account
}

// withAccount returns extra with the account of the zone or domain set.
func withAccount(extra map[string]any, account string) map[string]any {
	if account == "" {
		return extra
	}
	out := make(map[string]any, len(extra)+1)
	for k, v := range extra {
		out[k] = v
	}
	out["account_id"] = account
	return out
}
