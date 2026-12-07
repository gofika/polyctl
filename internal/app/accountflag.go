package app

import (
	"errors"
	"strings"

	"github.com/spf13/cobra"
)

// accountFlag is the value of --account: an account of the login, by name
// or id, which the platform resolves.
type accountFlag struct{ v *string }

func (f accountFlag) String() string {
	if f.v == nil {
		return ""
	}
	return *f.v
}
func (f accountFlag) Type() string { return "string" }
func (f accountFlag) Set(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("an account id or name is required")
	}
	*f.v = s
	return nil
}

// AddAccountFlag adds --account, with the usage text help, to a command
// and everything below it: the account of one call, which a platform whose
// login covers several accounts resolves (Flags.Account, PinnedAccount). A
// command tree built without a runtime (to inspect it) gets a flag nothing
// reads.
func AddAccountFlag(rt *Runtime, cmd *cobra.Command, help string) {
	v := new(string)
	if rt != nil {
		rt.Flags.Account = ""
		v = &rt.Flags.Account
	}
	cmd.PersistentFlags().Var(accountFlag{v}, "account", help)
}

// PinnedAccount is the value of --account, "" when the flag was not given.
func (rt *Runtime) PinnedAccount() string { return strings.TrimSpace(rt.Flags.Account) }
