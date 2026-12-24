package app

import "github.com/gofika/polyctl/internal/shellquote"

// SSHNext tells the command that logs in to the Linux instance a command
// has just created. A user or an address that is not known, and an
// instance without a public address, have none: nothing is told then.
func (rt *Runtime) SSHNext(user, publicIP string) {
	if user == "" || publicIP == "" {
		return
	}
	rt.Infof("next: `ssh %s@%s` logs in", shellquote.Arg(user), publicIP)
}
