package cli

import (
	"strings"
	"testing"
)

// A word that names no command is answered with the command it may stand
// for: one spelled like it, one that does what the word says, a platform by
// another name, or the commands of that name further down.
func TestUnknownCommandSuggests(t *testing.T) {
	dir, _ := setup(t, false)
	for args, want := range map[string]string{
		"domian":                 `unknown command "domian" for "polyctl" (did you mean domain?); see ` + "`polyctl --help`",
		"dsn list":               "(did you mean dns?)",
		"inv":                    "(did you mean inventory?)",
		"google":                 "(did you mean gcp?)",
		"ec2 instance list":      "(did you mean aws ec2?)",
		"login cf":               "(did you mean auth login?)",
		"records":                "(did you mean dns?)",
		"instance":               "(did you mean aliyun ecs instance, aws ec2 instance, aws rds instance, gcp compute instance?)",
		"dns lst":                "(did you mean list?)",
		"dns update a.example":   "(did you mean ensure?)",
		"dns create a.example":   "(did you mean add?)",
		"dns rm a.example":       "(did you mean delete?)",
		"aws ec2 instance show":  "(did you mean get?)",
		"help dns create":        "(did you mean add?)",
		"list":                   `unknown command "list" for "polyctl"; see`,
		"dns list a.example www": `unexpected argument "www" (for a name, pass --name www): usage: polyctl dns list <domain>`,
		"domain list a.example":  `unexpected argument "a.example": usage: polyctl domain list`,
		"foo":                    `unknown command "foo" for "polyctl"; see`,
		"aws sts":                `unknown command "sts" for "polyctl aws"; see`,
	} {
		code, stdout, stderr := mainExit(dir, strings.Fields(args)...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %q", args, code, stdout, stderr, want)
		}
	}
}
