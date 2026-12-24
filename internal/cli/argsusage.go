package cli

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/shellquote"
)

// argsSpec is what the usage line of a command says of its positional
// arguments: "stop <name|id>" has the required <name|id>, "delete <domain>
// <name> [<type> [<value>]]" two required and two optional ones, "check
// <name>..." takes any number from one up.
type argsSpec struct {
	// text is the usage line after the command name.
	text string
	// required and optional are the arguments, as the usage line writes
	// them ("<name|id>", "<dir>...").
	required, optional []string
	// variadic says the last argument may be given several times.
	variadic bool
}

// specOf reads the arguments of c from its usage line: a word outside
// brackets is required, one inside them optional, and "..." makes the
// last one repeatable. A flag the usage line shows ("[--profile <name>]") is
// no argument.
func specOf(c *cobra.Command) argsSpec {
	words := strings.Fields(c.Use)
	if len(words) < 2 {
		return argsSpec{}
	}
	spec := argsSpec{text: strings.Join(words[1:], " ")}
	depth, flag := 0, false
	for _, w := range words[1:] {
		flag = flag || strings.HasPrefix(w, "[--")
		depth += strings.Count(w, "[")
		if flag {
			depth -= strings.Count(w, "]")
			flag = depth > 0
			continue
		}
		name := strings.Trim(w, "[]")
		if strings.HasSuffix(name, "...") {
			spec.variadic = true
		}
		if depth > 0 {
			spec.optional = append(spec.optional, name)
		} else {
			spec.required = append(spec.required, name)
		}
		depth -= strings.Count(w, "]")
	}
	return spec
}

// argsError is the usage error of a wrong number of arguments, the one of
// every command: it names what is missing or not expected, and ends with
// the usage line ("<name|id> is required: usage: polyctl aws ec2 instance
// stop <name|id>"). err is the validator's own message, kept when the
// count is not what it refused.
func argsError(c *cobra.Command, args []string, err error) error {
	spec := specOf(c)
	usage := "usage: " + strings.TrimSpace(c.CommandPath()+" "+spec.text)
	counted := strings.Contains(err.Error(), "arg(s)") || strings.HasPrefix(err.Error(), "unknown command ")
	most := len(spec.required) + len(spec.optional)
	switch {
	case len(args) < len(spec.required):
		return usageErr("%s: %s", requiredText(spec.required[len(args):]), usage)
	case counted && !spec.variadic && len(args) > most:
		return usageErr("unexpected argument %q%s: %s", args[most], nameFilterHint(c, args[most]), usage)
	case counted && spec.variadic && len(args) > len(spec.required):
		limit := ""
		if m := mostArgs.FindStringSubmatch(err.Error()); m != nil {
			limit = ", at most " + m[1]
		}
		return usageErr("too many arguments (%d%s): %s", len(args), limit, usage)
	case counted && len(args) < most:
		// The usage line shows as optional what a terminal asks for and
		// a script must pass.
		return usageErr("%s: %s", requiredText(spec.optional[len(args)-len(spec.required):][:1]), usage)
	}
	return usageErr("%v: %s", err, usage)
}

// nameFilterHint says that a list takes a name with --name, when c is one
// that does: `dns list example.com www` is how the other dns commands take
// it. "" for any other command.
func nameFilterHint(c *cobra.Command, arg string) string {
	f := c.Flags().Lookup("name")
	if c.Name() != "list" || f == nil || f.Hidden {
		return ""
	}
	return " (for a name, pass --name " + shellquote.Arg(arg) + ")"
}

// mostArgs finds the upper limit in cobra's message of a range of
// arguments ("accepts between 1 and 100 arg(s), received 101").
var mostArgs = regexp.MustCompile(`(?:and|at most) (\d+) arg\(s\)`)

// requiredText says that the arguments names are required: "<name> is
// required", "<old> and <new> are required".
func requiredText(names []string) string {
	if len(names) == 1 {
		return names[0] + " is required"
	}
	return fmt.Sprintf("%s and %s are required", strings.Join(names[:len(names)-1], ", "), names[len(names)-1])
}
