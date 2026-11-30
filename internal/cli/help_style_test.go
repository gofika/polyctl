package cli

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform/helptest"
)

// The limits of docs/development.md, "Writing help".
const (
	helpShortMax    = 70               // characters of Short
	helpLineMax     = helptest.LineMax // columns of a line of Long, Example and usage
	helpFlagMax     = 90               // characters of a flag description
	helpLongMax     = 30               // lines of Long, see helpLongAllowed
	helpParagraph   = 4                // lines of a paragraph of Long
	helpExamplesMax = 5                // command lines of Example
)

// helpLongAllowed are the commands whose Long may take more than
// helpLongMax lines, each with the reason. Their Long has headed sections.
var helpLongAllowed = map[string]string{
	"polyctl dns":        "the table of the record types each platform writes and of their value forms, made from the checks",
	"polyctl dns delete": "two forms, by name and --all, each with what it deletes and when it asks",
	"polyctl dns ensure": "the rule for each state a name can be in, and the three ways to give records",
}

// helpStyleTodo are the commands whose help does not follow "Writing help"
// yet, grouped by top-level command. TestHelpStyle skips them, and fails
// for an entry that complies or names no command: bring the help of an
// area under the guide, then delete its entries here.
//
// To see what is wrong with the commands of an area (the entries of this
// list included), run
//
//	POLYCTL_HELP_LINT="polyctl dns" go test ./internal/cli -run 'TestHelpStyle$' -v
//
// with a command path prefix, or "all" for every command. To print this
// list as it would be generated from the tree today, run it with
// POLYCTL_HELP_LINT=todo.
var helpStyleTodo = map[string]bool{
	// aliyun
	"polyctl aliyun":                                true,
	"polyctl aliyun alb":                            true,
	"polyctl aliyun alb acl create":                 true,
	"polyctl aliyun alb acl delete":                 true,
	"polyctl aliyun alb acl entry add":              true,
	"polyctl aliyun alb acl get":                    true,
	"polyctl aliyun alb listener cert set":          true,
	"polyctl aliyun alb listener create":            true,
	"polyctl aliyun alb listener delete":            true,
	"polyctl aliyun alb listener update":            true,
	"polyctl aliyun alb load-balancer create":       true,
	"polyctl aliyun alb load-balancer delete":       true,
	"polyctl aliyun alb load-balancer ensure":       true,
	"polyctl aliyun alb load-balancer get":          true,
	"polyctl aliyun alb load-balancer list":         true,
	"polyctl aliyun alb load-balancer update":       true,
	"polyctl aliyun alb server-group create":        true,
	"polyctl aliyun alb server-group delete":        true,
	"polyctl aliyun alb server-group get":           true,
	"polyctl aliyun alb server-group server add":    true,
	"polyctl aliyun alb server-group update":        true,
	"polyctl aliyun cas":                            true,
	"polyctl aliyun cas certificate delete":         true,
	"polyctl aliyun cas certificate list":           true,
	"polyctl aliyun cas certificate upload":         true,
	"polyctl aliyun dns record create":              true,
	"polyctl aliyun dns record delete":              true,
	"polyctl aliyun dns record list":                true,
	"polyctl aliyun dns record update":              true,
	"polyctl aliyun domain get":                     true,
	"polyctl aliyun domain ns get":                  true,
	"polyctl aliyun ecs":                            true,
	"polyctl aliyun ecs image latest":               true,
	"polyctl aliyun ecs instance create":            true,
	"polyctl aliyun ecs instance delete":            true,
	"polyctl aliyun ecs instance ensure":            true,
	"polyctl aliyun ecs instance get":               true,
	"polyctl aliyun ecs instance password":          true,
	"polyctl aliyun ecs instance reboot":            true,
	"polyctl aliyun ecs instance resize":            true,
	"polyctl aliyun ecs instance ssh-key":           true,
	"polyctl aliyun ecs instance ssh-key add":       true,
	"polyctl aliyun ecs instance ssh-key list":      true,
	"polyctl aliyun ecs instance ssh-key remove":    true,
	"polyctl aliyun ecs instance start":             true,
	"polyctl aliyun ecs instance stop":              true,
	"polyctl aliyun ecs key-pair":                   true,
	"polyctl aliyun ecs key-pair ensure":            true,
	"polyctl aliyun ecs key-pair import":            true,
	"polyctl aliyun ecs security-group":             true,
	"polyctl aliyun ecs security-group create":      true,
	"polyctl aliyun ecs security-group delete":      true,
	"polyctl aliyun ecs security-group ensure":      true,
	"polyctl aliyun ecs security-group rule add":    true,
	"polyctl aliyun ecs security-group rule remove": true,
	"polyctl aliyun eip address":                    true,
	"polyctl aliyun eip address allocate":           true,
	"polyctl aliyun eip address associate":          true,
	"polyctl aliyun eip address ensure":             true,
	"polyctl aliyun vpc":                            true,
	"polyctl aliyun vpc vpc create":                 true,
	"polyctl aliyun vpc vpc get":                    true,
	"polyctl aliyun vpc vswitch":                    true,
	"polyctl aliyun vpc vswitch create":             true,
	"polyctl aliyun vpc vswitch get":                true,
	"polyctl aliyun whoami":                         true,

	// aws
	"polyctl aws":                                true,
	"polyctl aws acm certificate get":            true,
	"polyctl aws acm certificate import":         true,
	"polyctl aws acm certificate list":           true,
	"polyctl aws acm certificate request":        true,
	"polyctl aws ec2 instance":                   true,
	"polyctl aws ec2 instance create":            true,
	"polyctl aws ec2 instance delete":            true,
	"polyctl aws ec2 instance get":               true,
	"polyctl aws ec2 instance list":              true,
	"polyctl aws ec2 instance password":          true,
	"polyctl aws ec2 instance resize":            true,
	"polyctl aws ec2 instance ssh-key":           true,
	"polyctl aws ec2 instance ssh-key add":       true,
	"polyctl aws ec2 instance ssh-key list":      true,
	"polyctl aws ec2 instance ssh-key remove":    true,
	"polyctl aws ec2 instance start":             true,
	"polyctl aws ec2 instance stop":              true,
	"polyctl aws ec2 key-pair ensure":            true,
	"polyctl aws ec2 key-pair import":            true,
	"polyctl aws ec2 key-pair list":              true,
	"polyctl aws ec2 security-group":             true,
	"polyctl aws ec2 security-group create":      true,
	"polyctl aws ec2 security-group delete":      true,
	"polyctl aws ec2 security-group ensure":      true,
	"polyctl aws ec2 security-group list":        true,
	"polyctl aws ec2 security-group rule add":    true,
	"polyctl aws ec2 security-group rule remove": true,
	"polyctl aws ec2 snapshot create":            true,
	"polyctl aws ec2 snapshot list":              true,
	"polyctl aws ec2 volume":                     true,
	"polyctl aws ec2 volume attach":              true,
	"polyctl aws ec2 volume create":              true,
	"polyctl aws ec2 volume delete":              true,
	"polyctl aws ec2 volume detach":              true,
	"polyctl aws ec2 volume get":                 true,
	"polyctl aws ec2 volume list":                true,
	"polyctl aws ec2 volume resize":              true,
	"polyctl aws elbv2":                          true,
	"polyctl aws elbv2 listener create":          true,
	"polyctl aws elbv2 listener delete":          true,
	"polyctl aws elbv2 listener list":            true,
	"polyctl aws elbv2 listener update":          true,
	"polyctl aws elbv2 load-balancer create":     true,
	"polyctl aws elbv2 load-balancer delete":     true,
	"polyctl aws elbv2 load-balancer ensure":     true,
	"polyctl aws elbv2 load-balancer get":        true,
	"polyctl aws elbv2 load-balancer list":       true,
	"polyctl aws elbv2 load-balancer update":     true,
	"polyctl aws elbv2 target-group create":      true,
	"polyctl aws elbv2 target-group delete":      true,
	"polyctl aws elbv2 target-group get":         true,
	"polyctl aws elbv2 target-group update":      true,
	"polyctl aws rds instance":                   true,
	"polyctl aws rds instance create":            true,
	"polyctl aws rds instance delete":            true,
	"polyctl aws rds instance ensure":            true,
	"polyctl aws rds instance get":               true,
	"polyctl aws rds instance list":              true,
	"polyctl aws rds instance resize":            true,
	"polyctl aws rds instance stop":              true,
	"polyctl aws route53 record delete":          true,
	"polyctl aws route53 record list":            true,
	"polyctl aws route53 record upsert":          true,
	"polyctl aws route53 zone get":               true,
	"polyctl aws route53domains get":             true,
	"polyctl aws route53domains ns get":          true,
	"polyctl aws whoami":                         true,

	// cloudflare
	"polyctl cloudflare":                    true,
	"polyctl cloudflare account":            true,
	"polyctl cloudflare account current":    true,
	"polyctl cloudflare account disable":    true,
	"polyctl cloudflare account enable":     true,
	"polyctl cloudflare account list":       true,
	"polyctl cloudflare account use":        true,
	"polyctl cloudflare cache":              true,
	"polyctl cloudflare cache purge":        true,
	"polyctl cloudflare cache rule list":    true,
	"polyctl cloudflare cache rule set":     true,
	"polyctl cloudflare dev-mode":           true,
	"polyctl cloudflare dns":                true,
	"polyctl cloudflare dns create":         true,
	"polyctl cloudflare dns delete":         true,
	"polyctl cloudflare dns list":           true,
	"polyctl cloudflare dns update":         true,
	"polyctl cloudflare r2":                 true,
	"polyctl cloudflare r2 bucket list":     true,
	"polyctl cloudflare r2 domain attach":   true,
	"polyctl cloudflare r2 domain detach":   true,
	"polyctl cloudflare r2 domain ensure":   true,
	"polyctl cloudflare r2 domain get":      true,
	"polyctl cloudflare r2 domain list":     true,
	"polyctl cloudflare r2 domain update":   true,
	"polyctl cloudflare redirect":           true,
	"polyctl cloudflare redirect rule list": true,
	"polyctl cloudflare redirect rule set":  true,
	"polyctl cloudflare ssl-mode":           true,
	"polyctl cloudflare whoami":             true,
	"polyctl cloudflare zone":               true,
	"polyctl cloudflare zone create":        true,
	"polyctl cloudflare zone delete":        true,
	"polyctl cloudflare zone ensure":        true,
	"polyctl cloudflare zone get":           true,
	"polyctl cloudflare zone list":          true,
	"polyctl cloudflare zone setting":       true,
	"polyctl cloudflare zone setting get":   true,
	"polyctl cloudflare zone setting list":  true,
	"polyctl cloudflare zone setting set":   true,

	// gcp
	"polyctl gcp":         true,
	"polyctl gcp compute": true,
	"polyctl gcp compute backend-service delete":  true,
	"polyctl gcp compute backend-service get":     true,
	"polyctl gcp compute backend-service list":    true,
	"polyctl gcp compute firewall create":         true,
	"polyctl gcp compute firewall delete":         true,
	"polyctl gcp compute firewall ensure":         true,
	"polyctl gcp compute firewall get":            true,
	"polyctl gcp compute firewall list":           true,
	"polyctl gcp compute firewall update":         true,
	"polyctl gcp compute forwarding-rule delete":  true,
	"polyctl gcp compute forwarding-rule get":     true,
	"polyctl gcp compute forwarding-rule list":    true,
	"polyctl gcp compute health-check delete":     true,
	"polyctl gcp compute health-check get":        true,
	"polyctl gcp compute health-check list":       true,
	"polyctl gcp compute instance create":         true,
	"polyctl gcp compute instance delete":         true,
	"polyctl gcp compute instance get":            true,
	"polyctl gcp compute instance list":           true,
	"polyctl gcp compute instance password":       true,
	"polyctl gcp compute instance reboot":         true,
	"polyctl gcp compute instance resize":         true,
	"polyctl gcp compute instance ssh-key":        true,
	"polyctl gcp compute instance ssh-key add":    true,
	"polyctl gcp compute instance ssh-key list":   true,
	"polyctl gcp compute instance ssh-key remove": true,
	"polyctl gcp compute instance start":          true,
	"polyctl gcp compute instance stop":           true,
	"polyctl gcp compute instance update":         true,
	"polyctl gcp compute instance-group delete":   true,
	"polyctl gcp compute instance-group get":      true,
	"polyctl gcp compute instance-group list":     true,
	"polyctl gcp compute load-balancer cert set":  true,
	"polyctl gcp compute load-balancer delete":    true,
	"polyctl gcp compute load-balancer ensure":    true,
	"polyctl gcp compute load-balancer get":       true,
	"polyctl gcp compute load-balancer list":      true,
	"polyctl gcp compute network get":             true,
	"polyctl gcp compute ssl-certificate create":  true,
	"polyctl gcp compute ssl-certificate delete":  true,
	"polyctl gcp compute ssl-certificate list":    true,
	"polyctl gcp compute ssl-certificate update":  true,
	"polyctl gcp compute subnet list":             true,
	"polyctl gcp dns":                             true,
	"polyctl gcp dns record delete":               true,
	"polyctl gcp dns record list":                 true,
	"polyctl gcp dns record upsert":               true,
	"polyctl gcp dns zone get":                    true,
	"polyctl gcp project":                         true,
	"polyctl gcp project disable":                 true,
	"polyctl gcp project enable":                  true,
	"polyctl gcp project list":                    true,
	"polyctl gcp project use":                     true,
	"polyctl gcp whoami":                          true,

	// godaddy
	"polyctl godaddy dns add":          true,
	"polyctl godaddy dns delete":       true,
	"polyctl godaddy dns list":         true,
	"polyctl godaddy dns upsert":       true,
	"polyctl godaddy domain autorenew": true,
	"polyctl godaddy domain check":     true,
	"polyctl godaddy domain get":       true,
	"polyctl godaddy domain lock":      true,
	"polyctl godaddy domain ns get":    true,
	"polyctl godaddy domain unlock":    true,
	"polyctl godaddy whoami":           true,

	// namecom
	"polyctl namecom":                  true,
	"polyctl namecom dns create":       true,
	"polyctl namecom dns delete":       true,
	"polyctl namecom dns list":         true,
	"polyctl namecom domain":           true,
	"polyctl namecom domain autorenew": true,
	"polyctl namecom domain check":     true,
	"polyctl namecom domain get":       true,
	"polyctl namecom domain lock":      true,
	"polyctl namecom domain ns get":    true,
	"polyctl namecom domain unlock":    true,
	"polyctl namecom whoami":           true,
}

// helpCommandLine is a line that shows a command to type: those belong in
// Example.
var helpCommandLine = regexp.MustCompile(`^\s+(\$ )?polyctl( |$)`)

// helpProperNouns may start a flag description in upper case, beside
// acronyms and names with an inner capital (TTL, IPv4, AccessKey).
var helpProperNouns = map[string]bool{
	"Cloudflare": true, "Alibaba": true, "Google": true, "Amazon": true, "Route": true,
	"Let's": true, "Windows": true, "Linux": true, "Unix": true,
}

// helpLowerStart reports whether a flag description starts as the guide
// asks: lower case, or with an acronym or a proper noun.
func helpLowerStart(usage string) bool {
	r, _ := utf8.DecodeRuneInString(usage)
	if !unicode.IsUpper(r) {
		return true
	}
	word := strings.FieldsFunc(usage, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ':' || r == '(' })[0]
	upper := 0
	for _, r := range word {
		if unicode.IsUpper(r) {
			upper++
		}
	}
	return upper > 1 || helpProperNouns[word]
}

// takesArguments reports whether the usage of c names arguments.
func takesArguments(c *cobra.Command) bool {
	for _, f := range strings.Fields(c.Use)[1:] {
		if f != "[flags]" {
			return true
		}
	}
	return false
}

// helpViolations lists where the help of c departs from "Writing help".
func helpViolations(c *cobra.Command) []string {
	var out []string
	group := !c.HasParent() || isGroup(c)

	// Short: one line, a capital first, no final period.
	short := c.Short
	switch r, _ := utf8.DecodeRuneInString(short); {
	case short == "":
		out = append(out, "Short: empty")
	case !unicode.IsUpper(r):
		out = append(out, fmt.Sprintf("Short: does not start with an upper-case letter: %q", short))
	}
	if n := utf8.RuneCountInString(short); n > helpShortMax {
		out = append(out, fmt.Sprintf("Short: %d characters, more than %d: %q", n, helpShortMax, short))
	}
	if strings.HasSuffix(short, ".") || strings.Contains(short, "\n") {
		out = append(out, fmt.Sprintf("Short: one line without a final period: %q", short))
	}
	out = append(out, helptest.Wording("Short", short)...)

	// Long: short lines and paragraphs, no command lines.
	long := strings.Trim(c.Long, "\n")
	out = append(out, helptest.Lines("Long", long)...)
	out = append(out, helptest.Wording("Long", long)...)
	lines := strings.Split(long, "\n")
	if n := len(lines); long != "" && n > helpLongMax && helpLongAllowed[c.CommandPath()] == "" {
		out = append(out, fmt.Sprintf("Long: %d lines, more than %d (move detail to docs/, or add the command to helpLongAllowed with the reason)", n, helpLongMax))
	}
	run := 0
	startHere := false // in the "Start here:" list of a group
	for i, line := range lines {
		if line == "Start here:" && group {
			startHere = true
			continue
		}
		if line == "" {
			startHere = false
		}
		switch {
		case startHere:
			run = 0
		case helpCommandLine.MatchString(line):
			out = append(out, fmt.Sprintf("Long: line %d shows a command; examples go in Example: %q", i+1, line))
			run = 0
		case line == "" || unicode.IsSpace([]rune(line)[0]) || strings.HasPrefix(line, "- "):
			run = 0 // a blank line, a bullet, a table row, a continuation
		case strings.HasSuffix(line, ":") && utf8.RuneCountInString(line) <= 40:
			run = 0 // a heading
		default:
			if run++; run == helpParagraph+1 {
				out = append(out, fmt.Sprintf("Long: the paragraph at line %d has more than %d lines", i+1-helpParagraph, helpParagraph))
			}
		}
	}

	// Example: there for a command with arguments, indented, a few lines.
	example := strings.Trim(c.Example, "\n")
	out = append(out, helptest.Lines("Example", example)...)
	out = append(out, helptest.Wording("Example", example)...)
	if example == "" {
		if !group && takesArguments(c) {
			out = append(out, fmt.Sprintf("Example: missing, and the command takes arguments (%s)", c.Use))
		}
	} else {
		commands := 0
		for i, line := range strings.Split(example, "\n") {
			if line != "" && !strings.HasPrefix(line, "  ") {
				out = append(out, fmt.Sprintf("Example: line %d is not indented two spaces: %q", i+1, line))
			}
			if t := strings.TrimSpace(line); !strings.HasPrefix(t, "#") && (strings.HasPrefix(t, "polyctl ") || strings.Contains(t, "| polyctl ")) {
				commands++
			}
		}
		if commands == 0 || commands > helpExamplesMax {
			out = append(out, fmt.Sprintf("Example: %d command lines, want 1 to %d", commands, helpExamplesMax))
		}
	}

	// The usage line.
	if use := "  " + c.UseLine(); utf8.RuneCountInString(use) > helpLineMax {
		out = append(out, fmt.Sprintf("usage: takes %d columns, more than %d: %q", utf8.RuneCountInString(use), helpLineMax, use))
	}

	// The flags the command defines (the global ones are the root's).
	c.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" || f.Name == "version" {
			return
		}
		what := "--" + f.Name
		if n := utf8.RuneCountInString(f.Usage); n > helpFlagMax || strings.Contains(f.Usage, "\n") {
			out = append(out, fmt.Sprintf("%s: one line of at most %d characters, has %d: %q", what, helpFlagMax, n, f.Usage))
		}
		if !helpLowerStart(f.Usage) {
			out = append(out, fmt.Sprintf("%s: starts in upper case: %q", what, f.Usage))
		}
		out = append(out, helptest.Wording(what, f.Usage)...)
	})
	return out
}

// visibleCommands are the commands of the tree a person sees, by path.
func visibleCommands(root *cobra.Command) map[string]*cobra.Command {
	out := map[string]*cobra.Command{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		c.InitDefaultHelpFlag()
		out[c.CommandPath()] = c
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	return out
}

// TestHelpStyle holds the help of every visible command to what
// docs/development.md, "Writing help", says and a test can check.
func TestHelpStyle(t *testing.T) {
	rt := app.New(app.Flags{}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	root := NewRoot(rt)
	root.InitDefaultCompletionCmd()
	root.InitDefaultHelpCmd()
	cmds := visibleCommands(root)
	paths := make([]string, 0, len(cmds))
	for p := range cmds {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	switch show := os.Getenv("POLYCTL_HELP_LINT"); {
	case show == "todo":
		// The list as the tree stands, grouped by top-level command.
		var b strings.Builder
		last := ""
		for _, p := range paths {
			if len(helpViolations(cmds[p])) == 0 {
				continue
			}
			if f := strings.Fields(p); len(f) > 1 && f[1] != last {
				last = f[1]
				fmt.Fprintf(&b, "\n\t// %s\n", last)
			}
			fmt.Fprintf(&b, "\t%q: true,\n", p)
		}
		t.Logf("helpStyleTodo:\n%s", b.String())
	case show != "":
		total := 0
		for _, p := range paths {
			if show != "all" && p != show && !strings.HasPrefix(p, show+" ") {
				continue
			}
			if v := helpViolations(cmds[p]); len(v) > 0 {
				total += len(v)
				t.Logf("%s\n    %s", p, strings.Join(v, "\n    "))
			}
		}
		t.Logf("%d violations under %q", total, show)
	}

	for _, p := range paths {
		v := helpViolations(cmds[p])
		switch {
		case helpStyleTodo[p] && len(v) == 0:
			t.Errorf("%s follows the guide now: delete it from helpStyleTodo", p)
		case !helpStyleTodo[p] && len(v) > 0:
			t.Errorf("%s: the help departs from docs/development.md, \"Writing help\":\n    %s", p, strings.Join(v, "\n    "))
		}
	}
	for p := range helpStyleTodo {
		if cmds[p] == nil {
			t.Errorf("helpStyleTodo names %q, which is not a visible command", p)
		}
	}
	for p, reason := range helpLongAllowed {
		if cmds[p] == nil || reason == "" {
			t.Errorf("helpLongAllowed: %q is not a visible command, or has no reason", p)
		}
	}
}

// The "Details:" line of a command names pages and sections that exist,
// and every platform-neutral command has one (the completion scripts of
// the shells are described by the group).
func TestHelpDetailsExist(t *testing.T) {
	rt := app.New(app.Flags{}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	ref := regexp.MustCompile(`^(docs/[a-z/]+\.md|README\.md)(?:#([a-z0-9-]+))?$`)
	neutral := map[string]bool{"auth": true, "dns": true, "domain": true, "cert": true, "find": true, "sync": true, "inventory": true, "completion": true}
	for path, c := range visibleCommands(NewRoot(rt)) {
		var line string
		for _, l := range strings.Split(c.Long, "\n") {
			if strings.HasPrefix(l, "Details: ") {
				line = strings.TrimPrefix(l, "Details: ")
			}
		}
		words := strings.Fields(path)
		if line == "" {
			if len(words) > 1 && neutral[words[1]] && !(words[1] == "completion" && len(words) > 2) {
				t.Errorf("%s: the help has no Details line", path)
			}
			continue
		}
		for _, r := range strings.Split(line, ", ") {
			m := ref.FindStringSubmatch(r)
			if m == nil {
				t.Errorf("%s: Details names %q, want docs/<page>.md#<anchor>", path, r)
				continue
			}
			if doc := readDoc(t, m[1]); m[2] != "" && !hasHeading(doc, m[2]) {
				t.Errorf("%s: %s has no section #%s", path, m[1], m[2])
			}
		}
	}
}
