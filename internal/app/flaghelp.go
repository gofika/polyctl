package app

import (
	"strings"

	"github.com/spf13/pflag"
)

// flagValueAnnotation holds the word the help shows for the value of a
// flag ("--set key=value"), see FlagValue.
const flagValueAnnotation = "polyctl.flag-value"

// FlagValue names the value of the flag name of fs in the help: "--tag
// key=value" instead of a word for its type (flagValueName).
func FlagValue(fs *pflag.FlagSet, name, value string) {
	if err := fs.SetAnnotation(name, flagValueAnnotation, []string{value}); err != nil {
		panic("FlagValue: " + err.Error())
	}
}

// flagValueName is the word that stands for the value of f in the help: the
// one FlagValue gave it, or one for its type. An operator does not read Go
// type names, so a flag given several times is a "value", a
// comma-separated one a "list", and every integer an "int".
func flagValueName(f *pflag.Flag) string {
	if v := f.Annotations[flagValueAnnotation]; len(v) == 1 {
		return v[0]
	}
	switch t := f.Value.Type(); {
	case t == "stringArray":
		return "value"
	case strings.HasSuffix(t, "Slice"):
		return "list"
	case strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint"):
		return "int"
	case strings.HasPrefix(t, "float"):
		return "number"
	default:
		return t
	}
}

// shownValue stands in for the value of a flag while the help is printed:
// its type is the word to show.
type shownValue struct {
	pflag.Value
	name string
}

func (s shownValue) Type() string { return s.name }

// FlagUsages is the list of the flags of a help text, as pflag prints it,
// with two differences: the value of a flag is named by flagValueName, and
// the default is not printed a second time behind a description that
// states it ("(default: defaults.aws.region, else us-east-1)").
func FlagUsages(fs *pflag.FlagSet) string {
	shown := pflag.NewFlagSet("help", pflag.ContinueOnError)
	fs.VisitAll(func(f *pflag.Flag) {
		c := *f
		if strings.Contains(c.Usage, "(default") {
			c.DefValue = zeroDefault(f)
		}
		switch f.Value.Type() {
		case "bool", "boolfunc", "count":
			// Shown without a value.
		default:
			if isZeroDefault(f) {
				c.DefValue = ""
			}
			c.Value = shownValue{f.Value, flagValueName(f)}
		}
		shown.AddFlag(&c)
	})
	return shown.FlagUsages()
}

// isZeroDefault reports whether the default of f is the zero value of its
// type, which the help does not print.
func isZeroDefault(f *pflag.Flag) bool {
	switch f.DefValue {
	case "", "0", "0s", "[]", "false", "<nil>":
		return true
	}
	return false
}

// zeroDefault is a default of f that the help does not print.
func zeroDefault(f *pflag.Flag) string {
	switch t := f.Value.Type(); {
	case t == "bool":
		return "false"
	case t == "duration":
		return "0s"
	case t == "stringArray" || strings.HasSuffix(t, "Slice"):
		return "[]"
	case strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint") || strings.HasPrefix(t, "float") || t == "count":
		return "0"
	}
	return ""
}
