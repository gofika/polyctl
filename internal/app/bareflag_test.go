package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// bareTree is root > svc > create with --out (a completion function),
// --region (an asker of svc), --subnet (asked for by create), --sg (a
// repeatable flag create asks for) and --name (none of them).
func bareTree(rt *app.Runtime, ran *map[string]string) *cobra.Command {
	root := &cobra.Command{Use: "polyctl"}
	svc := &cobra.Command{Use: "svc"}
	vals := map[string]*string{}
	create := &cobra.Command{Use: "create", RunE: func(*cobra.Command, []string) error {
		*ran = map[string]string{}
		for k, v := range vals {
			(*ran)[k] = *v
		}
		return nil
	}}
	for _, n := range []string{"out", "region", "subnet", "name"} {
		vals[n] = create.Flags().String(n, "", n)
	}
	create.Flags().StringArray("sg", nil, "sg")
	_ = create.RegisterFlagCompletionFunc("out", cobra.FixedCompletions([]string{"json\tmachine", "yaml"}, cobra.ShellCompDirectiveNoFileComp))
	rt.SetFlagAsker(svc, "region", func(context.Context, *cobra.Command) (string, error) {
		return rt.Choose(app.Choice{Title: "Region", Arg: "--region", Options: []prompt.Option{{Label: "r1", Value: "r1"}, {Label: "r2", Value: "r2"}}})
	})
	app.AskFlag(create, "subnet", "subnet_id")
	app.AskFlag(create, "sg", "")
	root.AddCommand(svc)
	svc.AddCommand(create)
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error { return rt.AskBareFlags(cmd.Context(), cmd, args) }
	return root
}

func TestBareFlags(t *testing.T) {
	rt, p := interactiveRT(t, "yaml", "r2")
	var ran map[string]string
	root := bareTree(rt, &ran)
	args := rt.BareFlags(root, []string{"svc", "create", "--out", "--region", "--subnet", "--sg", "--name", "x"})
	if got := strings.Join(args, " "); got != "svc create --name x" {
		t.Fatalf("args = %q", got)
	}
	if !rt.BareFlag("subnet") || !rt.BareFlag("sg") || rt.BareFlag("name") {
		t.Errorf("bare subnet %v, sg %v, name %v", rt.BareFlag("subnet"), rt.BareFlag("sg"), rt.BareFlag("name"))
	}
	root.SetArgs(args)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if ran["out"] != "yaml" || ran["region"] != "r2" || ran["subnet"] != "" || ran["name"] != "x" {
		t.Errorf("values = %v", ran)
	}
	if a := p.Find("Value of --out"); prompttest.Values(a.Options) != "json yaml" {
		t.Errorf("--out offered %s", prompttest.Values(a.Options))
	}

	// A flag that cannot be asked for, one with a value, and the flags
	// after "--" are left alone; so is help.
	rt, _ = interactiveRT(t)
	root = bareTree(rt, &ran)
	for _, in := range [][]string{
		{"svc", "create", "--name"},
		{"svc", "create", "--out", "json", "--region=r1"},
		{"svc", "create", "--", "--out"},
		{"svc", "create", "--out", "--help"},
	} {
		if got := rt.BareFlags(root, in); strings.Join(got, " ") != strings.Join(in, " ") {
			t.Errorf("%v became %v", in, got)
		}
	}
}

// In scripts a bare flag is the usage error of a flag without its value.
func TestBareFlagsNonInteractive(t *testing.T) {
	rt, _ := interactiveRT(t)
	rt.Flags.NonInteractive = true
	var ran map[string]string
	root := bareTree(rt, &ran)
	root.SetArgs(rt.BareFlags(root, []string{"svc", "create", "--region"}))
	err := root.ExecuteContext(context.Background())
	if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "flag needs an argument: --region") || ran != nil {
		t.Errorf("err = %v, ran %v", err, ran)
	}
}
