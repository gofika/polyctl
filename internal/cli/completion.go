package cli

import "github.com/spf13/cobra"

// completionHelp is the help of one `polyctl completion <shell>` command.
type completionHelp struct{ short, long, example string }

// completionHelps is the help of the completion commands, by shell. It
// follows docs/development.md, "Writing help": what to type is in Example.
var completionHelps = map[string]completionHelp{
	"bash": {
		short: "Print the completion script for bash",
		long: `Print the completion script for bash. It needs the bash-completion
package, which your package manager installs.

Load the script in the current shell, or write it to a file to have it
in every new shell, as the examples show.`,
		example: `  # the current shell only
  source <(polyctl completion bash)

  # every new shell, on Linux
  polyctl completion bash > /etc/bash_completion.d/polyctl

  # every new shell, on macOS with Homebrew
  polyctl completion bash > $(brew --prefix)/etc/bash_completion.d/polyctl`,
	},
	"zsh": {
		short: "Print the completion script for zsh",
		long: `Print the completion script for zsh. Completion must be on in your
shell: when it is not, add "autoload -U compinit; compinit" to ~/.zshrc.

Load the script in the current shell, or write it to a directory of
$fpath to have it in every new shell, as the examples show.`,
		example: `  # the current shell only
  source <(polyctl completion zsh)

  # every new shell, on Linux
  polyctl completion zsh > "${fpath[1]}/_polyctl"

  # every new shell, on macOS with Homebrew
  polyctl completion zsh > $(brew --prefix)/share/zsh/site-functions/_polyctl`,
	},
	"fish": {
		short: "Print the completion script for fish",
		long: `Print the completion script for fish. Load it in the current shell, or
write it to the completions directory of fish to have it in every new
shell, as the examples show.`,
		example: `  # the current shell only
  polyctl completion fish | source

  # every new shell
  polyctl completion fish > ~/.config/fish/completions/polyctl.fish`,
	},
	"powershell": {
		short: "Print the completion script for PowerShell",
		long: `Print the completion script for PowerShell. The example loads it in
the current session; to have it in every new session, add that line to
your PowerShell profile ($PROFILE).`,
		example: `  polyctl completion powershell | Out-String | Invoke-Expression`,
	},
}

// newCompletionCmd is `polyctl completion`, in place of the command cobra
// adds by itself: the scripts are cobra's, the help is ours.
func newCompletionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Print the script that makes your shell complete polyctl",
		Long: `Print the script that makes your shell complete polyctl when you press
Tab: its commands and flags, and your profiles, platforms and domains.

Homebrew installs the scripts for you, and the release archives hold
them under completions/. Otherwise load the script of your shell as the
help of its subcommand shows.

Details: README.md#shell-completion`,
		GroupID: "core",
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		h := completionHelps[shell]
		var noDesc bool
		sub := &cobra.Command{
			Use:               shell,
			Short:             h.short,
			Long:              h.long,
			Example:           h.example,
			Args:              cobra.NoArgs,
			ValidArgsFunction: cobra.NoFileCompletions,
			RunE: func(c *cobra.Command, _ []string) error {
				root, out := c.Root(), c.OutOrStdout()
				switch c.Name() {
				case "bash":
					return root.GenBashCompletionV2(out, !noDesc)
				case "zsh":
					if noDesc {
						return root.GenZshCompletionNoDesc(out)
					}
					return root.GenZshCompletion(out)
				case "fish":
					return root.GenFishCompletion(out, !noDesc)
				}
				if noDesc {
					return root.GenPowerShellCompletion(out)
				}
				return root.GenPowerShellCompletionWithDesc(out)
			},
		}
		sub.Flags().BoolVar(&noDesc, "no-descriptions", false, "leave the descriptions of the candidates out")
		cmd.AddCommand(sub)
	}
	return cmd
}
