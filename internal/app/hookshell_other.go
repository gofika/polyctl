//go:build !windows

package app

import (
	"context"
	"os/exec"

	"github.com/gofika/polyctl/internal/shellquote"
)

// shellCommand runs command with /bin/sh -c.
func shellCommand(ctx context.Context, command string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", command)
}

// HookArg is s as one argument of a hook command, for the shell hooks run
// in (/bin/sh here): tests write the path of a file into a hook with it.
func HookArg(s string) string { return shellquote.Quote(s) }
