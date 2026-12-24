package gcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/shellquote"
	"github.com/gofika/polyctl/internal/sshremote"
)

// sshOptions are the flags of instance ssh.
type sshOptions struct {
	zone, user, identity string
	iap, acceptNew       bool
	forget               bool
	port                 int
	sshFlags             []string
}

// runSSH runs the system's ssh with args on the terminal of the run, env
// added to its environment, and returns its exit status; tests replace it.
var runSSH = func(ctx context.Context, rt *app.Runtime, args, env []string) (int, error) {
	path, err := lookPath("ssh")
	if err != nil {
		return 0, errors.New("ssh is not installed (not found on PATH): install the OpenSSH client")
	}
	c := exec.Command(path, args...)
	c.Stdin, c.Stdout, c.Stderr = rt.Stdin, rt.Stdout, rt.Stderr
	if env != nil {
		c.Env = append(os.Environ(), env...)
	}
	err = c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func computeSSHCmd(rt *app.Runtime) *cobra.Command {
	o := &sshOptions{}
	cmd := &cobra.Command{
		Use: "ssh <name|id> [flags] [-- <command>...]",
		// The flags go before --: what follows it is the command.
		DisableFlagsInUseLine: true,
		Short:                 "Log in to an instance with ssh, directly or through IAP",
		Long: help(docSSH,
			`Run ssh to an instance: to its external IP, or with --iap through the
TCP forwarding of IAP, which needs no external IP, only a firewall rule
that lets IAP (35.235.240.0/20) reach the port. A command after -- runs
on the instance instead of a shell.`,
			instanceArgHelp,
			`The user is --user, else the user of the instance's SSH keys (and the
project's) that a local ~/.ssh/*.pub matches, else the only user of the
keys.`,
			`ssh keeps the host key in ~/.ssh/known_hosts as compute.<id>, whatever
the address. A new system has new keys: --forget-host-key first removes
the old ones of the instance.`,
			`On a terminal:
  ssh asks about a host key it does not know; several users are a list.`,
			`In scripts:
  --accept-new-host-key trusts a host key ssh does not know yet, and
  several users are exit code 5. A command that fails is exit code 1.`),
		Example: `  polyctl gcp compute instance ssh app-prod --iap

  # run a command on the instance
  polyctl gcp compute instance ssh app-prod --iap -- systemctl status danted

  # forward a local port with an ssh option
  polyctl gcp compute instance ssh web-1 --iap --ssh-flag=-L8080:localhost:80

  # after a new system: forget the old host key, trust the new one
  polyctl gcp compute instance ssh app-prod --iap --forget-host-key \
    --accept-new-host-key`,
		Args: sshArgs(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInstanceSSH(cmd, rt, o, args)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.iap, "iap", false, "connect through the TCP forwarding of IAP instead of the external IP")
	f.StringVar(&o.user, "user", "", "user to log in as (default: the user of the instance's SSH keys)")
	f.StringVar(&o.identity, "identity-file", "", "private key file to log in with (ssh -i)")
	_ = cmd.MarkFlagFilename("identity-file")
	f.IntVar(&o.port, "port", 22, "SSH port of the instance")
	f.BoolVar(&o.acceptNew, "accept-new-host-key", false, "trust the host key of an instance that is not in ~/.ssh/known_hosts yet")
	f.BoolVar(&o.forget, "forget-host-key", false, "first remove the host keys known_hosts holds for the instance (compute.<id>, its IPs)")
	f.StringArrayVar(&o.sshFlags, "ssh-flag", nil, "option for ssh, such as --ssh-flag=-L8080:localhost:80 (repeatable)")
	f.StringVar(&o.zone, "zone", "", instanceZoneFlag)
	return cmd
}

// sshArgs takes the instance, and after -- the command to run on it.
func sshArgs(rt *app.Runtime) cobra.PositionalArgs {
	inner := app.ArgsOrInteractive(rt, 1, nil)
	return func(cmd *cobra.Command, args []string) error {
		if n := cmd.ArgsLenAtDash(); n >= 0 {
			args = args[:n]
		}
		if len(args) > 1 {
			return app.UsageErrf("unexpected argument %q: put the command to run on the instance after --", args[1])
		}
		return inner(cmd, args)
	}
}

func runInstanceSSH(cmd *cobra.Command, rt *app.Runtime, o *sshOptions, args []string) error {
	ctx := cmd.Context()
	var remote []string
	if n := cmd.ArgsLenAtDash(); n >= 0 {
		args, remote = args[:n], args[n:]
	}
	if o.port < 1 || o.port > 65535 {
		return app.UsageErrf("--port must be a TCP port (1-65535), got %d", o.port)
	}
	if o.identity != "" {
		o.identity = platform.ExpandHome(o.identity)
		if _, err := os.Stat(o.identity); err != nil {
			return app.UsageErrf("--identity-file: %v", err)
		}
	}
	if o.user != "" {
		if err := sshremote.CheckUser(o.user, "--user"); err != nil {
			return err
		}
	}
	l, err := metadataInstance(ctx, rt, args, o.zone)
	if err != nil {
		return err
	}
	if l.inst.Status != statusRunning {
		return fmt.Errorf("instance %s is %s: start it first (`polyctl gcp compute instance start %s`)", l.label(), l.inst.Status, l.name())
	}
	user := o.user
	if user == "" {
		if user, err = loginUser(ctx, rt, l, o.identity); err != nil {
			return err
		}
	}
	id := strconv.FormatUint(l.inst.Id, 10)
	port := strconv.Itoa(o.port)
	opts := []string{"-o", "HostKeyAlias=compute." + id}
	host, how := "", ""
	var env []string
	status := ""
	if o.iap {
		// ssh reaches the instance through iap-stdio, which opens the
		// tunnel (iapstdio.go); the host is only a name for ssh.
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("cannot find the polyctl program for the ProxyCommand of ssh: %w", err)
		}
		dir, err := rt.ConfigDir()
		if err != nil {
			return err
		}
		host = "compute." + id
		how = fmt.Sprintf(" through IAP (tunnel to %s%s)", iapTarget{Instance: l.name(), Port: o.port}, rt.Via(l.target()))
		proxy := proxyCommand(runtime.GOOS, []string{exe, "gcp", "compute", "instance", "iap-stdio", l.name(),
			"--zone", l.zone, "--port", port, "--project", l.c.project, "--profile", l.profile})
		opts = append(opts, "-o", "ProxyCommand="+proxy)
		if !rt.DryRun() {
			tmp, err := os.MkdirTemp("", "polyctl-iap-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			status = filepath.Join(tmp, "status")
			// iap-stdio reads the same configuration and asks nothing: its
			// stdin is the connection.
			env = []string{envIAPStatus + "=" + status, config.EnvConfigDir + "=" + dir, app.EnvNonInteractive + "=1"}
		}
	} else {
		if _, host = ips(l.inst); host == "" {
			return fmt.Errorf("instance %s has no external IP: pass --iap to connect through IAP", l.label())
		}
		how = fmt.Sprintf(" (%s)%s", host, rt.Via(l.target()))
	}
	if o.acceptNew {
		opts = append(opts, "-o", "StrictHostKeyChecking=accept-new")
	}
	if o.identity != "" {
		opts = append(opts, "-i", o.identity)
	}
	// After --, ssh takes the destination and the command as they are:
	// without it, ssh reads options after the destination too, so a
	// command word that starts with - would be one.
	line := append(append(append(opts, o.sshFlags...), "-p", port, "--", user+"@"+host), remote...)
	if o.forget {
		if err := forgetHostKeys(ctx, rt, l, o.sshFlags); err != nil {
			return err
		}
	}
	if rt.DryRun() {
		rt.Infof("would run: ssh %s", shellquote.Join(line...))
		return nil
	}
	rt.Infof("ssh %s@%s%s", user, l.name(), how)
	code, err := runSSH(ctx, rt, line, env)
	var terr error
	if status != "" {
		terr = readIAPStatus(status)
	}
	return sshResult(ctx, code, err, terr)
}

// sshResult is the error of an ssh run: ssh that could not run, then none
// when ssh succeeded, then the error of the tunnel (which explains why ssh
// failed), then the exit status of ssh.
func sshResult(ctx context.Context, code int, err, terr error) error {
	switch {
	case err != nil:
		return err
	case code == 0:
		return nil
	case terr != nil:
		return terr
	case ctx.Err() != nil:
		return ctx.Err()
	case code == 255:
		return errors.New("ssh failed (exit status 255): its message is above")
	}
	return fmt.Errorf("ssh exited with status %d", code)
}

// loginCandidate is a user of the SSH keys an instance accepts.
type loginCandidate struct {
	user string
	// keys counts the keys of the user, local those a local public key
	// matches.
	keys, local int
	where       string
}

// loginUser is the user ssh logs in as when --user is not given: the user
// of the SSH keys the instance accepts (its own, and the project's unless
// they are blocked; expired ones left out) that a local public key matches
// (the .pub of --identity-file, else ~/.ssh/*.pub), else the only user of
// those keys. Several are a list on a terminal and exit code 5 in scripts.
// OS Login names the user after the account, and an instance without keys
// has no user to tell: both need --user.
func loginUser(ctx context.Context, rt *app.Runtime, l *locatedInstance, identity string) (string, error) {
	md := l.inst.Metadata
	pmd, err := l.c.projectMetadata(ctx)
	if err != nil {
		if !errors.Is(err, platform.ErrForbidden) {
			return "", err
		}
		rt.Infof("warning: cannot read the project metadata (%v): only the SSH keys of the instance are considered", err)
		pmd = nil
	}
	if on, _ := effectiveBool(md, pmd, osLoginItem); on {
		return "", app.UsageErrf("instance %s uses OS Login (enable-oslogin=TRUE), which names the user after the account: pass --user <name> (`gcloud compute os-login describe-profile` shows it)", l.name())
	}
	local := localPublicKeys(identity)
	var users []*loginCandidate
	add := func(md *compute.Metadata, where string) {
		for _, k := range metadataLines(md) {
			// A user that is no user name could pass for an option of
			// ssh: metadata is not trusted that far.
			if k.Expired || sshremote.CheckUser(k.User, "user") != nil {
				continue
			}
			i := slices.IndexFunc(users, func(u *loginCandidate) bool { return u.user == k.User })
			if i < 0 {
				users = append(users, &loginCandidate{user: k.User, where: where})
				i = len(users) - 1
			}
			u := users[i]
			u.keys++
			if slices.ContainsFunc(local, func(pk *platform.PublicKey) bool { return pk.Equal(k.Key) }) {
				u.local++
			}
		}
	}
	add(md, "instance metadata")
	if blocked, _ := effectiveBool(md, pmd, blockProjectKeys); !blocked {
		add(pmd, "project metadata")
	}
	if len(users) == 0 {
		return "", app.UsageErrf("instance %s has no SSH keys in its metadata or the project's: add one with `polyctl gcp compute instance ssh-key add %s --ssh-key-file <path>`, or pass --user", l.name(), l.name())
	}
	matched := slices.DeleteFunc(slices.Clone(users), func(u *loginCandidate) bool { return u.local == 0 })
	if len(matched) == 0 {
		matched = users
	}
	if len(matched) == 1 {
		return matched[0].user, nil
	}
	var opts []prompt.Option
	var names []string
	for _, u := range matched {
		note := fmt.Sprintf("%s in %s", output.Count(u.keys, "key", "keys"), u.where)
		if u.local > 0 {
			note += ", a local key matches"
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(u.user, note), Value: u.user})
		names = append(names, u.user)
	}
	return rt.Choose(app.Choice{Title: "User to log in as", Options: opts, Arg: "--user", Missing: func() error {
		return fmt.Errorf("%w: instance %s accepts the SSH keys of several users (%s): pass --user", platform.ErrAmbiguous, l.name(), strings.Join(names, ", "))
	}})
}

// localPublicKeys are the public keys to match: the .pub next to the
// identity file when it holds one, else those of ~/.ssh/*.pub.
func localPublicKeys(identity string) []*platform.PublicKey {
	if identity != "" {
		if pk, err := platform.LoadPublicKeyFile(identity + ".pub"); err == nil {
			return []*platform.PublicKey{pk}
		}
	}
	var out []*platform.PublicKey
	for _, p := range platform.PublicKeyFiles() {
		if pk, err := platform.LoadPublicKeyFile(p); err == nil {
			out = append(out, pk)
		}
	}
	return out
}
