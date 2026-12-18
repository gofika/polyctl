package gcp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// shielded holds the Shielded VM options of an instance.
type shielded struct{ secureBoot, vtpm, integrity bool }

// shieldedOf reads the Shielded VM options of an instance: all off when it
// has none.
func shieldedOf(in *compute.Instance) shielded {
	if s := in.ShieldedInstanceConfig; s != nil {
		return shielded{s.EnableSecureBoot, s.EnableVtpm, s.EnableIntegrityMonitoring}
	}
	return shielded{}
}

// String says the options as the rows of update show them.
func (s shielded) String() string {
	return fmt.Sprintf("secure boot %t, vtpm %t, integrity monitoring %t", s.secureBoot, s.vtpm, s.integrity)
}

// diff says the options that change from s to to: "secure boot false ->
// true".
func (s shielded) diff(to shielded) string {
	var parts []string
	for _, o := range []struct {
		name     string
		from, to bool
	}{{"secure boot", s.secureBoot, to.secureBoot}, {"vtpm", s.vtpm, to.vtpm}, {"integrity monitoring", s.integrity, to.integrity}} {
		if o.from != o.to {
			parts = append(parts, fmt.Sprintf("%s %t -> %t", o.name, o.from, o.to))
		}
	}
	return strings.Join(parts, ", ")
}

// updateShielded sets the Shielded VM options of a stopped instance
// (Compute Engine refuses a running one) and waits for the operation. All
// three are sent, false included.
func (c *client) updateShielded(ctx context.Context, zone, name string, s shielded) error {
	body := &compute.ShieldedInstanceConfig{EnableSecureBoot: s.secureBoot, EnableVtpm: s.vtpm, EnableIntegrityMonitoring: s.integrity,
		ForceSendFields: []string{"EnableSecureBoot", "EnableVtpm", "EnableIntegrityMonitoring"}}
	op, err := c.compute.Instances.UpdateShieldedInstanceConfig(c.project, zone, name, body).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// learnIntegrityPolicy makes the measurements of the last boot of a
// running instance the baseline of its integrity monitoring, and waits for
// the operation.
func (c *client) learnIntegrityPolicy(ctx context.Context, zone, name string) error {
	op, err := c.compute.Instances.SetShieldedInstanceIntegrityPolicy(c.project, zone, name,
		&compute.ShieldedInstanceIntegrityPolicy{UpdateAutoLearnPolicy: true}).Context(ctx).Do()
	if err != nil {
		return computeErr(err)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// learnResource is the report row of the integrity baseline of an
// instance.
func learnResource(l *locatedInstance) string { return l.resource() + "/shielded-integrity-policy" }

// learnLater is the command that learns the integrity baseline of an
// instance by hand.
func learnLater(l *locatedInstance) string {
	return "`polyctl gcp compute instance update " + l.name() + " --learn-integrity-policy`"
}

// learnStep learns the integrity baseline of the instance of l from a
// boot. With watch, the instance was just started: the step first waits
// until its system has finished that boot (watch.wait), and when it cannot
// tell within timeout, it skips with a note instead of failing. Without,
// the baseline is learnt from the boot the instance ran last.
func learnStep(rt *app.Runtime, l *locatedInstance, watch *bootWatch, port int, timeout time.Duration) platform.Step {
	desc := "learn the integrity baseline from the last boot"
	if watch != nil {
		desc = "learn the integrity baseline once the system has booted"
	}
	return platform.Step{Resource: learnResource(l), Action: platform.Updated, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		if watch != nil {
			booted, why, err := watch.wait(ctx, rt, timeout, port)
			if err != nil {
				return platform.Change{}, err
			}
			if !booted {
				rt.Infof("note: %s; learn the integrity baseline of instance %s once it has: %s", why, l.name(), learnLater(l))
				return platform.Change{Action: platform.Skipped, Detail: why}, nil
			}
		}
		wctx, cancel, conv := deadline(ctx, timeout, learnResource(l), "learnt")
		defer cancel()
		if err := l.c.learnIntegrityPolicy(wctx, l.zone, l.name()); err != nil {
			return platform.Change{}, fmt.Errorf("%w; learn it later with %s", conv(err), learnLater(l))
		}
		return platform.Change{Detail: "learnt from the last boot"}, nil
	}}
}

// bootDoneRe matches the console of a system that has finished its boot:
// the login prompt of the serial console or systemd reaching the
// multi-user target (Linux), or the guest agent starting (Linux and
// Windows). Only output written after the start is searched, so these
// lines of the boot before do not count.
var bootDoneRe = regexp.MustCompile(`(?m)^\S+ login: |Reached target .*Multi-User System|GCE Agent Started`)

// bootTail is how much of the console mark keeps: enough to tell, after
// the start, whether the console kept the output of the system before.
const bootTail = 256

// consoleFailures is how many reads of the console in a row may fail
// before the wait gives up on it.
const consoleFailures = 3

// bootWatch tells when the system of an instance that was just started
// has finished its boot, from serial port 1 (the console) or a TCP port
// that accepts connections.
type bootWatch struct {
	l *locatedInstance
	// The console held tail up to base before the stop; known says mark
	// read them.
	base  int64
	tail  string
	known bool
}

// mark reads where the console of the running instance stands, just
// before it is stopped. After the start, the output that follows tells
// the new boot from what was there; without it (the console cannot be
// read), only what comes after the first read counts.
func (b *bootWatch) mark(ctx context.Context) {
	out, err := b.l.c.serialPortOutput(ctx, b.l.zone, b.l.name(), 1, -bootTail)
	if err != nil {
		return
	}
	b.base, b.tail, b.known = out.Next, out.Contents, true
}

// errConsole ends a boot wait whose console cannot be read.
type errConsole struct{ err error }

func (e *errConsole) Error() string { return e.err.Error() }

// wait waits until the system has finished its boot: its console shows a
// login prompt (or systemd at the multi-user target), or port (when not 0)
// accepts connections, as waitPort tries it. It returns false and the
// reason when it cannot tell within timeout, or the console cannot be read
// and there is no port to try.
func (b *bootWatch) wait(ctx context.Context, rt *app.Runtime, timeout time.Duration, port int) (bool, string, error) {
	l := b.l
	how := "its console shows a login prompt or the guest agent starting"
	if port > 0 {
		how += fmt.Sprintf(", or port %d accepts connections", port)
	}
	rt.Infof("waiting for the system of instance %s to finish its boot (%s), up to %s", l.name(), how, timeout)
	began := instanceClock.Now()
	from, next := int64(-1), int64(0)
	carry, fails := "", 0
	var consoleErr error
	reached := ""
	err := platform.WaitUntil(ctx, platform.WaitOptions{Resource: l.resource(), Want: "booted", Timeout: timeout, Interval: instancePollInterval, Clock: instanceClock},
		func(ctx context.Context) (platform.WaitState, string, error) {
			if port > 0 {
				internal, external := ips(l.inst)
				if addr := dialAny(ctx, portAddrs(port, internal, external)); addr != "" {
					reached = fmt.Sprintf("port %d of %s accepts connections", port, addr)
					return platform.WaitDone, "booted", nil
				}
			}
			if consoleErr != nil {
				return platform.KeepWaiting, "booting", nil
			}
			text, err := b.read(ctx, &from, &next)
			if err != nil {
				if ctx.Err() != nil {
					return platform.KeepWaiting, "", ctx.Err()
				}
				if fails++; fails < consoleFailures {
					return platform.KeepWaiting, "console not readable", nil
				}
				consoleErr = err
				if port == 0 {
					return platform.KeepWaiting, "", &errConsole{err}
				}
				return platform.KeepWaiting, "booting", nil
			}
			fails = 0
			carry += text
			if bootDoneRe.MatchString(consoleText(carry)) {
				reached = "its console shows it"
				return platform.WaitDone, "booted", nil
			}
			// A marker split by the read goes on in the next one: keep
			// the last line.
			if i := strings.LastIndexByte(carry, '\n'); i >= 0 {
				carry = carry[i+1:]
			}
			if len(carry) > 4096 {
				carry = carry[len(carry)-4096:]
			}
			return platform.KeepWaiting, "booting", nil
		})
	var ce *errConsole
	var te *platform.WaitTimeoutError
	switch {
	case err == nil:
		rt.Infof("the system of instance %s has booted: %s (after %s)", l.name(), reached, instanceClock.Now().Sub(began).Round(time.Second))
		return true, "", nil
	case errors.As(err, &ce):
		return false, fmt.Sprintf("the console of instance %s cannot be read (%v), so its boot cannot be followed", l.name(), ce.err), nil
	case errors.As(err, &te):
		why := fmt.Sprintf("the system of instance %s did not show the end of its boot within %s", l.name(), timeout)
		if consoleErr != nil {
			why += fmt.Sprintf(" (its console cannot be read: %v)", consoleErr)
		}
		return false, why, nil
	}
	return false, "", err
}

// read returns the console output of the new boot that came since the
// last read. The first decides where that output starts (from): after
// what the console held at the mark when it kept that, else from its
// start; without a mark, after what it holds then.
func (b *bootWatch) read(ctx context.Context, from, next *int64) (string, error) {
	l := b.l
	get := func(start int64) (*compute.SerialPortOutput, error) {
		return l.c.serialPortOutput(ctx, l.zone, l.name(), 1, start)
	}
	if *from >= 0 {
		out, err := get(*next)
		if err != nil {
			return "", err
		}
		*next = out.Next
		return out.Contents, nil
	}
	if !b.known {
		out, err := get(-1)
		if err != nil {
			return "", err
		}
		*from, *next = out.Next, out.Next
		return "", nil
	}
	at := b.base - int64(len(b.tail))
	out, err := get(at)
	if err != nil {
		return "", err
	}
	if out.Start == at && strings.HasPrefix(out.Contents, b.tail) {
		*from, *next = b.base, out.Next
		return out.Contents[len(b.tail):], nil
	}
	// The console started over with the boot: all of it is new.
	if out, err = get(0); err != nil {
		return "", err
	}
	*from, *next = out.Start, out.Next
	return out.Contents, nil
}
