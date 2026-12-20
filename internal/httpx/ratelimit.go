package httpx

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Rate-limited APIs (Cloudflare about 1200 requests per 5 minutes, GoDaddy
// about 60 per minute, name.com per second and per hour, Spaceship 5 per
// domain and 5 minutes for the settings of a domain) answer HTTP 429,
// usually with a header saying when to come back. The short backoff of
// Client.Do (about 7 s in all) is far shorter than such a window, so Do
// waits for the announced delay instead. The wait happens between requests,
// outside the http.Client timeout, which would otherwise cut it short.
const (
	// RateLimitMaxWait caps a single wait on a 429 so a bogus header cannot
	// stall the process indefinitely.
	RateLimitMaxWait = 2 * time.Minute
	// rateLimitRetries is how many announced waits are honoured per call.
	rateLimitRetries = 3
	// waitNoticeMin is the shortest wait WithWaitNotice reports.
	waitNoticeMin = 5 * time.Second
)

type waitNoticeKey struct{}

// WithWaitNotice returns a context whose requests report a wait between two
// tries before it starts, so that a command that pauses for a rate limit
// says why: host is the API it waits for. Waits of a few seconds are not
// reported.
func WithWaitNotice(ctx context.Context, notice func(host string, wait time.Duration)) context.Context {
	return context.WithValue(ctx, waitNoticeKey{}, notice)
}

// noticeWait reports wait, the delay before the next request to baseURL.
func noticeWait(ctx context.Context, baseURL string, wait time.Duration) {
	notice, ok := ctx.Value(waitNoticeKey{}).(func(string, time.Duration))
	if !ok || wait < waitNoticeMin {
		return
	}
	host := baseURL
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
		host = u.Host
	}
	notice(host, wait)
}

// RetryDelay reads the delay a 429 response asks for. RateLimit-Reset
// (GoDaddy) and X-RateLimit-Reset are seconds, or the Unix time at which the
// window ends (Spaceship); Retry-After (Cloudflare, name.com, Spaceship) is
// seconds or an HTTP date. 0 means no hint. A zero value in the header is
// rounded up to one second so a retry does not hit the same window.
func RetryDelay(h http.Header, now time.Time) time.Duration {
	// A number from here on is a time (2001 and later), not a delay.
	const unixTimeMin = 1e9
	for _, name := range []string{"Retry-After", "RateLimit-Reset", "X-RateLimit-Reset"} {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		if secs, err := strconv.ParseFloat(v, 64); err == nil {
			if secs < 0 {
				continue
			}
			if secs >= unixTimeMin {
				secs -= float64(now.Unix())
			}
			if secs < 1 {
				secs = 1
			}
			return time.Duration(secs * float64(time.Second))
		}
		if at, err := http.ParseTime(v); err == nil {
			d := at.Sub(now)
			if d < time.Second {
				d = time.Second
			}
			return d
		}
	}
	return 0
}
