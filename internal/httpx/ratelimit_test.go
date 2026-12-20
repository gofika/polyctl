package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryDelay(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := http.Header{}
	if d := RetryDelay(h, now); d != 0 {
		t.Errorf("no header: %s", d)
	}
	h.Set("RateLimit-Reset", "7")
	if d := RetryDelay(h, now); d != 7*time.Second {
		t.Errorf("RateLimit-Reset: %s", d)
	}
	h.Set("RateLimit-Reset", "0")
	if d := RetryDelay(h, now); d != time.Second {
		t.Errorf("zero rounds up: %s", d)
	}
	h = http.Header{}
	h.Set("Retry-After", now.Add(90*time.Second).UTC().Format(http.TimeFormat))
	if d := RetryDelay(h, now); d != 90*time.Second {
		t.Errorf("Retry-After date: %s", d)
	}
	h.Set("Retry-After", "garbage")
	h.Set("RateLimit-Reset", "3")
	if d := RetryDelay(h, now); d != 3*time.Second {
		t.Errorf("fallback to RateLimit-Reset: %s", d)
	}
	// Spaceship's X-RateLimit-Reset is the Unix time of the end of the window.
	h = http.Header{}
	h.Set("X-RateLimit-Reset", strconv.FormatInt(now.Add(40*time.Second).Unix(), 10))
	if d := RetryDelay(h, now); d != 40*time.Second {
		t.Errorf("X-RateLimit-Reset as a time: %s", d)
	}
	h.Set("X-RateLimit-Reset", strconv.FormatInt(now.Add(-time.Minute).Unix(), 10))
	if d := RetryDelay(h, now); d != time.Second {
		t.Errorf("X-RateLimit-Reset in the past: %s", d)
	}
}

// A long wait is reported before it starts, with the host it waits for; a
// short one is not.
func TestWaitNotice(t *testing.T) {
	type wait struct {
		host string
		d    time.Duration
	}
	var got []wait
	ctx := WithWaitNotice(context.Background(), func(host string, d time.Duration) { got = append(got, wait{host, d}) })
	noticeWait(ctx, "https://api.example.com/v1", waitNoticeMin-time.Second)
	noticeWait(ctx, "https://api.example.com/v1", 90*time.Second)
	if len(got) != 1 || got[0] != (wait{"api.example.com", 90 * time.Second}) {
		t.Errorf("notices = %v", got)
	}
	noticeWait(context.Background(), "https://api.example.com", time.Minute) // no function: nothing to tell

	// Do tells it before the wait, which the cancelled context then ends.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	got = nil
	ctx, cancel := context.WithCancel(context.Background())
	ctx = WithWaitNotice(ctx, func(host string, d time.Duration) {
		got = append(got, wait{host, d})
		cancel()
	})
	if err := New(srv.URL, nil).Get(ctx, "/x", nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Get = %v, want the cancelled wait", err)
	}
	if len(got) != 1 || got[0].host != strings.TrimPrefix(srv.URL, "http://") || got[0].d != RateLimitMaxWait {
		t.Errorf("notices = %v, want one of %s", got, RateLimitMaxWait)
	}
}

// NoWait hands a 429 back at once, with its headers.
func TestNoWait(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := New(srv.URL, nil)
	c.NoWait = true
	var he *Error
	if err := c.Get(context.Background(), "/x", nil, nil); !errors.As(err, &he) || he.Status != http.StatusTooManyRequests || he.Header.Get("Retry-After") != "300" {
		t.Errorf("Get = %v, want the 429", err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d requests, want 1", hits.Load())
	}
}

// Every Client (Cloudflare, name.com, GoDaddy, Spaceship) waits for the Retry-After of
// a 429 instead of giving up after its short generic backoff.
func TestClientHonoursRetryAfter(t *testing.T) {
	var hits atomic.Int32
	var long atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if long.Load() {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := New(srv.URL, nil)
	c.MaxRetries = 0 // the retry must come from the transport
	var out struct {
		OK bool `json:"ok"`
	}
	start := time.Now()
	if err := c.Do(context.Background(), http.MethodPost, "/x", nil, map[string]string{"a": "b"}, &out); err != nil || !out.OK {
		t.Fatalf("Do = %v, %+v", err, out)
	}
	if hits.Load() != 2 {
		t.Errorf("%d attempts, want 2", hits.Load())
	}
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Errorf("did not wait for Retry-After (took %s)", el)
	}

	// A cancelled context ends the wait.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	long.Store(true)
	start = time.Now()
	if err := c.Do(ctx, http.MethodGet, "/x", nil, nil, nil); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("cancelled wait = %v after %s", err, time.Since(start))
	}
}

// The wait for Retry-After is not part of one request: the client's
// per-request timeout must not cut a wait that is longer than it.
func TestRetryAfterWaitOutlastsRequestTimeout(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := New(srv.URL, nil)
	c.HTTP.Timeout = 300 * time.Millisecond
	c.MaxRetries = 0
	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.Do(context.Background(), http.MethodDelete, "/x", nil, nil, &out); err != nil || !out.OK {
		t.Fatalf("Do = %v, %+v; want success after waiting out Retry-After", err, out)
	}
	if hits.Load() != 2 {
		t.Errorf("%d attempts, want 2", hits.Load())
	}
}

// Announced waits are capped per call, so a server that keeps answering
// 429 does not hold the command forever.
func TestRetryAfterWaitsAreCapped(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := New(srv.URL, nil)
	c.MaxRetries = 0
	if err := c.Do(context.Background(), http.MethodGet, "/x", nil, nil, nil); err == nil {
		t.Fatal("Do succeeded against a server that only answers 429")
	}
	if got := hits.Load(); got != 1+rateLimitRetries {
		t.Errorf("%d attempts, want %d", got, 1+rateLimitRetries)
	}
}
