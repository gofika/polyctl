package app

import (
	"testing"
	"time"
)

func TestExpiry(t *testing.T) {
	now := time.Date(2029, 12, 18, 3, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2030-01-02T03:04:05Z":     "2030-01-02 03:04 UTC (in 15 days)",
		"2030-01-02T03:04:05.000Z": "2030-01-02 03:04 UTC (in 15 days)",
		"2029-12-19T04:00:00Z":     "2029-12-19 04:00 UTC (in 1 day)",
		"2029-12-18T04:00:00Z":     "2029-12-18 04:00 UTC (in less than a day)",
		"2029-12-17T04:00:00Z":     "2029-12-17 04:00 UTC (expired)",
		"2030-01-02 03:04:05":      "2030-01-02 03:04:05 (in 15 days)",
		"2030-01-02":               "2030-01-02",
		"":                         "",
	} {
		if got := expiry(in, now); got != want {
			t.Errorf("expiry(%q) = %q, want %q", in, got, want)
		}
	}
}
