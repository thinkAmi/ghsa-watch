package main

import (
	"testing"
	"time"
)

func TestLocalTime(t *testing.T) {
	orig := time.Local
	time.Local = time.FixedZone("JST", 9*60*60)
	defer func() { time.Local = orig }()

	cases := []struct {
		in, time, date string
	}{
		{"2026-12-03T23:55:28Z", "2026-12-04 08:55", "2026-12-04"},
		{"", "", "-"},
		{"not-a-time", "not-a-time", "not-a-time"},
	}
	for _, c := range cases {
		if got := localTime(c.in); got != c.time {
			t.Errorf("localTime(%q) = %q, want %q", c.in, got, c.time)
		}
		if got := localDate(c.in); got != c.date {
			t.Errorf("localDate(%q) = %q, want %q", c.in, got, c.date)
		}
	}
}
