package worker

import (
	"testing"
	"time"
)

func TestWallClockOn(t *testing.T) {
	toronto := mustZone(t, "America/Toronto")
	utc := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		name         string
		clock        WallClock
		year, m, day int
		want         time.Time
	}{
		{"ordinary", WallClock{9, 30, toronto}, 2026, 7, 1, utc("2026-07-01 13:30")},
		{"skipped is the change", WallClock{2, 30, toronto}, 2026, 3, 8, utc("2026-03-08 07:00")},
		{"repeated is the first", WallClock{1, 30, toronto}, 2026, 11, 1, utc("2026-11-01 05:30")},
		{"after the repeat", WallClock{2, 0, toronto}, 2026, 11, 1, utc("2026-11-01 07:00")},
		{"day overflow", WallClock{0, 0, toronto}, 2026, 1, 32, utc("2026-02-01 05:00")},
		{"nil zone is UTC", WallClock{Hour: 6}, 2026, 1, 1, utc("2026-01-01 06:00")},
	} {
		if got := tc.clock.On(tc.year, time.Month(tc.m), tc.day); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got.UTC(), tc.want)
		}
	}
}
