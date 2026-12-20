package worker

import "time"

// WallClock is a local time of day in Zone: Hour 0..23, Minute 0..59. A nil
// Zone is UTC.
type WallClock struct {
	Hour, Minute int
	Zone         *time.Location
}

// On returns the instant the clock reads Hour:Minute on the given date. A time
// the zone skips (clocks set forward) is the instant of the change; a time it
// repeats (clocks set back) is the first of the two.
func (w WallClock) On(year int, month time.Month, day int) time.Time {
	zone := w.Zone
	if zone == nil {
		zone = time.UTC
	}
	wanted := time.Date(year, month, day, w.Hour, w.Minute, 0, 0, time.UTC)
	t := time.Date(year, month, day, w.Hour, w.Minute, 0, 0, zone)
	_, offset := t.Zone()
	start, end := t.ZoneBounds()
	switch shown := t.Add(time.Duration(offset) * time.Second).UTC(); {
	case shown.Before(wanted):
		return end
	case shown.After(wanted):
		return start
	}
	if !start.IsZero() {
		_, before := start.Add(-time.Nanosecond).Zone()
		if earlier := t.Add(time.Duration(offset-before) * time.Second); earlier.Before(start) {
			return earlier
		}
	}
	return t
}
