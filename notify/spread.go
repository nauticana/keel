package notify

import "time"

// Spread staggers a bulk enqueue: Per recipients become available at once,
// each following group Every later. The zero value makes all available now.
type Spread struct {
	Per   int
	Every time.Duration
}

func (s Spread) valid() bool {
	return s.Per >= 0 && s.Every >= 0 && (s.Per == 0) == (s.Every == 0)
}

// delay is the seconds recipient i (from 0) waits.
func (s Spread) delay(i int) float64 {
	if s.Per == 0 {
		return 0
	}
	return (time.Duration(i/s.Per) * s.Every).Seconds()
}
