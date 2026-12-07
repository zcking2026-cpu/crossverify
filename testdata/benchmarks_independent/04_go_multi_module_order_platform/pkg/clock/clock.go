package clock

import "time"

// Clock abstracts wall-clock retrieval for deterministic testing.
type Clock interface {
	Now() time.Time
}

// SystemClock returns current UTC timestamps.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}
