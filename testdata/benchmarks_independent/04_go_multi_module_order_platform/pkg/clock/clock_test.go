package clock

import "testing"

func TestSystemClockNowUTC(t *testing.T) {
	now := SystemClock{}.Now()
	if now.IsZero() {
		t.Fatalf("expected non-zero time")
	}
	if now.Location().String() != "UTC" {
		t.Fatalf("expected UTC location, got %s", now.Location())
	}
}
