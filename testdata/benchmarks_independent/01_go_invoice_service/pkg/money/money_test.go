package money

import "testing"

func TestAmountAdd(t *testing.T) {
	a, err := New(1250, "usd")
	if err != nil {
		t.Fatalf("New(a): %v", err)
	}
	b, err := New(750, "USD")
	if err != nil {
		t.Fatalf("New(b): %v", err)
	}
	sum, err := a.Add(b)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if sum.MinorUnits != 2000 || sum.Currency != "USD" {
		t.Fatalf("unexpected sum: %+v", sum)
	}
}
