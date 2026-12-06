package money

import (
	"errors"
	"fmt"
	"strings"
)

// Amount represents an exact integer minor-unit monetary amount with ISO currency code.
type Amount struct {
	MinorUnits int64
	Currency   string
}

// New constructs a validated Amount, rejecting empty currency codes and negative amounts.
func New(minorUnits int64, currency string) (Amount, error) {
	code := strings.ToUpper(strings.TrimSpace(currency))
	if len(code) != 3 {
		return Amount{}, errors.New("currency must be a 3-letter ISO code")
	}
	if minorUnits < 0 {
		return Amount{}, errors.New("amount must be non-negative")
	}
	return Amount{MinorUnits: minorUnits, Currency: code}, nil
}

// Add sums two amounts of the same currency.
func (a Amount) Add(other Amount) (Amount, error) {
	if a.Currency != other.Currency {
		return Amount{}, fmt.Errorf("currency mismatch: %s vs %s", a.Currency, other.Currency)
	}
	return Amount{MinorUnits: a.MinorUnits + other.MinorUnits, Currency: a.Currency}, nil
}
