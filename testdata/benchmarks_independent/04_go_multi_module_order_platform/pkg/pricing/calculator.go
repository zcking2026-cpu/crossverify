package pricing

import (
	"errors"

	"example.com/orderplatform/pkg/catalog"
)

// LineItem specifies a SKU and ordered quantity.
type LineItem struct {
	SKU      string
	Quantity int
}

// Quote breaks down subtotal and total price in cents.
type Quote struct {
	SubtotalCents int64
	TaxCents      int64
	TotalCents    int64
}

// Calculator computes deterministic order totals from a catalog.
type Calculator struct {
	cat     *catalog.Catalog
	taxBps  int64
}

// NewCalculator creates a pricing calculator with tax rate in basis points.
func NewCalculator(cat *catalog.Catalog, taxBps int64) *Calculator {
	return &Calculator{cat: cat, taxBps: taxBps}
}

// QuoteOrder sums all line items and applies sales tax.
func (c *Calculator) QuoteOrder(items []LineItem) (Quote, error) {
	if len(items) == 0 {
		return Quote{}, errors.New("order must include at least one item")
	}
	var subtotal int64
	for _, it := range items {
		if it.Quantity <= 0 {
			return Quote{}, errors.New("line item quantity must be positive")
		}
		prod, err := c.cat.Lookup(it.SKU)
		if err != nil {
			return Quote{}, err
		}
		subtotal += prod.UnitPriceCents * int64(it.Quantity)
	}
	tax := (subtotal * c.taxBps) / 10000
	return Quote{
		SubtotalCents: subtotal,
		TaxCents:      tax,
		TotalCents:    subtotal + tax,
	}, nil
}
