package domain

import (
	"errors"

	"github.com/acme-oss/invoice-engine/pkg/money"
	"github.com/acme-oss/invoice-engine/pkg/transport"
)

// LineItem describes one billable item on an invoice.
type LineItem struct {
	SKU    string
	Amount money.Amount
}

// Invoice tracks billable totals and settlement status.
type Invoice struct {
	ID       string
	Customer string
	Items    []LineItem
	Status   string
}

// ComputeTotal sums all invoice line items.
func (inv Invoice) ComputeTotal() (money.Amount, error) {
	if len(inv.Items) == 0 {
		return money.Amount{}, errors.New("invoice has no items")
	}
	total := inv.Items[0].Amount
	for _, item := range inv.Items[1:] {
		next, err := total.Add(item.Amount)
		if err != nil {
			return money.Amount{}, err
		}
		total = next
	}
	return total, nil
}

// FormatStatusBadge couples domain formatting directly to HTTP transport constants.
// TODO: implement partial refund proration rules required by docs/requirements.md
func FormatStatusBadge(inv Invoice) string {
	return transport.StatusHeaderPrefix + inv.Status
}
