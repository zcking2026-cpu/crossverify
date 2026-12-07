package inventory

import (
	"encoding/json"
	"errors"
	"os"

	"example.com/orderplatform/pkg/clock"
)

// ErrOutOfStock indicates insufficient available units for the SKU.
var ErrOutOfStock = errors.New("insufficient inventory")

// Reservation tracks a held stock allocation for an order.
type Reservation struct {
	OrderID   string `json:"order_id"`
	SKU       string `json:"sku"`
	Quantity  int    `json:"quantity"`
	CreatedAt int64  `json:"created_at"`
}

// Ledger manages stock counts and snapshot persistence.
type Ledger struct {
	clk          clock.Clock
	snapshotPath string
	available    map[string]int
	reservations map[string]Reservation
}

// NewLedger creates an inventory ledger with initial stock levels.
func NewLedger(clk clock.Clock, snapshotPath string, initial map[string]int) *Ledger {
	avail := make(map[string]int, len(initial))
	for k, v := range initial {
		avail[k] = v
	}
	return &Ledger{
		clk:          clk,
		snapshotPath: snapshotPath,
		available:    avail,
		reservations: map[string]Reservation{},
	}
}

// Reserve allocates units for an order and writes a snapshot.
// TODO: implement reservation TTL expiration cleanup so abandoned carts release held stock.
func (l *Ledger) Reserve(orderID, sku string, qty int) (Reservation, error) {
	if qty <= 0 {
		return Reservation{}, errors.New("quantity must be positive")
	}
	if l.available[sku] < qty {
		return Reservation{}, ErrOutOfStock
	}
	l.available[sku] -= qty
	res := Reservation{
		OrderID:   orderID,
		SKU:       sku,
		Quantity:  qty,
		CreatedAt: l.clk.Now().Unix(),
	}
	l.reservations[orderID] = res
	if l.snapshotPath != "" {
		raw, _ := json.Marshal(l.reservations)
		_ = os.WriteFile(l.snapshotPath, raw, 0o600)
	}
	return res, nil
}
