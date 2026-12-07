package domain

import (
	"errors"

	"example.com/orderplatform/pkg/api"
	"example.com/orderplatform/pkg/events"
	"example.com/orderplatform/pkg/inventory"
	"example.com/orderplatform/pkg/pricing"
)

// Order captures a confirmed multi-item customer order.
type Order struct {
	ID         string
	TotalCents int64
	Status     string
}

// Service coordinates pricing, stock reservation, and event publication.
type Service struct {
	calc *pricing.Calculator
	inv  *inventory.Ledger
	bus  *events.Bus
}

// NewService constructs an order domain service.
func NewService(calc *pricing.Calculator, inv *inventory.Ledger, bus *events.Bus) *Service {
	return &Service{calc: calc, inv: inv, bus: bus}
}

// PlaceOrder prices line items, reserves inventory, and publishes an OrderPlaced event.
func (s *Service) PlaceOrder(orderID string, items []pricing.LineItem) (Order, error) {
	if orderID == "" {
		return Order{}, errors.New("order id required")
	}
	quote, err := s.calc.QuoteOrder(items)
	if err != nil {
		return Order{}, err
	}
	for _, it := range items {
		if _, rerr := s.inv.Reserve(orderID, it.SKU, it.Quantity); rerr != nil {
			return Order{}, rerr
		}
	}
	s.bus.Publish(events.OrderEvent{
		Topic:   api.OrderEventsTopic,
		OrderID: orderID,
		Payload: "placed",
	})
	return Order{
		ID:         orderID,
		TotalCents: quote.TotalCents,
		Status:     "CONFIRMED",
	}, nil
}
