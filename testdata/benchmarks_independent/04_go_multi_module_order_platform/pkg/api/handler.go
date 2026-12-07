package api

import (
	"encoding/json"
	"io"
	"net/http"

	"example.com/orderplatform/pkg/pricing"
)

// OrderEventsTopic identifies the default webhook topic for placed orders.
const OrderEventsTopic = "orders.placed"

// OrderPlacer decouples HTTP handlers from concrete order service wiring.
type OrderPlacer interface {
	Place(orderID string, items []pricing.LineItem) (int64, error)
}

// Handler serves order creation requests over HTTP.
type Handler struct {
	placer OrderPlacer
}

// NewHandler builds an HTTP order handler.
func NewHandler(placer OrderPlacer) *Handler {
	return &Handler{placer: placer}
}

type createOrderRequest struct {
	OrderID string             `json:"order_id"`
	Items   []pricing.LineItem `json:"items"`
}

// ServeCreateOrder decodes JSON payloads and submits an order.
func (h *Handler) ServeCreateOrder(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var req createOrderRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	total, err := h.placer.Place(req.OrderID, req.Items)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"order_id": req.OrderID, "total_cents": total})
}
