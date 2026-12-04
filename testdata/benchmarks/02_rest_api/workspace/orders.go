package restapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type OrderRequest struct {
	CustomerID  string `json:"customer_id"`
	SKU         string `json:"sku"`
	Quantity    int    `json:"quantity"`
	AmountCents int64  `json:"amount_cents"`
}

type Order struct {
	ID          string `json:"id"`
	CustomerID  string `json:"customer_id"`
	SKU         string `json:"sku"`
	Quantity    int    `json:"quantity"`
	AmountCents int64  `json:"amount_cents"`
}

type idemEntry struct {
	order      Order
	lastAccess time.Time
}

type OrderService struct {
	// Intentional Mutex (not RWMutex): every lookup mutates lastAccess LRU timestamp.
	mu         sync.Mutex
	idemOrders map[string]idemEntry
	orders     []Order
	maxReqs    int
	reqCount   int
}

func NewOrderService(maxReqs int) *OrderService {
	if maxReqs <= 0 {
		maxReqs = 100
	}
	return &OrderService{
		idemOrders: map[string]idemEntry{},
		maxReqs:    maxReqs,
	}
}

func (s *OrderService) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/orders", s.handleOrders)
	return mux
}

func (s *OrderService) checkLimit() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqCount++
	return s.reqCount <= s.maxReqs
}

func (s *OrderService) handleOrders(w http.ResponseWriter, r *http.Request) {
	if !s.checkLimit() {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	switch r.Method {
	case http.MethodPost:
		var req OrderRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CustomerID == "" || req.SKU == "" {
			http.Error(w, "invalid order", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key != "" {
			s.mu.Lock()
			entry, ok := s.idemOrders[key]
			if ok {
				entry.lastAccess = time.Now()
				s.idemOrders[key] = entry
				s.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(entry.order)
				return
			}
			s.mu.Unlock()
		}

		s.mu.Lock()
		order := Order{
			ID:          fmt.Sprintf("ord_%d", len(s.orders)+1),
			CustomerID:  req.CustomerID,
			SKU:         req.SKU,
			Quantity:    req.Quantity,
			AmountCents: req.AmountCents,
		}
		s.orders = append(s.orders, order)
		if key != "" {
			s.idemOrders[key] = idemEntry{order: order, lastAccess: time.Now()}
		}
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(order)
	case http.MethodGet:
		cursor, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 50 {
			limit = 20
		}
		s.mu.Lock()
		total := len(s.orders)
		if cursor < 0 || cursor > total {
			cursor = total
		}
		end := cursor + limit
		if end > total {
			end = total
		}
		page := append([]Order{}, s.orders[cursor:end]...)
		s.mu.Unlock()
		next := ""
		if end < total {
			next = strconv.Itoa(end)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"orders": page, "next_cursor": next})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
