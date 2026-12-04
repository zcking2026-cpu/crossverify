package restapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIdempotentOrderAndPagination(t *testing.T) {
	svc := NewOrderService(20)
	h := svc.Routes()

	body := `{"customer_id":"c1","sku":"widget","quantity":2,"amount_cents":500}`
	r1 := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(body))
	r1.Header.Set("Idempotency-Key", "k-1")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", w1.Code)
	}
	var o1 Order
	if err := json.Unmarshal(w1.Body.Bytes(), &o1); err != nil {
		t.Fatal(err)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(body))
	r2.Header.Set("Idempotency-Key", "k-1")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 replay, got %d", w2.Code)
	}
	var o2 Order
	if err := json.Unmarshal(w2.Body.Bytes(), &o2); err != nil {
		t.Fatal(err)
	}
	if o1.ID != o2.ID {
		t.Fatalf("expected same order ID, got %s vs %s", o1.ID, o2.ID)
	}

	getR := httptest.NewRequest(http.MethodGet, "/v1/orders?limit=10", nil)
	getW := httptest.NewRecorder()
	h.ServeHTTP(getW, getR)
	if getW.Code != http.StatusOK {
		t.Fatalf("expected 200 list, got %d", getW.Code)
	}
}
