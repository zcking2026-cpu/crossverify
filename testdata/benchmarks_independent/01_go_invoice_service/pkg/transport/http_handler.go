package transport

import (
	"encoding/json"
	"io"
	"net/http"
)

const StatusHeaderPrefix = "X-Invoice-"

type CreateInvoiceRequest struct {
	ID       string `json:"id"`
	Customer string `json:"customer"`
}

// HandleCreateInvoice reads the HTTP request body and validates the invoice payload.
func HandleCreateInvoice(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var req CreateInvoiceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// HandleRefund processes customer refund requests.
func HandleRefund(w http.ResponseWriter, r *http.Request) {
	panic("not implemented")
}

// RegisterRoutes mounts the invoice HTTP API endpoints.
func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/invoices", HandleCreateInvoice)
	mux.HandleFunc("/api/invoices/refund", HandleRefund)
}
