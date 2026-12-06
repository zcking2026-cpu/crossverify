package main

import (
	"fmt"
	"net/http"
	"os"

	"github.com/acme-oss/invoice-engine/pkg/storage"
	"github.com/acme-oss/invoice-engine/pkg/transport"
)

func main() {
	port := ":8080"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	if _, err := storage.Open("./data"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	transport.RegisterRoutes(mux)
	_ = http.ListenAndServe(port, mux)
}
