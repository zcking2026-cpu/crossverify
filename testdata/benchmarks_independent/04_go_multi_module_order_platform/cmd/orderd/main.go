package main

import (
	"fmt"
	"os"

	domain "example.com/orderplatform-domain"
	"example.com/orderplatform/pkg/catalog"
	"example.com/orderplatform/pkg/clock"
	"example.com/orderplatform/pkg/events"
	"example.com/orderplatform/pkg/inventory"
	"example.com/orderplatform/pkg/pricing"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "demo" {
		cat := catalog.NewCatalog([]catalog.Product{{SKU: "SKU-1", Name: "Widget", UnitPriceCents: 1200}})
		calc := pricing.NewCalculator(cat, 800)
		inv := inventory.NewLedger(clock.SystemClock{}, "", map[string]int{"SKU-1": 10})
		bus := events.NewBus()
		svc := domain.NewService(calc, inv, bus)
		ord, err := svc.PlaceOrder("ord-1", []pricing.LineItem{{SKU: "SKU-1", Quantity: 2}})
		if err != nil {
			fmt.Println("order failed:", err)
			os.Exit(1)
		}
		fmt.Println("placed order:", ord.ID, ord.TotalCents)
	}
}
