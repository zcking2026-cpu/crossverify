package catalog

import "testing"

func TestCatalogLookup(t *testing.T) {
	cat := NewCatalog([]Product{{SKU: "BOOK-1", Name: "Go Systems", UnitPriceCents: 3500}})
	p, err := cat.Lookup("BOOK-1")
	if err != nil || p.UnitPriceCents != 3500 {
		t.Fatalf("Lookup(BOOK-1) = (%+v, %v)", p, err)
	}
	if _, err := cat.Lookup("MISSING"); err == nil {
		t.Fatalf("expected error for missing SKU")
	}
}
