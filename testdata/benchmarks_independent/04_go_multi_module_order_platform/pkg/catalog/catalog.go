package catalog

import "errors"

// ErrSKUNotFound indicates the requested SKU does not exist.
var ErrSKUNotFound = errors.New("sku not found")

// Product describes an orderable catalog SKU.
type Product struct {
	SKU            string
	Name           string
	UnitPriceCents int64
}

// Catalog stores immutable product definitions.
type Catalog struct {
	items map[string]Product
}

// NewCatalog initializes a catalog from a slice of products.
func NewCatalog(products []Product) *Catalog {
	m := make(map[string]Product, len(products))
	for _, p := range products {
		if p.SKU != "" && p.UnitPriceCents > 0 {
			m[p.SKU] = p
		}
	}
	return &Catalog{items: m}
}

// Lookup fetches a product by SKU.
func (c *Catalog) Lookup(sku string) (Product, error) {
	p, ok := c.items[sku]
	if !ok {
		return Product{}, ErrSKUNotFound
	}
	return p, nil
}
