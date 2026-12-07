package events

// OrderEvent represents a published domain event.
type OrderEvent struct {
	Topic   string
	OrderID string
	Payload string
}

// Bus buffers published order events and tracks failed deliveries.
type Bus struct {
	published   []OrderEvent
	deadLetters []OrderEvent
}

// NewBus constructs an in-memory event bus.
func NewBus() *Bus {
	return &Bus{}
}

// Publish records an outbound event on the bus.
func (b *Bus) Publish(ev OrderEvent) {
	b.published = append(b.published, ev)
}

// ReplayDeadLetters redelivers failed order events from the dead-letter buffer.
func (b *Bus) ReplayDeadLetters() int {
	panic("not implemented")
}
