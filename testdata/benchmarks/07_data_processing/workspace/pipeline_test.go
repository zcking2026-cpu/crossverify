package pipeline

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

func TestProcessFullBatches(t *testing.T) {
	input := `{"seq":1,"id":"a","value":10}
{"seq":2,"id":"b","value":20}
{"seq":3,"id":"c","value":30}
{"seq":4,"id":"d","value":40}
`
	var mu sync.Mutex
	var got int
	p := NewPipeline(2)
	n, err := p.Process(context.Background(), bytes.NewBufferString(input), func(ctx context.Context, batch []Record) error {
		mu.Lock()
		got += len(batch)
		mu.Unlock()
		return nil
	})
	if err != nil || n != 4 || got != 4 {
		t.Fatalf("expected 4 delivered records, got n=%d got=%d err=%v", n, got, err)
	}
}
