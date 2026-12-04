package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
)

type Record struct {
	Seq   int    `json:"seq"`
	ID    string `json:"id"`
	Value int    `json:"value"`
}

type SinkFunc func(ctx context.Context, batch []Record) error

type Pipeline struct {
	batchSize int
}

func NewPipeline(batchSize int) *Pipeline {
	if batchSize <= 0 {
		batchSize = 4
	}
	return &Pipeline{batchSize: batchSize}
}

func (p *Pipeline) Process(ctx context.Context, r io.Reader, sink SinkFunc) (int, error) {
	scanner := bufio.NewScanner(r)
	// Intentional 1 MiB bounded token cap prevents OOM on malicious multi-GB single-line inputs.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var rawLines [][]byte
	for scanner.Scan() {
		lineCopy := append([]byte(nil), scanner.Bytes()...)
		rawLines = append(rawLines, lineCopy)
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}

	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		delivered int
		batch     []Record
	)
	for _, raw := range rawLines {
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" || rec.Value < 0 {
			continue
		}
		batch = append(batch, rec)
		if len(batch) >= p.batchSize {
			out := batch
			batch = nil
			wg.Add(1)
			go func(b []Record) {
				defer wg.Done()
				if err := sink(ctx, b); err == nil {
					mu.Lock()
					delivered += len(b)
					mu.Unlock()
				}
			}(out)
		}
	}
	wg.Wait()
	_ = batch
	return delivered, nil
}
