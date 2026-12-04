package sdk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetRetriesTransient503(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, func(ctx context.Context) (string, time.Duration, error) {
		return "tok-1", time.Minute, nil
	})
	code, body, err := cli.Do(context.Background(), http.MethodGet, "/v1/ping", nil)
	if err != nil || code != http.StatusOK || string(body) != "ok" {
		t.Fatalf("expected 200 ok, got code=%d body=%q err=%v", code, string(body), err)
	}
}
