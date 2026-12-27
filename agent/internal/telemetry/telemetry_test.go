package telemetry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestBatcherIdleZeroWritesAndFlush(t *testing.T) {
	var mu sync.Mutex
	var reqCount int
	var received []Event

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqCount++
		mu.Unlock()

		if r.URL.Path != "/internal/events" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer syn-secret-0123456789" {
			http.Error(w, "unauthorized", http.StatusNotFound)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad ct", http.StatusUnsupportedMediaType)
			return
		}
		var body struct {
			Events []Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, body.Events...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	fixedNow := time.Unix(1766780000, 0).UTC()
	b := New(Options{
		ControlPlaneURL: srv.URL,
		NodeSyncSecret:  "syn-secret-0123456789",
		FlushInterval:   50 * time.Millisecond,
		MaxBuffer:       5,
		MaxBatchSize:    3,
		Clock:           func() time.Time { return fixedNow },
	})

	// Empty flush MUST perform zero HTTP requests (zero idle Worker/D1 writes).
	n, err := b.FlushOnce(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("empty FlushOnce = (%d, %v), want (0, nil)", n, err)
	}
	if reqCount != 0 {
		t.Fatalf("expected 0 HTTP requests on empty flush, got %d", reqCount)
	}

	// Enqueue 7 events into MaxBuffer=5 -> oldest 2 dropped, newest 5 retained.
	for i := 1; i <= 7; i++ {
		b.Enqueue(Event{
			Event:      "allow_connect",
			CallerID:   "clr1",
			LeaseID:    "les1",
			TargetHost: "target.example.invalid",
			TargetPort: 443,
			Verdict:    "allow",
			BytesOut:   int64(i * 100),
		})
	}
	if b.Pending() != 5 {
		t.Fatalf("Pending = %d, want 5", b.Pending())
	}
	if b.Dropped() != 2 {
		t.Fatalf("Dropped = %d, want 2", b.Dropped())
	}

	// First flush pops 3 (MaxBatchSize), second pops remaining 2.
	n1, err := b.FlushOnce(context.Background())
	if err != nil || n1 != 3 {
		t.Fatalf("first flush = (%d, %v), want (3, nil)", n1, err)
	}
	n2, err := b.FlushOnce(context.Background())
	if err != nil || n2 != 2 {
		t.Fatalf("second flush = (%d, %v), want (2, nil)", n2, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 5 {
		t.Fatalf("received %d events, want 5", len(received))
	}
	if received[0].BytesOut != 300 || received[4].BytesOut != 700 {
		t.Fatalf("expected oldest-drop ring order (300..700), got %d..%d", received[0].BytesOut, received[4].BytesOut)
	}
	if received[0].TS != 1766780000 {
		t.Fatalf("TS = %d, want 1766780000", received[0].TS)
	}
}
