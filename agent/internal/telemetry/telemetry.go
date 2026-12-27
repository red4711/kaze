package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultFlushInterval = 10 * time.Second
	DefaultMaxBuffer     = 500
	DefaultMaxBatchSize  = 100
	defaultHTTPTimeout   = 5 * time.Second
)

// Event represents a single sanitized traffic or observer telemetry record sent to POST /internal/events.
// It intentionally excludes credentials, tokens, Proxy-Authorization headers, and home WAN IPs.
type Event struct {
	TS         int64  `json:"ts"`
	Event      string `json:"event"`
	CallerID   string `json:"caller_id,omitempty"`
	LeaseID    string `json:"lease_id,omitempty"`
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Verdict    string `json:"verdict,omitempty"`
	BytesIn    int64  `json:"bytes_in,omitempty"`
	BytesOut   int64  `json:"bytes_out,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Options configures the non-blocking telemetry Batcher.
type Options struct {
	ControlPlaneURL string
	NodeSyncSecret  string
	FlushInterval   time.Duration
	MaxBuffer       int
	MaxBatchSize    int
	HTTPClient      *http.Client
	Clock           func() time.Time
}

// Batcher buffers sanitized telemetry events in a bounded ring buffer and flushes them
// periodically to POST /internal/events only when non-empty. Enqueue never blocks proxy requests.
type Batcher struct {
	endpoint     string
	secret       string
	interval     time.Duration
	maxBuffer    int
	maxBatchSize int
	client       *http.Client
	now          func() time.Time

	mu      sync.Mutex
	buf     []Event
	dropped int64
}

// New constructs a Batcher. If ControlPlaneURL or NodeSyncSecret is empty, returns nil (disabled).
func New(opts Options) *Batcher {
	base := strings.TrimRight(strings.TrimSpace(opts.ControlPlaneURL), "/")
	if base == "" || strings.TrimSpace(opts.NodeSyncSecret) == "" {
		return nil
	}
	interval := opts.FlushInterval
	if interval <= 0 {
		interval = DefaultFlushInterval
	}
	maxBuf := opts.MaxBuffer
	if maxBuf <= 0 {
		maxBuf = DefaultMaxBuffer
	}
	maxBatch := opts.MaxBatchSize
	if maxBatch <= 0 || maxBatch > DefaultMaxBatchSize {
		maxBatch = DefaultMaxBatchSize
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Batcher{
		endpoint:     base + "/internal/events",
		secret:       opts.NodeSyncSecret,
		interval:     interval,
		maxBuffer:    maxBuf,
		maxBatchSize: maxBatch,
		client:       client,
		now:          clock,
		buf:          make([]Event, 0, min(maxBuf, 64)),
	}
}

// Enqueue appends an event to the bounded buffer without blocking on network I/O.
// When the buffer is full, the oldest event is dropped.
func (b *Batcher) Enqueue(ev Event) {
	if b == nil || strings.TrimSpace(ev.Event) == "" {
		return
	}
	if ev.TS == 0 {
		ev.TS = b.now().Unix()
	}

	b.mu.Lock()
	if len(b.buf) >= b.maxBuffer {
		copy(b.buf, b.buf[1:])
		b.buf[len(b.buf)-1] = ev
		b.dropped++
	} else {
		b.buf = append(b.buf, ev)
	}
	b.mu.Unlock()
}

// Pending returns the number of queued events waiting for flush.
func (b *Batcher) Pending() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	n := len(b.buf)
	b.mu.Unlock()
	return n
}

// Dropped returns the cumulative count of events evicted due to ring-buffer overflow.
func (b *Batcher) Dropped() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	d := b.dropped
	b.mu.Unlock()
	return d
}

// FlushOnce pops up to maxBatchSize events and POSTs them to /internal/events.
// When the buffer is empty, it performs zero HTTP requests and returns (0, nil).
func (b *Batcher) FlushOnce(ctx context.Context) (int, error) {
	if b == nil {
		return 0, nil
	}

	b.mu.Lock()
	if len(b.buf) == 0 {
		b.mu.Unlock()
		return 0, nil
	}
	n := len(b.buf)
	if n > b.maxBatchSize {
		n = b.maxBatchSize
	}
	batch := make([]Event, n)
	copy(batch, b.buf[:n])
	copy(b.buf, b.buf[n:])
	b.buf = b.buf[:len(b.buf)-n]
	b.mu.Unlock()

	payload, err := json.Marshal(struct {
		Events []Event `json:"events"`
	}{Events: batch})
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+b.secret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, http.ErrHandlerTimeout
	}
	return len(batch), nil
}

// Run flushes queued events every FlushInterval until ctx is cancelled,
// performing a final best-effort flush on shutdown.
func (b *Batcher) Run(ctx context.Context) {
	if b == nil {
		return
	}
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = b.FlushOnce(flushCtx)
			cancel()
			return
		case <-ticker.C:
			for i := 0; i < 5; i++ {
				n, err := b.FlushOnce(ctx)
				if err != nil || n < b.maxBatchSize {
					break
				}
			}
		}
	}
}
