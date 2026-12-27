package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event represents a single structured JSON audit log entry.
// It intentionally excludes credentials, tokens, Proxy-Authorization headers, and home WAN IPs.
type Event struct {
	Timestamp  string `json:"ts"`
	Event      string `json:"event"`
	CallerID   string `json:"caller_id,omitempty"`
	LeaseID    string `json:"lease_id,omitempty"`
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Verdict    string `json:"verdict,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Logger writes one-line JSON audit events safely from concurrent goroutines.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// New creates a Logger writing to w (defaults to os.Stdout if nil).
func New(w io.Writer) *Logger {
	if w == nil {
		w = os.Stdout
	}
	return &Logger{
		w:   w,
		now: func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides the clock used for timestamps (intended for tests).
func (l *Logger) WithClock(now func() time.Time) *Logger {
	if now != nil {
		l.now = now
	}
	return l
}

// Log emits a single JSON line.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = l.now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	_, _ = l.w.Write(b)
	l.mu.Unlock()
}
