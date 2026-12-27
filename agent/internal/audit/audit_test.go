package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerConcurrentOneLineJSON(t *testing.T) {
	var buf bytes.Buffer
	fixed := time.Date(2026, 12, 26, 12, 0, 0, 123456789, time.UTC)
	l := New(&buf).WithClock(func() time.Time { return fixed })

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			l.Log(Event{
				Event:      "allow_connect",
				CallerID:   "clr_test01",
				LeaseID:    "les_test01",
				TargetHost: "api.example.invalid",
				TargetPort: 443,
				Verdict:    "allow",
				Detail:     "ok",
			})
		}()
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != workers {
		t.Fatalf("got %d lines, want %d", len(lines), workers)
	}
	for i, line := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if ev.Timestamp != fixed.Format(time.RFC3339Nano) {
			t.Errorf("line %d ts = %q, want %q", i, ev.Timestamp, fixed.Format(time.RFC3339Nano))
		}
		if ev.Event != "allow_connect" || ev.TargetPort != 443 || ev.Verdict != "allow" {
			t.Errorf("line %d unexpected event: %+v", i, ev)
		}
	}
}
