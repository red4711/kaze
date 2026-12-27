package healthcheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPSSchemeEnforcement(t *testing.T) {
	statusFn := func(time.Time) Status { return Status{} }

	if _, err := New(Options{
		LivenessURL:    "http://hc.example.invalid/liveness",
		StatusProvider: statusFn,
	}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("expected ErrInsecureURL for http liveness URL, got %v", err)
	}

	if _, err := New(Options{
		DriftURL:       "http://hc.example.invalid/drift",
		StatusProvider: statusFn,
	}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("expected ErrInsecureURL for http drift URL, got %v", err)
	}

	if _, err := New(Options{
		LivenessURL:    "https://hc.example.invalid/liveness",
		DriftURL:       "https://hc.example.invalid/drift",
		StatusProvider: statusFn,
	}); err != nil {
		t.Fatalf("expected https URLs accepted, got %v", err)
	}
}

func TestReporterLivenessAndDriftFail(t *testing.T) {
	type hit struct {
		path        string
		method      string
		contentType string
		body        string
	}
	var (
		mu   sync.Mutex
		hits []hit
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, hit{
			path:        r.URL.Path,
			method:      r.Method,
			contentType: r.Header.Get("Content-Type"),
			body:        string(b),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	currentStatus := Status{
		HasSynced:    true,
		Stale:        false,
		SyncAge:      3 * time.Second,
		KillSwitch:   false,
		CachedLeases: 2,
	}

	rep, err := New(Options{
		LivenessURL: srv.URL + "/liveness-id",
		DriftURL:    srv.URL + "/drift-id",
		HTTPClient:  srv.Client(),
		StatusProvider: func(time.Time) Status {
			return currentStatus
		},
	})
	if err != nil {
		t.Fatalf("healthcheck.New: %v", err)
	}

	// 1. Healthy report: both liveness and drift hit base URLs with scrubbed body.
	if err := rep.ReportOnce(context.Background()); err != nil {
		t.Fatalf("healthy ReportOnce: %v", err)
	}

	mu.Lock()
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2", len(hits))
	}
	h0, h1 := hits[0], hits[1]
	hits = nil
	mu.Unlock()

	wantBody := "sync_ok=1 sync_age_s=3 kill_switch=0 cached_leases=2"
	scrubbedPattern := regexp.MustCompile(`^sync_ok=[01] sync_age_s=-?[0-9]+ kill_switch=[01] cached_leases=[0-9]+$`)

	for _, h := range []hit{h0, h1} {
		if h.method != http.MethodPost {
			t.Errorf("method = %q, want POST", h.method)
		}
		if !strings.HasPrefix(h.contentType, "text/plain") {
			t.Errorf("Content-Type = %q, want text/plain", h.contentType)
		}
		if h.body != wantBody {
			t.Errorf("body = %q, want %q", h.body, wantBody)
		}
		if !scrubbedPattern.MatchString(h.body) {
			t.Errorf("body contains unexpected non-counter data: %q", h.body)
		}
	}
	if h0.path != "/liveness-id" || h1.path != "/drift-id" {
		t.Errorf("unexpected healthy paths: %q, %q", h0.path, h1.path)
	}

	// 2. Sustained sync failure (>120s) / stale state -> drift appends /fail.
	currentStatus = Status{
		HasSynced:    true,
		Stale:        true,
		SyncAge:      310 * time.Second,
		KillSwitch:   true,
		CachedLeases: 1,
	}
	if err := rep.ReportOnce(context.Background()); err != nil {
		t.Fatalf("stale ReportOnce: %v", err)
	}

	mu.Lock()
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2", len(hits))
	}
	staleLive, staleDrift := hits[0], hits[1]
	mu.Unlock()

	if staleLive.path != "/liveness-id" {
		t.Errorf("liveness path = %q, want /liveness-id", staleLive.path)
	}
	if staleDrift.path != "/drift-id/fail" {
		t.Errorf("drift path on stale sync = %q, want /drift-id/fail", staleDrift.path)
	}
	wantStaleBody := "sync_ok=0 sync_age_s=310 kill_switch=1 cached_leases=1"
	if staleDrift.body != wantStaleBody {
		t.Errorf("stale body = %q, want %q", staleDrift.body, wantStaleBody)
	}
}
