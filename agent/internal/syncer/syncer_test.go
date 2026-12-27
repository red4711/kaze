package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
)

func TestSyncerLifecycleAndKillSwitchEdges(t *testing.T) {
	const testSecret = "synthetic-sync-secret-do-not-log"

	var (
		mu             sync.Mutex
		serverVersion  int64 = 1
		serverKill     bool
		revokedLeases  = []string{"les_revoked_1"}
		revokedCallers = []string{"clr_revoked_1"}
		forceStatus    int
		lastAuthHeader string
		lastSinceQuery string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/sync" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		lastAuthHeader = r.Header.Get("Authorization")
		lastSinceQuery = r.URL.Query().Get("since_version")
		status := forceStatus
		ver := serverVersion
		kill := serverKill
		rl := append([]string(nil), revokedLeases...)
		rc := append([]string(nil), revokedCallers...)
		mu.Unlock()

		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if lastSinceQuery != "" && lastSinceQuery == jsonInt(ver) {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(syncPayload{
			SyncVersion:    ver,
			ServerTime:     1766780000,
			KillSwitch:     kill,
			RevokedLeases:  rl,
			RevokedCallers: rc,
		})
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var activateCount atomic.Int32
	var recoverCount atomic.Int32
	var auditBuf bytes.Buffer

	syn, err := New(Options{
		ControlPlaneURL: srv.URL,
		NodeSyncSecret:  testSecret,
		MaxStale:        300 * time.Second,
		OnKillSwitchActivate: func(context.Context) error {
			activateCount.Add(1)
			return nil
		},
		OnKillSwitchRecover: func(context.Context) error {
			recoverCount.Add(1)
			return nil
		},
		Clock: getNow,
		Audit: audit.New(&auditBuf).WithClock(getNow),
	})
	if err != nil {
		t.Fatalf("syncer.New: %v", err)
	}

	// 1. Before initial sync: MUST be stale (fail-closed).
	snap := syn.Snapshot(getNow())
	if !snap.Stale || snap.HasSynced {
		t.Fatalf("expected never-synced snapshot to be stale: %+v", snap)
	}

	// 2. First 200 OK full sync.
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("first SyncOnce: %v", err)
	}
	mu.Lock()
	if lastAuthHeader != "Bearer "+testSecret {
		t.Errorf("Authorization = %q, want Bearer secret", lastAuthHeader)
	}
	if lastSinceQuery != "0" {
		t.Errorf("first since_version = %q, want 0", lastSinceQuery)
	}
	mu.Unlock()

	snap = syn.Snapshot(getNow())
	if snap.Stale || !snap.HasSynced || snap.SyncVersion != 1 || snap.KillSwitch {
		t.Fatalf("unexpected snapshot after 200 sync: %+v", snap)
	}
	if !snap.IsLeaseRevoked("les_revoked_1") || !snap.IsCallerRevoked("clr_revoked_1") {
		t.Errorf("expected revocations populated")
	}

	// 3. Advance 250s and poll -> 304 Not Modified refreshes staleness timer without clobbering revocations.
	advance(250 * time.Second)
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("304 SyncOnce: %v", err)
	}
	advance(100 * time.Second) // 350s since initial sync, but only 100s since 304
	snap = syn.Snapshot(getNow())
	if snap.Stale {
		t.Fatalf("expected 304 Not Modified to refresh staleness timer")
	}
	if !snap.IsLeaseRevoked("les_revoked_1") || !snap.IsCallerRevoked("clr_revoked_1") {
		t.Errorf("304 should preserve revocation sets")
	}

	// 4. Advance beyond maxStale (total 301s since last sync) -> stale!
	advance(201 * time.Second)
	if !syn.Snapshot(getNow()).Stale {
		t.Fatalf("expected snapshot stale after >300s without sync")
	}

	// 5. Kill-switch rising edge (false -> true): fires activation hook ONCE.
	mu.Lock()
	serverVersion = 2
	serverKill = true
	mu.Unlock()
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("kill-switch activate sync: %v", err)
	}
	if activateCount.Load() != 1 || recoverCount.Load() != 0 {
		t.Fatalf("hooks after activation: activate=%d recover=%d", activateCount.Load(), recoverCount.Load())
	}
	if !syn.Snapshot(getNow()).KillSwitch {
		t.Fatalf("expected KillSwitch=true")
	}

	// 6. Another 200 OK with kill_switch STILL true must NOT re-fire activation hook!
	mu.Lock()
	serverVersion = 3
	serverKill = true
	mu.Unlock()
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second kill-switch=true sync: %v", err)
	}
	if activateCount.Load() != 1 {
		t.Fatalf("activation hook re-fired! count=%d, want 1", activateCount.Load())
	}

	// 7. Kill-switch falling edge (true -> false): fires recovery hook ONCE.
	mu.Lock()
	serverVersion = 4
	serverKill = false
	mu.Unlock()
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("kill-switch recover sync: %v", err)
	}
	if activateCount.Load() != 1 || recoverCount.Load() != 1 {
		t.Fatalf("hooks after recovery: activate=%d recover=%d", activateCount.Load(), recoverCount.Load())
	}

	// 8. Another 200 OK with kill_switch STILL false must NOT re-fire recovery hook.
	mu.Lock()
	serverVersion = 5
	serverKill = false
	mu.Unlock()
	if err := syn.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second kill-switch=false sync: %v", err)
	}
	if recoverCount.Load() != 1 {
		t.Fatalf("recovery hook re-fired! count=%d, want 1", recoverCount.Load())
	}

	// 9. Server 500 error does not refresh staleness and never leaks sync secret into audit logs.
	mu.Lock()
	forceStatus = http.StatusInternalServerError
	mu.Unlock()
	advance(301 * time.Second)
	if err := syn.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected error on HTTP 500")
	}
	if !syn.Snapshot(getNow()).Stale {
		t.Fatalf("failed sync must not refresh staleness")
	}
	if strings.Contains(auditBuf.String(), testSecret) {
		t.Fatalf("audit log leaked node sync secret!")
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestParseDirectKillCommand(t *testing.T) {
	pid, sig, ok := parseDirectKillCommand("kill -TERM 1")
	if !ok || pid != 1 || sig != syscall.SIGTERM {
		t.Fatalf("got (%d, %v, %v), want (1, SIGTERM, true)", pid, sig, ok)
	}
	pid, sig, ok = parseDirectKillCommand("kill -9 42")
	if !ok || pid != 42 || sig != syscall.SIGKILL {
		t.Fatalf("got (%d, %v, %v), want (42, SIGKILL, true)", pid, sig, ok)
	}
	if _, _, ok := parseDirectKillCommand("systemctl stop gost"); ok {
		t.Fatalf("expected systemctl command to fall back to sh -c")
	}
	if _, _, ok := parseDirectKillCommand("kill -TERM 0"); ok {
		t.Fatalf("expected pid 0 to be rejected")
	}
}
