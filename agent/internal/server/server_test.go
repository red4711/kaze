package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
	"github.com/red4711/kaze/agent/internal/lease"
	"github.com/red4711/kaze/agent/internal/syncer"
	"github.com/red4711/kaze/agent/internal/telemetry"
)

type fakeSyncServer struct {
	mu             sync.Mutex
	version        int64
	killSwitch     bool
	revokedLeases  []string
	revokedCallers []string
	httpSrv        *httptest.Server
}

func newFakeSyncServer() *fakeSyncServer {
	fs := &fakeSyncServer{version: 1}
	fs.httpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sync_version":    fs.version,
			"server_time":     1766780100,
			"kill_switch":     fs.killSwitch,
			"revoked_leases":  fs.revokedLeases,
			"revoked_callers": fs.revokedCallers,
		})
	}))
	return fs
}

func (f *fakeSyncServer) set(ver int64, kill bool, revLeases, revCallers []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version = ver
	f.killSwitch = kill
	f.revokedLeases = revLeases
	f.revokedCallers = revCallers
}

func (f *fakeSyncServer) close() {
	f.httpSrv.Close()
}

type fakeResolver struct {
	answers map[string][]netip.Addr
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r.answers[host], nil
}

type testHarness struct {
	t        *testing.T
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	now      time.Time
	nowMu    sync.Mutex
	auditBuf bytes.Buffer
	syncSrv  *fakeSyncServer
	syn      *syncer.Syncer
	srv      *Server
}

func newHarness(t *testing.T) *testHarness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	v, err := lease.NewVerifier(pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	h := &testHarness{
		t:       t,
		priv:    priv,
		pub:     pub,
		now:     time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		syncSrv: newFakeSyncServer(),
	}
	t.Cleanup(h.syncSrv.close)

	clock := func() time.Time {
		h.nowMu.Lock()
		defer h.nowMu.Unlock()
		return h.now
	}
	logger := audit.New(&h.auditBuf).WithClock(clock)

	syn, err := syncer.New(syncer.Options{
		ControlPlaneURL: h.syncSrv.httpSrv.URL,
		NodeSyncSecret:  "test-sync-secret",
		MaxStale:        300 * time.Second,
		Clock:           clock,
		Audit:           logger,
	})
	if err != nil {
		t.Fatalf("syncer.New: %v", err)
	}
	h.syn = syn

	res := &fakeResolver{
		answers: map[string][]netip.Addr{
			"public.example.invalid": {netip.MustParseAddr("93.184.216.34")},
			"lan.example.invalid":    {netip.MustParseAddr("192.168.1.2")},
			"cgnat.example.invalid":  {netip.MustParseAddr("100.64.0.1")},
			"loop.example.invalid":   {netip.MustParseAddr("127.0.0.1")},
			"meta.example.invalid":   {netip.MustParseAddr("169.254.169.254")},
			"ula.example.invalid":    {netip.MustParseAddr("fc00::1")},
			"nat64.example.invalid":  {netip.MustParseAddr("64:ff9b::192.168.1.1")},
			"v4map.example.invalid":  {netip.MustParseAddr("::ffff:192.168.1.2")},
			"rebind.example.invalid": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("10.0.0.1"),
			},
		},
	}

	h.srv = New(Options{
		Verifier: v,
		Cache:    lease.NewPolicyCache(100),
		Sync:     syn,
		Resolver: res,
		Audit:    logger,
		Clock:    clock,
	})
	return h
}

func (h *testHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

func (h *testHarness) currentTime() time.Time {
	h.nowMu.Lock()
	defer h.nowMu.Unlock()
	return h.now
}

func (h *testHarness) syncNow() {
	h.t.Helper()
	if err := h.syn.SyncOnce(context.Background()); err != nil {
		h.t.Fatalf("SyncOnce: %v", err)
	}
}

func (h *testHarness) signLease(lid, cid string, ttlSec int64, p80 int, dom []string) (string, string) {
	h.t.Helper()
	now := h.currentTime().Unix()
	tok, err := lease.SignToken(h.priv, lease.Payload{
		LeaseID:        lid,
		CallerID:       cid,
		IssuedAt:       now - 5,
		ExpiresAt:      now + ttlSec,
		AllowHTTP80:    p80,
		AllowedDomains: dom,
	})
	if err != nil {
		h.t.Fatalf("SignToken: %v", err)
	}
	return "l_" + lid, tok
}

func (h *testHarness) postJSON(path string, body any, out any) int {
	h.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		h.t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			h.t.Fatalf("unmarshal %s response %q: %v", path, rec.Body.String(), err)
		}
	}
	return rec.Code
}

func TestAuthFailClosedAndPolicyChecks(t *testing.T) {
	h := newHarness(t)
	user, pass := h.signLease("les001", "clr001", 900, 0, nil)

	// 1. Never synced -> fail-closed!
	var resp gostAuthResponse
	code := h.postJSON("/gost/auth", gostAuthRequest{Username: user, Password: pass, Client: "192.0.2.5:40000"}, &resp)
	if code != http.StatusOK || resp.OK {
		t.Fatalf("never-synced auth should deny: code=%d resp=%+v", code, resp)
	}

	// 2. Sync and verify valid lease succeeds.
	h.syncNow()
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: user, Password: pass, Client: "192.0.2.5:40001"}, &resp)
	if !resp.OK || resp.ID != "clr001:les001" {
		t.Fatalf("valid auth failed: %+v", resp)
	}

	// 3. Wrong username rejected.
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: "l_wrong", Password: pass}, &resp)
	if resp.OK {
		t.Errorf("wrong username should deny")
	}

	// 4. Bad signature rejected.
	resp = gostAuthResponse{}
	badPass := pass[:len(pass)-4] + "AAAA"
	h.postJSON("/gost/auth", gostAuthRequest{Username: user, Password: badPass}, &resp)
	if resp.OK {
		t.Errorf("bad sig should deny")
	}

	// 5. Expired lease rejected.
	expUser, expPass := h.signLease("les_exp", "clr001", 10, 0, nil)
	h.advance(11 * time.Second)
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: expUser, Password: expPass}, &resp)
	if resp.OK {
		t.Errorf("expired lease should deny")
	}

	// 6. Revoked lease rejected.
	h.syncSrv.set(2, false, []string{"les001"}, nil)
	h.syncNow()
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: user, Password: pass}, &resp)
	if resp.OK {
		t.Errorf("revoked lease should deny")
	}

	// 7. Revoked caller rejected.
	u2, p2 := h.signLease("les002", "clr_bad", 900, 0, nil)
	h.syncSrv.set(3, false, nil, []string{"clr_bad"})
	h.syncNow()
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: u2, Password: p2}, &resp)
	if resp.OK {
		t.Errorf("revoked caller should deny")
	}

	// 8. Kill-switch active rejects valid lease.
	u3, p3 := h.signLease("les003", "clr_ok", 900, 0, nil)
	h.syncSrv.set(4, true, nil, nil)
	h.syncNow()
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: u3, Password: p3}, &resp)
	if resp.OK {
		t.Errorf("kill-switch active should deny")
	}

	// 9. Stale sync (>maxStaleSec) rejects valid lease.
	h.syncSrv.set(5, false, nil, nil)
	h.syncNow()
	h.advance(301 * time.Second)
	resp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: u3, Password: p3}, &resp)
	if resp.OK {
		t.Errorf("stale sync should deny")
	}

	// 10. Audit log MUST NEVER contain any lease password or signature!
	auditLogs := h.auditBuf.String()
	for _, secret := range []string{pass, badPass, expPass, p2, p3} {
		if strings.Contains(auditLogs, secret) {
			t.Fatalf("CRITICAL: audit logs leaked lease password!")
		}
	}
	if !strings.Contains(auditLogs, `"event":"allow_auth"`) ||
		!strings.Contains(auditLogs, `"event":"deny_stale"`) ||
		!strings.Contains(auditLogs, `"event":"deny_killswitch"`) {
		t.Errorf("expected structured audit events missing from log:\n%s", auditLogs)
	}
}

func TestResolverEndpointSSRF(t *testing.T) {
	h := newHarness(t)
	h.syncNow()

	// Public host allowed.
	var resp gostResolverResponse
	h.postJSON("/gost/resolver", gostResolverRequest{
		Network: "ip",
		Host:    "public.example.invalid",
		Client:  "clr001:les001",
	}, &resp)
	if !resp.OK || len(resp.IPs) != 1 || resp.IPs[0] != "93.184.216.34" {
		t.Fatalf("public resolve failed: %+v", resp)
	}

	// Blocked destinations (RFC1918, CGNAT, loopback, metadata, ULA, NAT64, IPv4-mapped, mixed rebinding).
	blockedHosts := []string{
		"lan.example.invalid",
		"cgnat.example.invalid",
		"loop.example.invalid",
		"meta.example.invalid",
		"ula.example.invalid",
		"nat64.example.invalid",
		"v4map.example.invalid",
		"rebind.example.invalid",
		"127.0.0.1",
		"::1",
		"169.254.169.254",
		"100.64.0.1",
		"::ffff:192.168.1.2",
		"::ffff:127.0.0.1",
		"fe80::1",
	}
	for _, host := range blockedHosts {
		resp = gostResolverResponse{}
		h.postJSON("/gost/resolver", gostResolverRequest{
			Network: "ip",
			Host:    host,
			Client:  "clr001:les001",
		}, &resp)
		if resp.OK || len(resp.IPs) != 0 {
			t.Errorf("host %q should be blocked by /gost/resolver, got %+v", host, resp)
		}
	}

	if !strings.Contains(h.auditBuf.String(), `"event":"deny_ssrf"`) {
		t.Errorf("expected deny_ssrf audit events")
	}
}

func TestBypassPolarityPortsDomainsAndRevocation(t *testing.T) {
	h := newHarness(t)
	h.syncNow()

	// Authenticate lease A: p80=0, unrestricted domains.
	uA, pA := h.signLease("lesA", "clrA", 900, 0, nil)
	var authResp gostAuthResponse
	h.postJSON("/gost/auth", gostAuthRequest{Username: uA, Password: pA}, &authResp)
	if !authResp.OK {
		t.Fatalf("auth lease A failed")
	}
	clientA := authResp.ID

	// Authenticate lease B: p80=1, domain allowlist ["api.example.invalid", "*.sub.example.invalid"].
	uB, pB := h.signLease("lesB", "clrB", 900, 1, []string{"api.example.invalid", "*.sub.example.invalid"})
	authResp = gostAuthResponse{}
	h.postJSON("/gost/auth", gostAuthRequest{Username: uB, Password: pB}, &authResp)
	if !authResp.OK {
		t.Fatalf("auth lease B failed")
	}
	clientB := authResp.ID

	checkBypass := func(name, client, addr string, wantBlock bool) {
		t.Helper()
		var resp gostBypassResponse
		h.postJSON("/gost/bypass", gostBypassRequest{
			Service: "kaze-https",
			Network: "tcp",
			Addr:    addr,
			Client:  client,
		}, &resp)
		if resp.OK != wantBlock {
			t.Errorf("%s (%s -> %s): got ok=%v, want ok=%v (ok=true BLOCK, ok=false ALLOW)",
				name, client, addr, resp.OK, wantBlock)
		}
	}

	// Verified GOST polarity: ok=false => ALLOW, ok=true => BLOCK.
	checkBypass("443 allowed for lease A", clientA, "target.example.invalid:443", false)
	checkBypass("80 blocked when p80=0", clientA, "target.example.invalid:80", true)
	checkBypass("80 allowed when p80=1 and domain matches", clientB, "api.example.invalid:80", false)

	// Disallowed ports MUST be blocked (ok=true).
	for _, port := range []string{"22", "25", "465", "587", "8006", "3389"} {
		checkBypass("blocked port "+port, clientA, "target.example.invalid:"+port, true)
	}

	// IP literal SSRF MUST be blocked (ok=true).
	for _, addr := range []string{
		"192.168.1.2:443",
		"127.0.0.1:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:443",
		"[::ffff:192.168.1.2]:443",
		"169.254.169.254:443",
		"100.64.0.1:443",
	} {
		checkBypass("ssrf literal "+addr, clientA, addr, true)
	}

	// Public IP literal on port 443 allowed for unrestricted lease A.
	checkBypass("public ip literal 443", clientA, "93.184.216.34:443", false)

	// Domain allowlist tests on lease B.
	checkBypass("exact domain match", clientB, "api.example.invalid:443", false)
	checkBypass("wildcard subdomain match", clientB, "foo.sub.example.invalid:443", false)
	checkBypass("deep wildcard match", clientB, "a.b.sub.example.invalid:443", false)
	checkBypass("bare apex rejected for wildcard-only", clientB, "sub.example.invalid:443", true)
	checkBypass("suffix spoof rejected", clientB, "evil-sub.example.invalid:443", true)
	checkBypass("unlisted domain rejected", clientB, "other.example.invalid:443", true)

	// Missing client rejected.
	checkBypass("missing client", "unknown:client", "target.example.invalid:443", true)

	// Live revocation immediately blocks bypass even while lease is cached.
	h.syncSrv.set(2, false, []string{"lesA"}, nil)
	h.syncNow()
	checkBypass("revoked lease blocked in bypass", clientA, "target.example.invalid:443", true)

	// Expired cached lease blocked in bypass.
	h.advance(901 * time.Second)
	h.syncSrv.set(3, false, nil, nil)
	h.syncNow()
	checkBypass("expired lease blocked in bypass", clientB, "api.example.invalid:443", true)
}

func TestHealthzEndpoint(t *testing.T) {
	h := newHarness(t)

	// Unsynced: HTTP 200, ok=false, stale=true, sync_age_seconds=null.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}
	var hz healthzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatalf("unmarshal healthz: %v", err)
	}
	if hz.OK || !hz.Stale || hz.SyncAgeSeconds != nil {
		t.Fatalf("unexpected unsynced healthz: %+v", hz)
	}

	// After sync + 1 authenticated lease.
	h.syncNow()
	u, p := h.signLease("lesH", "clrH", 900, 0, nil)
	var authResp gostAuthResponse
	h.postJSON("/gost/auth", gostAuthRequest{Username: u, Password: p}, &authResp)
	h.advance(4 * time.Second)

	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec = httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatalf("unmarshal healthz: %v", err)
	}
	if !hz.OK || hz.Stale || hz.KillSwitch || hz.SyncVersion != 1 || hz.CachedLeases != 1 {
		t.Fatalf("unexpected synced healthz: %+v", hz)
	}
	if hz.SyncAgeSeconds == nil || *hz.SyncAgeSeconds != 4 {
		t.Fatalf("sync_age_seconds = %v, want 4", hz.SyncAgeSeconds)
	}
}

type captureTelemetry struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (c *captureTelemetry) Enqueue(ev telemetry.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func TestObserverAndTelemetryEmission(t *testing.T) {
	h := newHarness(t)
	sink := &captureTelemetry{}
	h.srv.telemetry = sink
	h.syncNow()

	var obsResp gostObserverResponse
	code := h.postJSON("/gost/observer", gostObserverRequest{
		Events: []gostObserverEvent{
			{
				Kind:    "handler",
				Service: "kaze-https-proxy",
				Client:  "clr1:les1",
				Type:    "stats",
				Stats: &gostObserverStat{
					TotalConns:   2,
					CurrentConns: 0,
					InputBytes:   512,
					OutputBytes:  2048,
					TotalErrs:    0,
				},
			},
			{
				Kind:    "service",
				Service: "kaze-https-proxy",
				Type:    "stats",
				Stats:   &gostObserverStat{}, // zero traffic -> ignored
			},
		},
	}, &obsResp)
	if code != http.StatusOK || !obsResp.OK {
		t.Fatalf("observer failed: code=%d resp=%+v", code, obsResp)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != 1 {
		t.Fatalf("expected 1 observer telemetry event, got %d", len(sink.events))
	}
	ev := sink.events[0]
	if ev.Event != "observer_stats" || ev.CallerID != "clr1" || ev.LeaseID != "les1" || ev.BytesIn != 512 || ev.BytesOut != 2048 {
		t.Fatalf("unexpected observer telemetry event: %+v", ev)
	}
}
