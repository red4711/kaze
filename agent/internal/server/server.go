package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
	"github.com/red4711/kaze/agent/internal/lease"
	"github.com/red4711/kaze/agent/internal/ssrf"
	"github.com/red4711/kaze/agent/internal/syncer"
	"github.com/red4711/kaze/agent/internal/telemetry"
)

const maxRequestBodyBytes = 64 << 10 // 64 KiB

// SyncStateProvider abstracts Syncer.Snapshot for server handlers and unit tests.
type SyncStateProvider interface {
	Snapshot(now time.Time) syncer.Snapshot
}

// TelemetrySink receives sanitized traffic/observer events without blocking proxy paths.
type TelemetrySink interface {
	Enqueue(ev telemetry.Event)
}

// Options configures the loopback GOST plugin HTTP server.
type Options struct {
	Verifier  *lease.Verifier
	Cache     *lease.PolicyCache
	Sync      SyncStateProvider
	Resolver  ssrf.Resolver
	Audit     *audit.Logger
	Telemetry TelemetrySink
	Clock     func() time.Time
}

// Server serves GOST v3.3.0 HTTP plugins (/gost/auth, /gost/resolver, /gost/bypass, /gost/observer) and /healthz.
type Server struct {
	verifier  *lease.Verifier
	cache     *lease.PolicyCache
	sync      SyncStateProvider
	resolver  ssrf.Resolver
	audit     *audit.Logger
	telemetry TelemetrySink
	now       func() time.Time
	mux       *http.ServeMux
}

// New builds a Server with all GOST plugin and health endpoints registered.
func New(opts Options) *Server {
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	cache := opts.Cache
	if cache == nil {
		cache = lease.NewPolicyCache(lease.DefaultMaxCachedLeases)
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = ssrf.NewUpstreamResolver("")
	}

	s := &Server{
		verifier:  opts.Verifier,
		cache:     cache,
		sync:      opts.Sync,
		resolver:  resolver,
		audit:     opts.Audit,
		telemetry: opts.Telemetry,
		now:       clock,
		mux:       http.NewServeMux(),
	}

	s.mux.HandleFunc("/gost/auth", s.handleAuth)
	s.mux.HandleFunc("/gost/resolver", s.handleResolver)
	s.mux.HandleFunc("/gost/bypass", s.handleBypass)
	s.mux.HandleFunc("/gost/observer", s.handleObserver)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	return s
}

// Handler returns the HTTP handler for this server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

type gostAuthRequest struct {
	Service  string `json:"service"`
	Username string `json:"username"`
	Password string `json:"password"`
	Client   string `json:"client"`
}

type gostAuthResponse struct {
	OK bool   `json:"ok"`
	ID string `json:"id,omitempty"`
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, gostAuthResponse{OK: false})
		return
	}

	var req gostAuthRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.log(audit.Event{
			Event:   "deny_auth",
			Verdict: "deny",
			Detail:  "invalid_request",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	now := s.now()
	snap := s.snapshot(now)

	if snap.KillSwitch {
		s.log(audit.Event{
			Event:   "deny_killswitch",
			Verdict: "deny",
			Detail:  "kill_switch_active",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	if snap.Stale {
		s.log(audit.Event{
			Event:   "deny_stale",
			Verdict: "deny",
			Detail:  "control_plane_sync_stale",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	if s.verifier == nil {
		s.log(audit.Event{
			Event:   "deny_auth",
			Verdict: "deny",
			Detail:  "verifier_unconfigured",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	pol, err := s.verifier.Verify(req.Username, req.Password, now)
	if err != nil {
		s.log(audit.Event{
			Event:   "deny_auth",
			Verdict: "deny",
			Detail:  classifyVerifyError(err),
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	if snap.IsLeaseRevoked(pol.LeaseID) {
		s.log(audit.Event{
			Event:    "deny_auth",
			CallerID: pol.CallerID,
			LeaseID:  pol.LeaseID,
			Verdict:  "deny",
			Detail:   "revoked_lease",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	if snap.IsCallerRevoked(pol.CallerID) {
		s.log(audit.Event{
			Event:    "deny_auth",
			CallerID: pol.CallerID,
			LeaseID:  pol.LeaseID,
			Verdict:  "deny",
			Detail:   "revoked_caller",
		})
		writeJSON(w, gostAuthResponse{OK: false})
		return
	}

	clientID := pol.ClientID()
	s.cache.Set(clientID, pol, now)

	s.log(audit.Event{
		Event:    "allow_auth",
		CallerID: pol.CallerID,
		LeaseID:  pol.LeaseID,
		Verdict:  "allow",
		Detail:   "ok",
	})
	writeJSON(w, gostAuthResponse{OK: true, ID: clientID})
}

type gostResolverRequest struct {
	Network string `json:"network"`
	Host    string `json:"host"`
	Client  string `json:"client"`
}

type gostResolverResponse struct {
	IPs []string `json:"ips"`
	OK  bool     `json:"ok"`
}

func (s *Server) handleResolver(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, gostResolverResponse{IPs: []string{}, OK: false})
		return
	}

	var req gostResolverRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.log(audit.Event{
			Event:   "deny_ssrf",
			Verdict: "deny",
			Detail:  "invalid_request",
		})
		writeJSON(w, gostResolverResponse{IPs: []string{}, OK: false})
		return
	}

	callerID, leaseID := parseClientID(req.Client)
	now := s.now()
	snap := s.snapshot(now)

	if snap.KillSwitch {
		s.log(audit.Event{
			Event:      "deny_killswitch",
			CallerID:   callerID,
			LeaseID:    leaseID,
			TargetHost: req.Host,
			Verdict:    "deny",
			Detail:     "kill_switch_active",
		})
		writeJSON(w, gostResolverResponse{IPs: []string{}, OK: false})
		return
	}

	if snap.Stale {
		s.log(audit.Event{
			Event:      "deny_stale",
			CallerID:   callerID,
			LeaseID:    leaseID,
			TargetHost: req.Host,
			Verdict:    "deny",
			Detail:     "control_plane_sync_stale",
		})
		writeJSON(w, gostResolverResponse{IPs: []string{}, OK: false})
		return
	}

	res, err := ssrf.ResolveSafe(r.Context(), s.resolver, req.Network, req.Host)
	if err != nil {
		detail := "resolve_failed"
		switch {
		case errors.Is(err, ssrf.ErrBlockedIP):
			detail = "blocked_ip"
		case errors.Is(err, ssrf.ErrNoPublicIPs):
			detail = "no_public_ips"
		case errors.Is(err, ssrf.ErrInvalidNetwork):
			detail = "invalid_network"
		case errors.Is(err, ssrf.ErrEmptyHost):
			detail = "empty_host"
		}
		s.log(audit.Event{
			Event:      "deny_ssrf",
			CallerID:   callerID,
			LeaseID:    leaseID,
			TargetHost: req.Host,
			ResolvedIP: res.BlockedIP,
			Verdict:    "deny",
			Detail:     detail,
		})
		writeJSON(w, gostResolverResponse{IPs: []string{}, OK: false})
		return
	}

	writeJSON(w, gostResolverResponse{IPs: res.IPs, OK: true})
}

type gostBypassRequest struct {
	Service string `json:"service"`
	Network string `json:"network"`
	Addr    string `json:"addr"`
	Client  string `json:"client"`
	Host    string `json:"host"`
	Path    string `json:"path"`
}

// gostBypassResponse uses GOST v3.3.0 default whitelist=false semantics:
// ok=true means BLOCK (403 Forbidden); ok=false means ALLOW.
type gostBypassResponse struct {
	OK bool `json:"ok"`
}

func (s *Server) handleBypass(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, gostBypassResponse{OK: true})
		return
	}

	var req gostBypassRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.log(audit.Event{
			Event:   "deny_auth",
			Verdict: "deny",
			Detail:  "invalid_request",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	callerID, leaseID := parseClientID(req.Client)
	now := s.now()
	snap := s.snapshot(now)

	if snap.KillSwitch {
		s.log(audit.Event{
			Event:    "deny_killswitch",
			CallerID: callerID,
			LeaseID:  leaseID,
			Verdict:  "deny",
			Detail:   "kill_switch_active",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	if snap.Stale {
		s.log(audit.Event{
			Event:    "deny_stale",
			CallerID: callerID,
			LeaseID:  leaseID,
			Verdict:  "deny",
			Detail:   "control_plane_sync_stale",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	host, portStr, err := net.SplitHostPort(strings.TrimSpace(req.Addr))
	if err != nil || strings.TrimSpace(host) == "" {
		s.log(audit.Event{
			Event:    "deny_port",
			CallerID: callerID,
			LeaseID:  leaseID,
			Verdict:  "deny",
			Detail:   "invalid_addr",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		s.log(audit.Event{
			Event:      "deny_port",
			CallerID:   callerID,
			LeaseID:    leaseID,
			TargetHost: host,
			Verdict:    "deny",
			Detail:     "invalid_port",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	pol, ok := s.cache.Get(req.Client, now)
	if !ok {
		s.log(audit.Event{
			Event:      "deny_auth",
			CallerID:   callerID,
			LeaseID:    leaseID,
			TargetHost: host,
			TargetPort: port,
			Verdict:    "deny",
			Detail:     "missing_or_expired_lease",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	if snap.IsLeaseRevoked(pol.LeaseID) || snap.IsCallerRevoked(pol.CallerID) {
		detail := "revoked_lease"
		if snap.IsCallerRevoked(pol.CallerID) {
			detail = "revoked_caller"
		}
		s.log(audit.Event{
			Event:      "deny_auth",
			CallerID:   pol.CallerID,
			LeaseID:    pol.LeaseID,
			TargetHost: host,
			TargetPort: port,
			Verdict:    "deny",
			Detail:     detail,
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	if addr, isIP := ssrf.ParseIPLiteral(host); isIP {
		if ssrf.IsBlockedAddr(addr) {
			s.log(audit.Event{
				Event:      "deny_ssrf",
				CallerID:   pol.CallerID,
				LeaseID:    pol.LeaseID,
				TargetHost: host,
				TargetPort: port,
				ResolvedIP: addr.Unmap().String(),
				Verdict:    "deny",
				Detail:     "blocked_ip_literal",
			})
			writeJSON(w, gostBypassResponse{OK: true})
			return
		}
	}

	portAllowed := port == 443 || (port == 80 && pol.AllowHTTP80)
	if !portAllowed {
		s.log(audit.Event{
			Event:      "deny_port",
			CallerID:   pol.CallerID,
			LeaseID:    pol.LeaseID,
			TargetHost: host,
			TargetPort: port,
			Verdict:    "deny",
			Detail:     "port_not_allowed",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	if len(pol.AllowedDomains) > 0 && !ssrf.MatchDomain(host, pol.AllowedDomains) {
		s.log(audit.Event{
			Event:      "deny_domain",
			CallerID:   pol.CallerID,
			LeaseID:    pol.LeaseID,
			TargetHost: host,
			TargetPort: port,
			Verdict:    "deny",
			Detail:     "domain_not_allowed",
		})
		writeJSON(w, gostBypassResponse{OK: true})
		return
	}

	s.log(audit.Event{
		Event:      "allow_connect",
		CallerID:   pol.CallerID,
		LeaseID:    pol.LeaseID,
		TargetHost: host,
		TargetPort: port,
		Verdict:    "allow",
		Detail:     "ok",
	})
	// GOST bypass polarity: ok=false => ALLOW
	writeJSON(w, gostBypassResponse{OK: false})
}

type healthzResponse struct {
	OK             bool   `json:"ok"`
	KillSwitch     bool   `json:"kill_switch"`
	SyncVersion    int64  `json:"sync_version"`
	SyncAgeSeconds *int64 `json:"sync_age_seconds"`
	Stale          bool   `json:"stale"`
	CachedLeases   int    `json:"cached_leases"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]bool{"ok": false})
		return
	}

	now := s.now()
	snap := s.snapshot(now)

	var syncAge *int64
	if snap.HasSynced {
		sec := int64(snap.SyncAge.Seconds())
		if sec < 0 {
			sec = 0
		}
		syncAge = &sec
	}

	writeJSON(w, healthzResponse{
		OK:             !snap.Stale,
		KillSwitch:     snap.KillSwitch,
		SyncVersion:    snap.SyncVersion,
		SyncAgeSeconds: syncAge,
		Stale:          snap.Stale,
		CachedLeases:   s.cache.Count(now),
	})
}

type gostObserverRequest struct {
	Events []gostObserverEvent `json:"events"`
}

type gostObserverEvent struct {
	Kind    string            `json:"kind"`
	Service string            `json:"service"`
	Client  string            `json:"client"`
	Type    string            `json:"type"`
	Stats   *gostObserverStat `json:"stats"`
}

type gostObserverStat struct {
	TotalConns   int64 `json:"totalConns"`
	CurrentConns int64 `json:"currentConns"`
	InputBytes   int64 `json:"inputBytes"`
	OutputBytes  int64 `json:"outputBytes"`
	TotalErrs    int64 `json:"totalErrs"`
}

type gostObserverResponse struct {
	OK bool `json:"ok"`
}

func (s *Server) handleObserver(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, gostObserverResponse{OK: false})
		return
	}

	var req gostObserverRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSON(w, gostObserverResponse{OK: false})
		return
	}

	nowSec := s.now().Unix()
	for _, ev := range req.Events {
		if ev.Type != "stats" || ev.Stats == nil {
			continue
		}
		if ev.Stats.InputBytes <= 0 && ev.Stats.OutputBytes <= 0 && ev.Stats.TotalConns <= 0 {
			continue
		}
		callerID, leaseID := parseClientID(ev.Client)
		if s.telemetry != nil {
			s.telemetry.Enqueue(telemetry.Event{
				TS:       nowSec,
				Event:    "observer_stats",
				CallerID: callerID,
				LeaseID:  leaseID,
				Verdict:  "allow",
				BytesIn:  ev.Stats.InputBytes,
				BytesOut: ev.Stats.OutputBytes,
				Detail:   fmt.Sprintf("kind=%s conns=%d errs=%d", ev.Kind, ev.Stats.TotalConns, ev.Stats.TotalErrs),
			})
		}
	}

	writeJSON(w, gostObserverResponse{OK: true})
}

func (s *Server) snapshot(now time.Time) syncer.Snapshot {
	if s.sync == nil {
		return syncer.Snapshot{Stale: true}
	}
	return s.sync.Snapshot(now)
}

func (s *Server) log(ev audit.Event) {
	if s.audit != nil {
		s.audit.Log(ev)
	}
	if s.telemetry != nil && ev.Event != "allow_auth" {
		s.telemetry.Enqueue(telemetry.Event{
			TS:         s.now().Unix(),
			Event:      ev.Event,
			CallerID:   ev.CallerID,
			LeaseID:    ev.LeaseID,
			TargetHost: ev.TargetHost,
			TargetPort: ev.TargetPort,
			ResolvedIP: ev.ResolvedIP,
			Verdict:    ev.Verdict,
			Detail:     ev.Detail,
		})
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseClientID(client string) (callerID, leaseID string) {
	parts := strings.SplitN(client, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

func classifyVerifyError(err error) string {
	switch {
	case errors.Is(err, lease.ErrInvalidUsername):
		return "invalid_username"
	case errors.Is(err, lease.ErrInvalidTokenFormat):
		return "invalid_token_format"
	case errors.Is(err, lease.ErrInvalidSignature):
		return "invalid_signature"
	case errors.Is(err, lease.ErrInvalidPayload):
		return "invalid_payload"
	case errors.Is(err, lease.ErrUsernameMismatch):
		return "username_mismatch"
	case errors.Is(err, lease.ErrLeaseExpired):
		return "lease_expired"
	case errors.Is(err, lease.ErrLeaseNotYetValid):
		return "lease_not_yet_valid"
	default:
		return "verify_failed"
	}
}
