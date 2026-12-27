package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
)

const (
	DefaultSyncInterval = 10 * time.Second
	DefaultMaxStale     = 300 * time.Second
	defaultHTTPTimeout  = 10 * time.Second
	defaultHookTimeout  = 15 * time.Second
	maxSyncBodyBytes    = 4 << 20 // 4 MiB safety cap
)

// syncPayload matches the control plane's GET /internal/sync JSON response.
type syncPayload struct {
	SyncVersion    int64    `json:"sync_version"`
	ServerTime     int64    `json:"server_time"`
	KillSwitch     bool     `json:"kill_switch"`
	RevokedLeases  []string `json:"revoked_leases"`
	RevokedCallers []string `json:"revoked_callers"`
}

// Snapshot is an immutable point-in-time view of synced control-plane state.
type Snapshot struct {
	HasSynced      bool
	SyncVersion    int64
	KillSwitch     bool
	LastSync       time.Time
	SyncAge        time.Duration
	Stale          bool
	revokedLeases  map[string]struct{}
	revokedCallers map[string]struct{}
}

// IsLeaseRevoked reports whether leaseID is in the synced revocation set.
func (s Snapshot) IsLeaseRevoked(leaseID string) bool {
	if leaseID == "" || len(s.revokedLeases) == 0 {
		return false
	}
	_, ok := s.revokedLeases[leaseID]
	return ok
}

// IsCallerRevoked reports whether callerID is in the synced revocation set.
func (s Snapshot) IsCallerRevoked(callerID string) bool {
	if callerID == "" || len(s.revokedCallers) == 0 {
		return false
	}
	_, ok := s.revokedCallers[callerID]
	return ok
}

// HookFunc is invoked when the global kill-switch transitions state.
type HookFunc func(ctx context.Context) error

// Options configures a Syncer.
type Options struct {
	ControlPlaneURL      string
	NodeSyncSecret       string
	Interval             time.Duration
	MaxStale             time.Duration
	KillSwitchCmd        string
	KillSwitchRecoverCmd string
	OnKillSwitchActivate HookFunc
	OnKillSwitchRecover  HookFunc
	HTTPClient           *http.Client
	Clock                func() time.Time
	Audit                *audit.Logger
}

// Syncer polls the control plane's /internal/sync endpoint and maintains fail-closed state.
type Syncer struct {
	baseURL              string
	secret               string
	interval             time.Duration
	maxStale             time.Duration
	onKillSwitchActivate HookFunc
	onKillSwitchRecover  HookFunc
	client               *http.Client
	now                  func() time.Time
	audit                *audit.Logger

	pollMu sync.Mutex // serializes SyncOnce calls so hook edge detection never races

	mu             sync.RWMutex
	hasSynced      bool
	syncVersion    int64
	killSwitch     bool
	lastSync       time.Time
	revokedLeases  map[string]struct{}
	revokedCallers map[string]struct{}
}

// New creates a new Syncer.
func New(opts Options) (*Syncer, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.ControlPlaneURL), "/")
	if baseURL == "" {
		return nil, errors.New("syncer: control plane URL is required")
	}
	if opts.NodeSyncSecret == "" {
		return nil, errors.New("syncer: node sync secret is required")
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	maxStale := opts.MaxStale
	if maxStale <= 0 {
		maxStale = DefaultMaxStale
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	onActivate := opts.OnKillSwitchActivate
	if onActivate == nil && strings.TrimSpace(opts.KillSwitchCmd) != "" {
		onActivate = shellHook(opts.KillSwitchCmd)
	}
	onRecover := opts.OnKillSwitchRecover
	if onRecover == nil && strings.TrimSpace(opts.KillSwitchRecoverCmd) != "" {
		onRecover = shellHook(opts.KillSwitchRecoverCmd)
	}

	return &Syncer{
		baseURL:              baseURL,
		secret:               opts.NodeSyncSecret,
		interval:             interval,
		maxStale:             maxStale,
		onKillSwitchActivate: onActivate,
		onKillSwitchRecover:  onRecover,
		client:               client,
		now:                  clock,
		audit:                opts.Audit,
		revokedLeases:        map[string]struct{}{},
		revokedCallers:       map[string]struct{}{},
	}, nil
}

func shellHook(cmdStr string) HookFunc {
	if pid, sig, ok := parseDirectKillCommand(cmdStr); ok {
		return func(_ context.Context) error {
			if err := syscall.Kill(pid, sig); err != nil {
				return fmt.Errorf("kill signal %v pid %d failed: %w", sig, pid, err)
			}
			return nil
		}
	}
	return func(ctx context.Context) error {
		hookCtx, cancel := context.WithTimeout(ctx, defaultHookTimeout)
		defer cancel()
		cmd := exec.CommandContext(hookCtx, "sh", "-c", cmdStr)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("hook command failed: %w (output: %s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// parseDirectKillCommand recognizes simple "kill -TERM <pid>" (and -KILL/-INT/-HUP)
// directives so container deployments (scratch/distroless with pid: "service:gost")
// can sever active tunnels without requiring /bin/sh inside the container image.
func parseDirectKillCommand(cmdStr string) (int, syscall.Signal, bool) {
	fields := strings.Fields(strings.TrimSpace(cmdStr))
	if len(fields) != 3 || fields[0] != "kill" {
		return 0, 0, false
	}
	var sig syscall.Signal
	switch strings.ToUpper(fields[1]) {
	case "-TERM", "-SIGTERM", "-15":
		sig = syscall.SIGTERM
	case "-KILL", "-SIGKILL", "-9":
		sig = syscall.SIGKILL
	case "-INT", "-SIGINT", "-2":
		sig = syscall.SIGINT
	case "-HUP", "-SIGHUP", "-1":
		sig = syscall.SIGHUP
	default:
		return 0, 0, false
	}
	pid, err := strconv.Atoi(fields[2])
	if err != nil || pid <= 0 {
		return 0, 0, false
	}
	return pid, sig, true
}

// Snapshot returns a concurrency-safe view of current control-plane state as of now.
func (s *Syncer) Snapshot(now time.Time) Snapshot {
	if now.IsZero() {
		now = s.now()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var age time.Duration
	stale := true
	if s.hasSynced {
		age = now.Sub(s.lastSync)
		if age < 0 {
			age = 0
		}
		stale = age > s.maxStale
	}

	return Snapshot{
		HasSynced:      s.hasSynced,
		SyncVersion:    s.syncVersion,
		KillSwitch:     s.killSwitch,
		LastSync:       s.lastSync,
		SyncAge:        age,
		Stale:          stale,
		revokedLeases:  s.revokedLeases,
		revokedCallers: s.revokedCallers,
	}
}

// SyncOnce performs a single poll against GET /internal/sync?since_version=<N>.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	s.pollMu.Lock()
	defer s.pollMu.Unlock()

	s.mu.RLock()
	sinceVersion := s.syncVersion
	s.mu.RUnlock()

	endpoint := fmt.Sprintf("%s/internal/sync?since_version=%d", s.baseURL, sinceVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		s.logSyncError("build_request_failed")
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.secret)
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		s.logSyncError("http_request_failed")
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	now := s.now()

	switch resp.StatusCode {
	case http.StatusNotModified:
		s.mu.Lock()
		s.hasSynced = true
		s.lastSync = now
		s.mu.Unlock()
		return nil

	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncBodyBytes+1))
		if err != nil {
			s.logSyncError("read_body_failed")
			return err
		}
		if len(body) > maxSyncBodyBytes {
			s.logSyncError("body_too_large")
			return errors.New("syncer: response body exceeds limit")
		}

		var payload syncPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			s.logSyncError("invalid_json")
			return fmt.Errorf("syncer: decode response: %w", err)
		}

		leasesSet := make(map[string]struct{}, len(payload.RevokedLeases))
		for _, id := range payload.RevokedLeases {
			if id != "" {
				leasesSet[id] = struct{}{}
			}
		}
		callersSet := make(map[string]struct{}, len(payload.RevokedCallers))
		for _, id := range payload.RevokedCallers {
			if id != "" {
				callersSet[id] = struct{}{}
			}
		}

		s.mu.Lock()
		prevKill := s.killSwitch
		s.hasSynced = true
		s.syncVersion = payload.SyncVersion
		s.killSwitch = payload.KillSwitch
		s.lastSync = now
		s.revokedLeases = leasesSet
		s.revokedCallers = callersSet
		s.mu.Unlock()

		if !prevKill && payload.KillSwitch {
			s.fireHook(ctx, "kill_switch_activated", s.onKillSwitchActivate)
		} else if prevKill && !payload.KillSwitch {
			s.fireHook(ctx, "kill_switch_recovered", s.onKillSwitchRecover)
		}
		return nil

	default:
		s.logSyncError(fmt.Sprintf("unexpected_status_%d", resp.StatusCode))
		return fmt.Errorf("syncer: unexpected HTTP status %d", resp.StatusCode)
	}
}

func (s *Syncer) fireHook(ctx context.Context, eventName string, hook HookFunc) {
	detail := "ok"
	verdict := "allow"
	if eventName == "kill_switch_activated" {
		verdict = "deny"
	}
	if hook != nil {
		if err := hook(ctx); err != nil {
			detail = "hook_error"
		}
	}
	if s.audit != nil {
		s.audit.Log(audit.Event{
			Event:   eventName,
			Verdict: verdict,
			Detail:  detail,
		})
	}
}

func (s *Syncer) logSyncError(detail string) {
	if s.audit != nil {
		s.audit.Log(audit.Event{
			Event:   "sync_error",
			Verdict: "deny",
			Detail:  detail,
		})
	}
}

// Run polls the control plane every Interval until ctx is cancelled.
func (s *Syncer) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.SyncOnce(ctx)
		}
	}
}
