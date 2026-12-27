package healthcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/red4711/kaze/agent/internal/audit"
)

const (
	DefaultInterval        = 300 * time.Second
	DefaultDriftMaxSyncAge = 120 * time.Second
	DefaultHTTPTimeout     = 5 * time.Second
)

var ErrInsecureURL = errors.New("healthcheck URL must use https scheme")

// Status holds strictly non-sensitive numeric counters reported to Healthchecks.io.
type Status struct {
	HasSynced    bool
	Stale        bool
	SyncAge      time.Duration
	KillSwitch   bool
	CachedLeases int
}

// Options configures a Healthchecks.io Reporter.
type Options struct {
	LivenessURL     string
	DriftURL        string
	Interval        time.Duration
	DriftMaxSyncAge time.Duration
	HTTPClient      *http.Client
	StatusProvider  func(now time.Time) Status
	Clock           func() time.Time
	Audit           *audit.Logger
}

// Reporter periodically posts scrubbed numeric counters to HTTPS Healthchecks.io endpoints.
type Reporter struct {
	livenessURL     string
	driftURL        string
	interval        time.Duration
	driftMaxSyncAge time.Duration
	client          *http.Client
	statusProvider  func(now time.Time) Status
	now             func() time.Time
	audit           *audit.Logger
}

// ValidateHTTPSURL ensures raw is a valid https:// URL with a non-empty host.
func ValidateHTTPSURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInsecureURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("%w: got scheme %q", ErrInsecureURL, u.Scheme)
	}
	return nil
}

// New creates a Reporter after enforcing HTTPS-only URLs.
func New(opts Options) (*Reporter, error) {
	liveness := strings.TrimSpace(opts.LivenessURL)
	drift := strings.TrimSpace(opts.DriftURL)
	if err := ValidateHTTPSURL(liveness); err != nil {
		return nil, fmt.Errorf("liveness url: %w", err)
	}
	if err := ValidateHTTPSURL(drift); err != nil {
		return nil, fmt.Errorf("drift url: %w", err)
	}
	if opts.StatusProvider == nil {
		return nil, errors.New("healthcheck: status provider is required")
	}

	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	driftMaxAge := opts.DriftMaxSyncAge
	if driftMaxAge <= 0 {
		driftMaxAge = DefaultDriftMaxSyncAge
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	return &Reporter{
		livenessURL:     liveness,
		driftURL:        drift,
		interval:        interval,
		driftMaxSyncAge: driftMaxAge,
		client:          client,
		statusProvider:  opts.StatusProvider,
		now:             clock,
		audit:           opts.Audit,
	}, nil
}

// Enabled reports whether at least one Healthchecks.io URL is configured.
func (r *Reporter) Enabled() bool {
	return r != nil && (r.livenessURL != "" || r.driftURL != "")
}

// FormatScrubbedBody produces a plain-text counter payload containing ZERO IPs, URLs, or secrets.
func (r *Reporter) FormatScrubbedBody(st Status) string {
	syncOK := 0
	if st.HasSynced && !st.Stale && st.SyncAge <= r.driftMaxSyncAge {
		syncOK = 1
	}
	syncAgeSec := int64(-1)
	if st.HasSynced {
		syncAgeSec = int64(st.SyncAge.Seconds())
		if syncAgeSec < 0 {
			syncAgeSec = 0
		}
	}
	killSwitch := 0
	if st.KillSwitch {
		killSwitch = 1
	}
	cached := st.CachedLeases
	if cached < 0 {
		cached = 0
	}
	return fmt.Sprintf("sync_ok=%d sync_age_s=%d kill_switch=%d cached_leases=%d",
		syncOK, syncAgeSec, killSwitch, cached)
}

// ReportOnce sends a single round of pings to configured liveness and drift URLs.
func (r *Reporter) ReportOnce(ctx context.Context) error {
	if !r.Enabled() {
		return nil
	}
	st := r.statusProvider(r.now())
	body := r.FormatScrubbedBody(st)

	var errs []error
	if r.livenessURL != "" {
		if err := r.post(ctx, r.livenessURL, body); err != nil {
			errs = append(errs, fmt.Errorf("liveness ping: %w", err))
		}
	}

	if r.driftURL != "" {
		target := r.driftURL
		unhealthy := !st.HasSynced || st.Stale || st.SyncAge > r.driftMaxSyncAge
		if unhealthy {
			target = strings.TrimRight(target, "/") + "/fail"
		}
		if err := r.post(ctx, target, body); err != nil {
			errs = append(errs, fmt.Errorf("drift ping: %w", err))
		}
	}

	return errors.Join(errs...)
}

func (r *Reporter) post(ctx context.Context, targetURL, body string) error {
	if err := ValidateHTTPSURL(targetURL); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")

	resp, err := r.client.Do(req)
	if err != nil {
		r.logPingError("request_failed")
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		r.logPingError(fmt.Sprintf("status_%d", resp.StatusCode))
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (r *Reporter) logPingError(detail string) {
	if r.audit != nil {
		r.audit.Log(audit.Event{
			Event:   "healthcheck_error",
			Verdict: "deny",
			Detail:  detail,
		})
	}
}

// Run sends periodic Healthchecks.io pings until ctx is cancelled.
func (r *Reporter) Run(ctx context.Context) {
	if !r.Enabled() {
		return
	}
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.ReportOnce(ctx)
		}
	}
}
