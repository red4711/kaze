package config

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/red4711/kaze/agent/internal/healthcheck"
	"github.com/red4711/kaze/agent/internal/lease"
)

const (
	DefaultListenAddr      = "127.0.0.1:8081"
	DefaultSyncIntervalSec = 10
	DefaultMaxStaleSec     = 300
	DefaultHCIntervalSec   = 300
)

// Config holds validated runtime settings for kaze-agent.
type Config struct {
	ListenAddr           string
	AllowNonLoopback     bool
	ControlPlaneURL      string
	NodeSyncSecret       string
	Ed25519PubKeyB64     string
	Ed25519PubKey        ed25519.PublicKey
	SyncInterval         time.Duration
	MaxStale             time.Duration
	UpstreamDNS          string
	KillSwitchCmd        string
	KillSwitchRecoverCmd string
	HCLivenessURL        string
	HCDriftURL           string
	HCInterval           time.Duration
	MaxCachedLeases      int
}

// ReadSecretFile opens a secret file atomically with O_NOFOLLOW (rejecting symlinks and
// eliminating stat/open TOCTOU races), enforces regular-file and 0600/0400 permissions on
// the open fd (unless the path lives under /run/secrets/), and returns trimmed contents.
func ReadSecretFile(filePath string) (string, error) {
	linfo, err := os.Lstat(filePath)
	if err != nil {
		return "", fmt.Errorf("lstat secret file %q: %w", filePath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("secret path %q must not be a symlink", filePath)
	}
	fd, err := syscall.Open(filePath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open secret file %q: %w", filePath, err)
	}
	f := os.NewFile(uintptr(fd), filePath)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("fstat secret file %q: %w", filePath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("secret path %q is not a regular file", filePath)
	}
	if !strings.HasPrefix(filePath, "/run/secrets/") {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			return "", fmt.Errorf("secret file %q has insecure permissions %#o (expected 0600 or 0400)", filePath, perm)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read secret file %q: %w", filePath, err)
	}
	secret := strings.TrimRight(string(raw), "\r\n")
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("secret file %q is empty", filePath)
	}
	return secret, nil
}

// Load parses configuration from environment variables with optional CLI flag overrides
// and validates all security invariants (loopback bind, Ed25519 pubkey, HTTPS healthchecks).
func Load(args []string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	listenAddr := envString(getenv, "KAZE_LISTEN_ADDR", DefaultListenAddr)
	allowNonLoopback := envBool(getenv, "KAZE_ALLOW_NON_LOOPBACK", false)
	controlPlaneURL := envString(getenv, "KAZE_CONTROL_PLANE_URL", "")
	nodeSyncSecretFile := envString(getenv, "KAZE_NODE_SYNC_SECRET_FILE", "")
	nodeSyncSecret := ""
	if nodeSyncSecretFile != "" {
		secret, err := ReadSecretFile(nodeSyncSecretFile)
		if err != nil {
			return nil, fmt.Errorf("KAZE_NODE_SYNC_SECRET_FILE: %w", err)
		}
		nodeSyncSecret = secret
	} else {
		nodeSyncSecret = strings.TrimRight(getenv("KAZE_NODE_SYNC_SECRET"), "\r\n")
	}
	pubKeyB64 := envString(getenv, "KAZE_ED25519_PUBKEY_B64", "")
	syncIntervalSec, err := envInt(getenv, "KAZE_SYNC_INTERVAL_SEC", DefaultSyncIntervalSec)
	if err != nil {
		return nil, fmt.Errorf("KAZE_SYNC_INTERVAL_SEC: %w", err)
	}
	maxStaleSec, err := envInt(getenv, "KAZE_MAX_STALE_SEC", DefaultMaxStaleSec)
	if err != nil {
		return nil, fmt.Errorf("KAZE_MAX_STALE_SEC: %w", err)
	}
	upstreamDNS := envString(getenv, "KAZE_UPSTREAM_DNS", "")
	killSwitchCmd := envString(getenv, "KAZE_KILL_SWITCH_CMD", "")
	killSwitchRecoverCmd := envString(getenv, "KAZE_KILL_SWITCH_RECOVER_CMD", "")
	hcLivenessURL := envString(getenv, "KAZE_HC_LIVENESS_URL", "")
	hcDriftURL := envString(getenv, "KAZE_HC_DRIFT_URL", "")
	hcIntervalSec, err := envInt(getenv, "KAZE_HC_INTERVAL_SEC", DefaultHCIntervalSec)
	if err != nil {
		return nil, fmt.Errorf("KAZE_HC_INTERVAL_SEC: %w", err)
	}
	maxCachedLeases, err := envInt(getenv, "KAZE_MAX_CACHED_LEASES", lease.DefaultMaxCachedLeases)
	if err != nil {
		return nil, fmt.Errorf("KAZE_MAX_CACHED_LEASES: %w", err)
	}

	fs := flag.NewFlagSet("kaze-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&listenAddr, "listen", listenAddr, "Loopback listen address (host:port)")
	fs.BoolVar(&allowNonLoopback, "allow-non-loopback", allowNonLoopback, "Allow binding non-loopback address")
	fs.StringVar(&controlPlaneURL, "control-plane-url", controlPlaneURL, "Control plane base URL")
	fs.IntVar(&syncIntervalSec, "sync-interval-sec", syncIntervalSec, "Control plane sync poll interval in seconds")
	fs.IntVar(&maxStaleSec, "max-stale-sec", maxStaleSec, "Maximum sync staleness in seconds before fail-closed")
	fs.StringVar(&upstreamDNS, "upstream-dns", upstreamDNS, "Optional upstream DNS server (host:port)")
	fs.StringVar(&killSwitchCmd, "kill-switch-cmd", killSwitchCmd, "Optional shell command on kill-switch activation")
	fs.StringVar(&killSwitchRecoverCmd, "kill-switch-recover-cmd", killSwitchRecoverCmd, "Optional shell command on kill-switch recovery")
	fs.StringVar(&hcLivenessURL, "hc-liveness-url", hcLivenessURL, "Optional HTTPS Healthchecks.io liveness URL")
	fs.StringVar(&hcDriftURL, "hc-drift-url", hcDriftURL, "Optional HTTPS Healthchecks.io drift URL")
	fs.IntVar(&hcIntervalSec, "hc-interval-sec", hcIntervalSec, "Healthchecks.io ping interval in seconds")
	fs.IntVar(&maxCachedLeases, "max-cached-leases", maxCachedLeases, "Maximum cached lease policies in memory")

	// Intentionally do NOT expose --node-sync-secret on CLI argv to prevent secret exposure via ps.
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	cfg := &Config{
		ListenAddr:           strings.TrimSpace(listenAddr),
		AllowNonLoopback:     allowNonLoopback,
		ControlPlaneURL:      strings.TrimRight(strings.TrimSpace(controlPlaneURL), "/"),
		NodeSyncSecret:       nodeSyncSecret,
		Ed25519PubKeyB64:     strings.TrimSpace(pubKeyB64),
		SyncInterval:         time.Duration(syncIntervalSec) * time.Second,
		MaxStale:             time.Duration(maxStaleSec) * time.Second,
		UpstreamDNS:          strings.TrimSpace(upstreamDNS),
		KillSwitchCmd:        strings.TrimSpace(killSwitchCmd),
		KillSwitchRecoverCmd: strings.TrimSpace(killSwitchRecoverCmd),
		HCLivenessURL:        strings.TrimSpace(hcLivenessURL),
		HCDriftURL:           strings.TrimSpace(hcDriftURL),
		HCInterval:           time.Duration(hcIntervalSec) * time.Second,
		MaxCachedLeases:      maxCachedLeases,
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks all configuration fields and parses the Ed25519 public key.
func (c *Config) Validate() error {
	loopback, err := IsLoopbackListenAddr(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid KAZE_LISTEN_ADDR %q: %w", c.ListenAddr, err)
	}
	if !loopback && !c.AllowNonLoopback {
		return fmt.Errorf("refusing non-loopback listen address %q (set KAZE_ALLOW_NON_LOOPBACK=1 to override)", c.ListenAddr)
	}

	if c.ControlPlaneURL == "" {
		return errors.New("KAZE_CONTROL_PLANE_URL is required")
	}
	cpURL, err := url.Parse(c.ControlPlaneURL)
	if err != nil || (cpURL.Scheme != "https" && cpURL.Scheme != "http") || cpURL.Host == "" {
		return fmt.Errorf("invalid KAZE_CONTROL_PLANE_URL %q", c.ControlPlaneURL)
	}
	if cpURL.Scheme == "http" && !isLoopbackHostname(cpURL.Hostname()) {
		return fmt.Errorf("KAZE_CONTROL_PLANE_URL must use https:// for non-loopback host %q", cpURL.Hostname())
	}

	if c.NodeSyncSecret == "" {
		return errors.New("KAZE_NODE_SYNC_SECRET or KAZE_NODE_SYNC_SECRET_FILE is required")
	}

	pubKey, err := lease.ParseEd25519PublicKey(c.Ed25519PubKeyB64)
	if err != nil {
		return fmt.Errorf("KAZE_ED25519_PUBKEY_B64: %w", err)
	}
	c.Ed25519PubKey = pubKey

	if c.SyncInterval < time.Second {
		return errors.New("KAZE_SYNC_INTERVAL_SEC must be >= 1")
	}
	if c.MaxStale < time.Second {
		return errors.New("KAZE_MAX_STALE_SEC must be >= 1")
	}
	if c.HCInterval < time.Second {
		return errors.New("KAZE_HC_INTERVAL_SEC must be >= 1")
	}
	if c.MaxCachedLeases < 1 {
		return errors.New("KAZE_MAX_CACHED_LEASES must be >= 1")
	}

	if err := healthcheck.ValidateHTTPSURL(c.HCLivenessURL); err != nil {
		return fmt.Errorf("KAZE_HC_LIVENESS_URL: %w", err)
	}
	if err := healthcheck.ValidateHTTPSURL(c.HCDriftURL); err != nil {
		return fmt.Errorf("KAZE_HC_DRIFT_URL: %w", err)
	}

	return nil
}

// IsLoopbackListenAddr validates host:port syntax and reports whether host is strictly loopback.
func IsLoopbackListenAddr(addr string) (bool, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return false, fmt.Errorf("invalid port %q", portStr)
	}
	return isLoopbackHostname(host), nil
}

func isLoopbackHostname(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

func envString(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(getenv func(string) string, key string, def bool) bool {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def
	}
	return v == "1" || strings.EqualFold(v, "true")
}

func envInt(getenv func(string) string, key string, def int) (int, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", v)
	}
	return n, nil
}
