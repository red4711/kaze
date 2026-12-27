package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func baseEnv(t *testing.T) map[string]string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return map[string]string{
		"KAZE_CONTROL_PLANE_URL":  "https://kaze-api.example.invalid",
		"KAZE_NODE_SYNC_SECRET":   "test-node-sync-secret",
		"KAZE_ED25519_PUBKEY_B64": base64.RawURLEncoding.EncodeToString(pub),
	}
}

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaultsAndValidation(t *testing.T) {
	env := baseEnv(t)
	cfg, err := Load(nil, mapGetenv(env))
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.SyncInterval.Seconds() != DefaultSyncIntervalSec {
		t.Errorf("SyncInterval = %v", cfg.SyncInterval)
	}
	if cfg.MaxStale.Seconds() != DefaultMaxStaleSec {
		t.Errorf("MaxStale = %v", cfg.MaxStale)
	}
	if cfg.HCInterval.Seconds() != DefaultHCIntervalSec {
		t.Errorf("HCInterval = %v", cfg.HCInterval)
	}
}

func TestLoadNodeSyncSecretFile(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid 0600 file with trailing CRLF
	goodFile := filepath.Join(dir, "sync.secret")
	if err := os.WriteFile(goodFile, []byte("file-backed-sync-secret-value\r\n"), 0o600); err != nil {
		t.Fatalf("write goodFile: %v", err)
	}
	env := baseEnv(t)
	delete(env, "KAZE_NODE_SYNC_SECRET")
	env["KAZE_NODE_SYNC_SECRET_FILE"] = goodFile
	cfg, err := Load(nil, mapGetenv(env))
	if err != nil {
		t.Fatalf("Load with 0600 secret file: %v", err)
	}
	if cfg.NodeSyncSecret != "file-backed-sync-secret-value" {
		t.Fatalf("NodeSyncSecret = %q, want trimmed secret", cfg.NodeSyncSecret)
	}

	// 2. Valid 0400 read-only file
	roFile := filepath.Join(dir, "sync-ro.secret")
	if err := os.WriteFile(roFile, []byte("readonly-sync-secret\n"), 0o400); err != nil {
		t.Fatalf("write roFile: %v", err)
	}
	env["KAZE_NODE_SYNC_SECRET_FILE"] = roFile
	cfg, err = Load(nil, mapGetenv(env))
	if err != nil {
		t.Fatalf("Load with 0400 secret file: %v", err)
	}
	if cfg.NodeSyncSecret != "readonly-sync-secret" {
		t.Fatalf("NodeSyncSecret = %q", cfg.NodeSyncSecret)
	}

	// 3. Insecure 0644 file MUST be rejected
	badPermFile := filepath.Join(dir, "sync-world.secret")
	if err := os.WriteFile(badPermFile, []byte("world-readable-secret\n"), 0o644); err != nil {
		t.Fatalf("write badPermFile: %v", err)
	}
	if err := os.Chmod(badPermFile, 0o644); err != nil {
		t.Fatalf("chmod badPermFile: %v", err)
	}
	env["KAZE_NODE_SYNC_SECRET_FILE"] = badPermFile
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected 0644 secret file to be rejected")
	}

	// 4. Directory path MUST be rejected
	env["KAZE_NODE_SYNC_SECRET_FILE"] = dir
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected directory path to be rejected")
	}

	// 5. Empty file MUST be rejected
	emptyFile := filepath.Join(dir, "empty.secret")
	if err := os.WriteFile(emptyFile, []byte("\n"), 0o600); err != nil {
		t.Fatalf("write emptyFile: %v", err)
	}
	env["KAZE_NODE_SYNC_SECRET_FILE"] = emptyFile
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected empty secret file to be rejected")
	}

	// 6. Symlink to a 0600 file MUST be rejected (F-09)
	symFile := filepath.Join(dir, "sync-link.secret")
	if err := os.Symlink(goodFile, symFile); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	env["KAZE_NODE_SYNC_SECRET_FILE"] = symFile
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected symlink secret file to be rejected")
	}
}

func TestLoadControlPlaneHTTPSEnforcement(t *testing.T) {
	// F-10: plaintext http:// MUST be rejected for non-loopback control-plane hosts
	for _, bad := range []string{"http://kaze-api.example.invalid", "http://192.0.2.10:8080"} {
		env := baseEnv(t)
		env["KAZE_CONTROL_PLANE_URL"] = bad
		if _, err := Load(nil, mapGetenv(env)); err == nil {
			t.Errorf("expected non-loopback http URL %q to be rejected", bad)
		}
	}

	// Loopback http:// (local dev/interop) and public https:// MUST be allowed
	for _, good := range []string{
		"https://kaze-api.example.invalid",
		"http://127.0.0.1:8787",
		"http://localhost:8787",
		"http://[::1]:8787",
	} {
		env := baseEnv(t)
		env["KAZE_CONTROL_PLANE_URL"] = good
		if _, err := Load(nil, mapGetenv(env)); err != nil {
			t.Errorf("expected URL %q accepted, got %v", good, err)
		}
	}
}

func TestLoadLoopbackEnforcement(t *testing.T) {
	for _, badAddr := range []string{"0.0.0.0:8081", ":8081", "192.0.2.10:8081"} {
		env := baseEnv(t)
		env["KAZE_LISTEN_ADDR"] = badAddr
		if _, err := Load(nil, mapGetenv(env)); err == nil {
			t.Errorf("expected non-loopback addr %q to be rejected", badAddr)
		}

		env["KAZE_ALLOW_NON_LOOPBACK"] = "1"
		if _, err := Load(nil, mapGetenv(env)); err != nil {
			t.Errorf("expected %q allowed with KAZE_ALLOW_NON_LOOPBACK=1, got %v", badAddr, err)
		}
	}

	for _, goodAddr := range []string{"127.0.0.1:8081", "[::1]:8081", "localhost:8081"} {
		env := baseEnv(t)
		env["KAZE_LISTEN_ADDR"] = goodAddr
		if _, err := Load(nil, mapGetenv(env)); err != nil {
			t.Errorf("expected loopback addr %q accepted, got %v", goodAddr, err)
		}
	}
}

func TestLoadHealthcheckHTTPSEnforcement(t *testing.T) {
	env := baseEnv(t)
	env["KAZE_HC_LIVENESS_URL"] = "http://hc.example.invalid/ping"
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected http:// liveness URL to be rejected")
	}

	env = baseEnv(t)
	env["KAZE_HC_DRIFT_URL"] = "http://hc.example.invalid/drift"
	if _, err := Load(nil, mapGetenv(env)); err == nil {
		t.Fatalf("expected http:// drift URL to be rejected")
	}

	env = baseEnv(t)
	env["KAZE_HC_LIVENESS_URL"] = "https://hc.example.invalid/ping"
	env["KAZE_HC_DRIFT_URL"] = "https://hc.example.invalid/drift"
	if _, err := Load(nil, mapGetenv(env)); err != nil {
		t.Fatalf("expected https:// healthcheck URLs accepted, got %v", err)
	}
}
