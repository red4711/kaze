package lease

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// UsernamePrefix is the required prefix for lease proxy usernames.
	UsernamePrefix = "l_"
	// TokenVersion is the supported lease password version prefix.
	TokenVersion = "v1"
	// MaxClockSkewSeconds is the maximum future iat tolerance when verifying leases.
	MaxClockSkewSeconds = 60
	// DefaultMaxCachedLeases is the default upper bound for the in-memory lease policy cache.
	DefaultMaxCachedLeases = 10000
)

var (
	// spkiEd25519Prefix is the 12-byte ASN.1 DER SubjectPublicKeyInfo header for Ed25519.
	spkiEd25519Prefix, _ = hex.DecodeString("302a300506032b6570032100")

	ErrInvalidPublicKey   = errors.New("invalid ed25519 public key")
	ErrInvalidUsername    = errors.New("invalid lease username")
	ErrInvalidTokenFormat = errors.New("invalid lease token format")
	ErrInvalidSignature   = errors.New("invalid lease signature")
	ErrInvalidPayload     = errors.New("invalid lease payload")
	ErrUsernameMismatch   = errors.New("lease username does not match payload")
	ErrLeaseExpired       = errors.New("lease expired")
	ErrLeaseNotYetValid   = errors.New("lease issued in the future")
)

// Payload is the signed compact JSON payload inside a v1 lease password.
type Payload struct {
	LeaseID        string   `json:"lid"`
	CallerID       string   `json:"cid"`
	IssuedAt       int64    `json:"iat"`
	ExpiresAt      int64    `json:"exp"`
	AllowHTTP80    int      `json:"p80"`
	AllowedDomains []string `json:"dom,omitempty"`
}

// Policy holds the verified, normalized policy for an authenticated lease.
type Policy struct {
	CallerID       string
	LeaseID        string
	AllowHTTP80    bool
	AllowedDomains []string
	ExpiresAt      time.Time
}

// ClientID returns the canonical "<caller_id>:<lease_id>" identifier propagated through GOST.
func (p Policy) ClientID() string {
	return p.CallerID + ":" + p.LeaseID
}

// ParseEd25519PublicKey decodes an Ed25519 public key from base64 or base64url (padded or unpadded).
// It accepts either a 32-byte raw public key or a 44-byte SPKI DER-encoded public key.
func ParseEd25519PublicKey(encoded string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, fmt.Errorf("%w: empty value", ErrInvalidPublicKey)
	}

	raw, err := decodeBase64Flexible(s)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode failed: %v", ErrInvalidPublicKey, err)
	}

	switch len(raw) {
	case ed25519.PublicKeySize:
		out := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(out, raw)
		return out, nil
	case ed25519.PublicKeySize + len(spkiEd25519Prefix):
		if !bytes.HasPrefix(raw, spkiEd25519Prefix) {
			return nil, fmt.Errorf("%w: unrecognized 44-byte SPKI prefix", ErrInvalidPublicKey)
		}
		out := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(out, raw[len(spkiEd25519Prefix):])
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unexpected decoded length %d (want 32 or 44)", ErrInvalidPublicKey, len(raw))
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	var lastErr error
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}

// Verifier cryptographically verifies Ed25519-signed v1 proxy lease credentials.
type Verifier struct {
	pubKey ed25519.PublicKey
}

// NewVerifier creates a Verifier with the given 32-byte Ed25519 public key.
func NewVerifier(pubKey ed25519.PublicKey) (*Verifier, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidPublicKey, len(pubKey))
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pubKey)
	return &Verifier{pubKey: cp}, nil
}

// Verify checks the lease username, v1 token format, Ed25519 signature, payload fields, and TTL window.
func (v *Verifier) Verify(username, password string, now time.Time) (Policy, error) {
	if !strings.HasPrefix(username, UsernamePrefix) || len(username) <= len(UsernamePrefix) {
		return Policy{}, ErrInvalidUsername
	}

	parts := strings.Split(password, ".")
	if len(parts) != 3 || parts[0] != TokenVersion || parts[1] == "" || parts[2] == "" {
		return Policy{}, ErrInvalidTokenFormat
	}
	payloadB64 := parts[1]
	sigB64 := parts[2]

	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Policy{}, ErrInvalidTokenFormat
	}

	signingInput := []byte(TokenVersion + "." + payloadB64)
	if !ed25519.Verify(v.pubKey, signingInput, sig) {
		return Policy{}, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(payloadB64)
	if err != nil {
		return Policy{}, ErrInvalidPayload
	}

	var p Payload
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return Policy{}, ErrInvalidPayload
	}

	if p.LeaseID == "" || p.CallerID == "" {
		return Policy{}, ErrInvalidPayload
	}
	if username != UsernamePrefix+p.LeaseID {
		return Policy{}, ErrUsernameMismatch
	}
	if p.AllowHTTP80 != 0 && p.AllowHTTP80 != 1 {
		return Policy{}, ErrInvalidPayload
	}
	if p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt {
		return Policy{}, ErrInvalidPayload
	}

	nowUnix := now.Unix()
	if nowUnix >= p.ExpiresAt {
		return Policy{}, ErrLeaseExpired
	}
	if p.IssuedAt > nowUnix+MaxClockSkewSeconds {
		return Policy{}, ErrLeaseNotYetValid
	}

	var domains []string
	if len(p.AllowedDomains) > 0 {
		domains = make([]string, 0, len(p.AllowedDomains))
		for _, d := range p.AllowedDomains {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if norm == "" {
				return Policy{}, ErrInvalidPayload
			}
			domains = append(domains, norm)
		}
	}

	return Policy{
		CallerID:       p.CallerID,
		LeaseID:        p.LeaseID,
		AllowHTTP80:    p.AllowHTTP80 == 1,
		AllowedDomains: domains,
		ExpiresAt:      time.Unix(p.ExpiresAt, 0).UTC(),
	}, nil
}

// SignToken signs a Payload into a v1.<payload_b64url>.<sig_b64url> password string.
// Provided for tests and tooling; kaze-agent itself holds only the public key.
func SignToken(priv ed25519.PrivateKey, p Payload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(b)
	signingInput := TokenVersion + "." + payloadB64
	sig := ed25519.Sign(priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64, nil
}

// PolicyCache is a bounded, concurrency-safe TTL map from GOST client ID ("<cid>:<lid>") to Policy.
type PolicyCache struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[string]Policy
}

// NewPolicyCache constructs a PolicyCache bounded to maxEntries (defaults to DefaultMaxCachedLeases if <= 0).
func NewPolicyCache(maxEntries int) *PolicyCache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCachedLeases
	}
	return &PolicyCache{
		maxEntries: maxEntries,
		entries:    make(map[string]Policy),
	}
}

// Set inserts or updates a lease policy, evicting expired entries (and earliest-expiring if full).
func (c *PolicyCache) Set(clientID string, pol Policy, now time.Time) {
	if clientID == "" || !now.Before(pol.ExpiresAt) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[clientID]; !exists && len(c.entries) >= c.maxEntries {
		// First sweep all expired entries.
		for k, v := range c.entries {
			if !now.Before(v.ExpiresAt) {
				delete(c.entries, k)
			}
		}
		// If still at capacity, evict the entry expiring soonest.
		if len(c.entries) >= c.maxEntries {
			var evictKey string
			var earliest time.Time
			first := true
			for k, v := range c.entries {
				if first || v.ExpiresAt.Before(earliest) {
					evictKey = k
					earliest = v.ExpiresAt
					first = false
				}
			}
			if !first {
				delete(c.entries, evictKey)
			}
		}
	}

	c.entries[clientID] = pol
}

// Get retrieves an unexpired Policy for clientID. Expired entries are lazily deleted.
func (c *PolicyCache) Get(clientID string, now time.Time) (Policy, bool) {
	if clientID == "" {
		return Policy{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	pol, ok := c.entries[clientID]
	if !ok {
		return Policy{}, false
	}
	if !now.Before(pol.ExpiresAt) {
		delete(c.entries, clientID)
		return Policy{}, false
	}
	return pol, true
}

// Count returns the number of unexpired cached leases, sweeping expired entries.
func (c *PolicyCache) Count(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, v := range c.entries {
		if !now.Before(v.ExpiresAt) {
			delete(c.entries, k)
		}
	}
	return len(c.entries)
}
