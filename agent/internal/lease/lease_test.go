package lease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func generateKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func TestParseEd25519PublicKey(t *testing.T) {
	pub, _ := generateKeyPair(t)
	spki := append(append([]byte(nil), spkiEd25519Prefix...), pub...)

	cases := []struct {
		name    string
		encoded string
		wantErr bool
	}{
		{"raw std padded", base64.StdEncoding.EncodeToString(pub), false},
		{"raw std unpadded", base64.RawStdEncoding.EncodeToString(pub), false},
		{"raw url padded", base64.URLEncoding.EncodeToString(pub), false},
		{"raw url unpadded", base64.RawURLEncoding.EncodeToString(pub), false},
		{"spki std padded", base64.StdEncoding.EncodeToString(spki), false},
		{"spki url unpadded", base64.RawURLEncoding.EncodeToString(spki), false},
		{"empty", "", true},
		{"invalid base64", "!!!not-base64!!!", true},
		{"wrong length", base64.RawURLEncoding.EncodeToString(make([]byte, 16)), true},
		{"bad spki prefix", base64.StdEncoding.EncodeToString(append(make([]byte, 12), pub...)), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseEd25519PublicKey(tc.encoded)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got key len %d", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, pub) {
				t.Fatalf("decoded pubkey mismatch")
			}
		})
	}
}

func TestVerifierVerify(t *testing.T) {
	pub, priv := generateKeyPair(t)
	_, otherPriv := generateKeyPair(t)

	v, err := NewVerifier(pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	now := time.Unix(1766780100, 0).UTC()

	validPayload := Payload{
		LeaseID:        "abc123def456",
		CallerID:       "clr00001",
		IssuedAt:       now.Unix() - 10,
		ExpiresAt:      now.Unix() + 900,
		AllowHTTP80:    1,
		AllowedDomains: []string{"API.Example.Invalid.", "*.sub.example.invalid"},
	}
	validToken, err := SignToken(priv, validPayload)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	pol, err := v.Verify("l_abc123def456", validToken, now)
	if err != nil {
		t.Fatalf("Verify valid token failed: %v", err)
	}
	if pol.CallerID != "clr00001" || pol.LeaseID != "abc123def456" || !pol.AllowHTTP80 {
		t.Fatalf("unexpected policy: %+v", pol)
	}
	if pol.ClientID() != "clr00001:abc123def456" {
		t.Errorf("ClientID = %q", pol.ClientID())
	}
	if len(pol.AllowedDomains) != 2 || pol.AllowedDomains[0] != "api.example.invalid" || pol.AllowedDomains[1] != "*.sub.example.invalid" {
		t.Errorf("unexpected normalized domains: %v", pol.AllowedDomains)
	}

	t.Run("omitted dom means unrestricted", func(t *testing.T) {
		rawJSON := fmt.Sprintf(`{"lid":"les001","cid":"clr001","iat":%d,"exp":%d,"p80":0}`, now.Unix()-5, now.Unix()+600)
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
		sig := ed25519.Sign(priv, []byte("v1."+payloadB64))
		tok := "v1." + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig)

		got, err := v.Verify("l_les001", tok, now)
		if err != nil {
			t.Fatalf("verify omitted dom: %v", err)
		}
		if got.AllowHTTP80 || len(got.AllowedDomains) != 0 {
			t.Errorf("unexpected policy: %+v", got)
		}
	})

	t.Run("wrong username", func(t *testing.T) {
		if _, err := v.Verify("l_different", validToken, now); !errors.Is(err, ErrUsernameMismatch) {
			t.Fatalf("got err %v, want ErrUsernameMismatch", err)
		}
	})

	t.Run("missing l_ prefix", func(t *testing.T) {
		if _, err := v.Verify("abc123def456", validToken, now); !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("got err %v, want ErrInvalidUsername", err)
		}
	})

	t.Run("wrong signing key", func(t *testing.T) {
		badTok, _ := SignToken(otherPriv, validPayload)
		if _, err := v.Verify("l_abc123def456", badTok, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got err %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered payload", func(t *testing.T) {
		tampered := validPayload
		tampered.AllowHTTP80 = 0
		b, _ := json.Marshal(tampered)
		parts := bytes.Split([]byte(validToken), []byte("."))
		tok := "v1." + base64.RawURLEncoding.EncodeToString(b) + "." + string(parts[2])
		if _, err := v.Verify("l_abc123def456", tok, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got err %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("expired at exact boundary", func(t *testing.T) {
		atExp := time.Unix(validPayload.ExpiresAt, 0).UTC()
		if _, err := v.Verify("l_abc123def456", validToken, atExp); !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("got err %v, want ErrLeaseExpired", err)
		}
	})

	t.Run("clock skew within 60s allowed", func(t *testing.T) {
		p := validPayload
		p.IssuedAt = now.Unix() + 60
		p.ExpiresAt = now.Unix() + 900
		tok, _ := SignToken(priv, p)
		if _, err := v.Verify("l_"+p.LeaseID, tok, now); err != nil {
			t.Fatalf("expected 60s skew allowed, got %v", err)
		}
	})

	t.Run("clock skew beyond 60s rejected", func(t *testing.T) {
		p := validPayload
		p.IssuedAt = now.Unix() + 61
		p.ExpiresAt = now.Unix() + 900
		tok, _ := SignToken(priv, p)
		if _, err := v.Verify("l_"+p.LeaseID, tok, now); !errors.Is(err, ErrLeaseNotYetValid) {
			t.Fatalf("got err %v, want ErrLeaseNotYetValid", err)
		}
	})

	t.Run("invalid p80 value rejected", func(t *testing.T) {
		p := validPayload
		p.AllowHTTP80 = 2
		tok, _ := SignToken(priv, p)
		if _, err := v.Verify("l_"+p.LeaseID, tok, now); !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("got err %v, want ErrInvalidPayload", err)
		}
	})
}

func TestPolicyCacheBoundedAndConcurrent(t *testing.T) {
	now := time.Unix(1766780100, 0).UTC()
	cache := NewPolicyCache(2)

	cache.Set("c1:l1", Policy{CallerID: "c1", LeaseID: "l1", ExpiresAt: now.Add(10 * time.Second)}, now)
	cache.Set("c1:l2", Policy{CallerID: "c1", LeaseID: "l2", ExpiresAt: now.Add(30 * time.Second)}, now)
	if got := cache.Count(now); got != 2 {
		t.Fatalf("count = %d, want 2", got)
	}

	// Inserting 3rd should evict earliest-expiring (c1:l1).
	cache.Set("c1:l3", Policy{CallerID: "c1", LeaseID: "l3", ExpiresAt: now.Add(60 * time.Second)}, now)
	if _, ok := cache.Get("c1:l1", now); ok {
		t.Errorf("expected c1:l1 evicted")
	}
	if _, ok := cache.Get("c1:l2", now); !ok {
		t.Errorf("expected c1:l2 retained")
	}
	if _, ok := cache.Get("c1:l3", now); !ok {
		t.Errorf("expected c1:l3 retained")
	}

	// Advancing past c1:l2 expiry removes it lazily.
	later := now.Add(31 * time.Second)
	if _, ok := cache.Get("c1:l2", later); ok {
		t.Errorf("expected expired c1:l2 rejected")
	}
	if got := cache.Count(later); got != 1 {
		t.Errorf("count after expiry = %d, want 1", got)
	}

	// Concurrent stress test for -race detector.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				key := fmt.Sprintf("c%d:l%d", id, j)
				cache.Set(key, Policy{CallerID: "c", LeaseID: "l", ExpiresAt: now.Add(time.Duration(j+1) * time.Second)}, now)
				_, _ = cache.Get(key, now)
				_ = cache.Count(now)
			}
		}(i)
	}
	wg.Wait()
}
