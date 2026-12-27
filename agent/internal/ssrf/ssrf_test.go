package ssrf

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type stubResolver struct {
	answers map[string][]netip.Addr
	err     error
}

func (s *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.answers[host], nil
}

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		// IPv4 private / special ranges
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"10.255.255.254",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"127.12.34.56",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.0.1",
		"192.168.1.2",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		// IPv6 special / private / NAT64 / Teredo / ORCHIDv2 / 6to4 / ULA / link-local / multicast
		"::",
		"::1",
		"64:ff9b::192.168.1.1",
		"64:ff9b::93.184.216.34",
		"64:ff9b:1::1",
		"100::1",
		"2001::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2001:20::1",
		"2001:db8::1",
		"2002:c0a8:101::1",
		"2002:7f00:1::1",
		"fc00::1",
		"fd00::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
		// IPv4-mapped IPv6 bypasses
		"::ffff:192.168.1.2",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:100.64.0.1",
		"::ffff:169.254.169.254",
		"::ffff:172.16.0.1",
	}

	for _, ipStr := range blocked {
		addr, ok := ParseIPLiteral(ipStr)
		if !ok {
			t.Fatalf("failed to parse blocked test IP %q", ipStr)
		}
		if !IsBlockedAddr(addr) {
			t.Errorf("expected %q to be BLOCKED, but was allowed", ipStr)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"8.8.8.8",
		"2606:2800:220:1:248:1893:25c8:1946",
		"::ffff:93.184.216.34",
	}
	for _, ipStr := range allowed {
		addr, ok := ParseIPLiteral(ipStr)
		if !ok {
			t.Fatalf("failed to parse allowed test IP %q", ipStr)
		}
		if IsBlockedAddr(addr) {
			t.Errorf("expected %q to be ALLOWED, but was blocked", ipStr)
		}
	}
}

func TestResolveSafe(t *testing.T) {
	ctx := context.Background()
	res := &stubResolver{
		answers: map[string][]netip.Addr{
			"public.example.invalid": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
			},
			"rebind.example.invalid": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("192.168.1.10"),
			},
			"rebind-v4mapped.example.invalid": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			},
			"nat64.example.invalid": {
				netip.MustParseAddr("64:ff9b::192.168.1.1"),
			},
			"metadata.example.invalid": {
				netip.MustParseAddr("169.254.169.254"),
			},
			"empty.example.invalid": {},
		},
	}

	t.Run("public hostname allowed", func(t *testing.T) {
		got, err := ResolveSafe(ctx, res, "ip", "public.example.invalid")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(got.IPs) != 2 {
			t.Fatalf("got IPs %v, want 2", got.IPs)
		}
	})

	t.Run("ip4 filter returns only v4", func(t *testing.T) {
		got, err := ResolveSafe(ctx, res, "ip4", "public.example.invalid")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(got.IPs) != 1 || got.IPs[0] != "93.184.216.34" {
			t.Fatalf("got IPs %v", got.IPs)
		}
	})

	t.Run("mixed public+private DNS rebinding rejects ENTIRE resolution", func(t *testing.T) {
		got, err := ResolveSafe(ctx, res, "ip", "rebind.example.invalid")
		if !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("got err %v, want ErrBlockedIP", err)
		}
		if len(got.IPs) != 0 || got.BlockedIP != "192.168.1.10" {
			t.Fatalf("unexpected result: %+v", got)
		}
	})

	t.Run("mixed public+v4mapped loopback rejects ENTIRE resolution", func(t *testing.T) {
		got, err := ResolveSafe(ctx, res, "ip", "rebind-v4mapped.example.invalid")
		if !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("got err %v, want ErrBlockedIP", err)
		}
		if got.BlockedIP != "127.0.0.1" {
			t.Errorf("BlockedIP = %q, want 127.0.0.1", got.BlockedIP)
		}
	})

	t.Run("NAT64 rejected", func(t *testing.T) {
		if _, err := ResolveSafe(ctx, res, "ip", "nat64.example.invalid"); !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("got err %v, want ErrBlockedIP", err)
		}
	})

	t.Run("metadata IP rejected", func(t *testing.T) {
		if _, err := ResolveSafe(ctx, res, "ip", "metadata.example.invalid"); !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("got err %v, want ErrBlockedIP", err)
		}
	})

	t.Run("empty answer rejected", func(t *testing.T) {
		if _, err := ResolveSafe(ctx, res, "ip", "empty.example.invalid"); !errors.Is(err, ErrNoPublicIPs) {
			t.Fatalf("got err %v, want ErrNoPublicIPs", err)
		}
	})

	t.Run("direct IP literal checks", func(t *testing.T) {
		got, err := ResolveSafe(ctx, res, "ip", "93.184.216.34")
		if err != nil || len(got.IPs) != 1 || got.IPs[0] != "93.184.216.34" {
			t.Fatalf("public IP literal failed: %+v, %v", got, err)
		}
		if _, err := ResolveSafe(ctx, res, "ip", "[::ffff:192.168.1.2]"); !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("expected v4-mapped IP literal blocked, got %v", err)
		}
	})
}

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		host     string
		patterns []string
		want     bool
	}{
		{"anything.example.invalid", nil, true},
		{"anything.example.invalid", []string{}, true},
		{"example.invalid", []string{"example.invalid"}, true},
		{"EXAMPLE.INVALID.", []string{"example.invalid"}, true},
		{"sub.example.invalid", []string{"example.invalid"}, false},
		{"sub.example.invalid", []string{"*.example.invalid"}, true},
		{"a.b.example.invalid", []string{"*.example.invalid"}, true},
		{"example.invalid", []string{"*.example.invalid"}, false},
		{"evil-example.invalid", []string{"*.example.invalid"}, false},
		{".example.invalid", []string{"*.example.invalid"}, false},
		{"example.invalid", []string{"example.invalid", "*.example.invalid"}, true},
		{"sub.example.invalid", []string{"example.invalid", "*.example.invalid"}, true},
		{"other.invalid", []string{"example.invalid", "*.example.invalid"}, false},
	}

	for _, tc := range cases {
		if got := MatchDomain(tc.host, tc.patterns); got != tc.want {
			t.Errorf("MatchDomain(%q, %v) = %v, want %v", tc.host, tc.patterns, got, tc.want)
		}
	}
}
