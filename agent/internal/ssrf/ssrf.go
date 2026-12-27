package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	ErrBlockedIP      = errors.New("destination IP is blocked")
	ErrNoPublicIPs    = errors.New("no valid public IPs resolved")
	ErrInvalidNetwork = errors.New("invalid lookup network")
	ErrEmptyHost      = errors.New("empty host")
)

// blockedCIDRs contains all non-public, private, CGNAT/tailnet, loopback, link-local,
// documentation, multicast, NAT64, and reserved IPv4/IPv6 ranges that must never be dialed.
var blockedCIDRs = mustParsePrefixes([]string{
	// IPv4
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	// IPv6
	"::/128",
	"::1/128",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",    // Teredo
	"2001:20::/28", // ORCHIDv2
	"2001:db8::/32",
	"2002::/16",    // 6to4
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// Resolver resolves hostnames into IP addresses. Injectable for deterministic testing.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NewUpstreamResolver builds a Resolver targeting upstreamDNS (e.g. "192.0.2.53:53") if set,
// or the system default resolver otherwise.
func NewUpstreamResolver(upstreamDNS string) Resolver {
	upstream := strings.TrimSpace(upstreamDNS)
	if upstream == "" {
		return net.DefaultResolver
	}
	if _, _, err := net.SplitHostPort(upstream); err != nil {
		upstream = net.JoinHostPort(upstream, "53")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, upstream)
		},
	}
}

// ParseIPLiteral parses an IPv4 or IPv6 literal (stripping optional surrounding brackets).
func ParseIPLiteral(host string) (netip.Addr, bool) {
	h := strings.TrimSpace(host)
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// IsBlockedAddr returns true if addr is invalid, has an IPv6 zone identifier, or falls
// inside any blocked CIDR after unmapping IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.100.1).
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Zone() != "" {
		return true
	}
	unmapped := addr.Unmap()
	for _, p := range blockedCIDRs {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}

// ResolveResult holds the result of a safe post-DNS resolution.
type ResolveResult struct {
	IPs       []string
	BlockedIP string
}

// ResolveSafe validates an IP literal directly or resolves a hostname via resolver and enforces
// the strict all-clean rule: if ANY returned IP is blocked (DNS rebinding / mixed answer) or
// zero valid public IPs remain, the entire resolution is rejected.
func ResolveSafe(ctx context.Context, resolver Resolver, network, host string) (ResolveResult, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return ResolveResult{}, ErrEmptyHost
	}

	netType := strings.TrimSpace(network)
	if netType == "" {
		netType = "ip"
	}
	switch netType {
	case "ip", "ip4", "ip6":
	default:
		return ResolveResult{}, fmt.Errorf("%w: %q", ErrInvalidNetwork, netType)
	}

	if addr, isIP := ParseIPLiteral(h); isIP {
		unmapped := addr.Unmap()
		if IsBlockedAddr(addr) {
			return ResolveResult{BlockedIP: unmapped.String()}, ErrBlockedIP
		}
		if !matchesNetwork(unmapped, netType) {
			return ResolveResult{}, ErrNoPublicIPs
		}
		return ResolveResult{IPs: []string{unmapped.String()}}, nil
	}

	if resolver == nil {
		resolver = net.DefaultResolver
	}

	addrs, err := resolver.LookupNetIP(ctx, netType, h)
	if err != nil {
		return ResolveResult{}, err
	}
	if len(addrs) == 0 {
		return ResolveResult{}, ErrNoPublicIPs
	}

	seen := make(map[netip.Addr]struct{}, len(addrs))
	clean := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		unmapped := addr.Unmap()
		if IsBlockedAddr(addr) {
			return ResolveResult{BlockedIP: unmapped.String()}, ErrBlockedIP
		}
		if !matchesNetwork(unmapped, netType) {
			continue
		}
		if _, dup := seen[unmapped]; dup {
			continue
		}
		seen[unmapped] = struct{}{}
		clean = append(clean, unmapped.String())
	}

	if len(clean) == 0 {
		return ResolveResult{}, ErrNoPublicIPs
	}
	return ResolveResult{IPs: clean}, nil
}

func matchesNetwork(addr netip.Addr, network string) bool {
	switch network {
	case "ip4":
		return addr.Is4()
	case "ip6":
		return addr.Is6()
	default:
		return true
	}
}

// MatchDomain checks whether host matches at least one pattern in patterns.
// An empty patterns slice allows all domains.
// Exact pattern "example.com" matches only "example.com".
// Wildcard pattern "*.example.com" matches "sub.example.com" and "a.b.example.com",
// and does NOT match "example.com" or "evil-example.com".
func MatchDomain(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if len(normHost) >= 2 && normHost[0] == '[' && normHost[len(normHost)-1] == ']' {
		normHost = normHost[1 : len(normHost)-1]
	}
	if normHost == "" {
		return false
	}

	for _, rawPat := range patterns {
		pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawPat), "."))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if len(normHost) > len(suffix) && strings.HasSuffix(normHost, suffix) {
				return true
			}
			continue
		}
		if normHost == pat {
			return true
		}
	}
	return false
}
