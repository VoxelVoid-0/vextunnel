package telemetry

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicIPResolverDirectPublicNIC(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	r := NewPublicIPResolverWithOptions(func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		return []net.IP{net.ParseIP("203.0.113.99")}, nil
	}, 30*time.Minute, time.Second)

	ip, scope := r.Resolve("198.51.100.22", "vpn.example.com")
	if ip != "198.51.100.22" || scope != IPv4ScopePublic {
		t.Fatalf("Resolve(public NIC) = (%q, %q), want (198.51.100.22, public)", ip, scope)
	}
	r.Wait()
	if calls.Load() != 0 {
		t.Fatalf("expected 0 DNS lookups for direct public NIC, got %d", calls.Load())
	}
}

func TestPublicIPResolverNATNonBlockingDNSAndCache(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	gate := make(chan struct{})
	var calls atomic.Int32

	r := NewPublicIPResolverWithOptions(func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		<-gate
		return []net.IP{
			net.ParseIP("10.0.0.5"),      // private: skipped
			net.ParseIP("100.64.1.2"),    // CGNAT: skipped
			net.ParseIP("104.21.10.5"),   // Cloudflare: skipped
			net.ParseIP("203.0.113.42"),  // valid origin public IPv4
		}, nil
	}, 30*time.Minute, 2*time.Second)
	r.now = func() time.Time { return now }

	// First call MUST return immediately without blocking on gate.
	ip1, scope1 := r.Resolve("10.0.0.170", "vpn.example.com")
	if ip1 != "10.0.0.170" || scope1 != IPv4ScopePrivate {
		t.Fatalf("first Resolve = (%q, %q), want (10.0.0.170, private)", ip1, scope1)
	}

	// Second call while lookup is still in flight must NOT spawn a duplicate lookup.
	ip1b, scope1b := r.Resolve("10.0.0.170", "vpn.example.com")
	if ip1b != "10.0.0.170" || scope1b != IPv4ScopePrivate {
		t.Fatalf("in-flight Resolve = (%q, %q), want (10.0.0.170, private)", ip1b, scope1b)
	}

	close(gate)
	r.Wait()

	// Cached hit returns resolved public origin IPv4 without extra lookups.
	ip2, scope2 := r.Resolve("10.0.0.170", "vpn.example.com")
	if ip2 != "203.0.113.42" || scope2 != IPv4ScopePublic {
		t.Fatalf("cached Resolve = (%q, %q), want (203.0.113.42, public)", ip2, scope2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 DNS lookup within TTL, got %d", calls.Load())
	}

	// After TTL expiry, returns stale cached IP immediately while refreshing in background.
	now = now.Add(31 * time.Minute)
	ip3, scope3 := r.Resolve("10.0.0.170", "vpn.example.com")
	if ip3 != "203.0.113.42" || scope3 != IPv4ScopePublic {
		t.Fatalf("stale-while-revalidate Resolve = (%q, %q), want (203.0.113.42, public)", ip3, scope3)
	}
	r.Wait()
	if calls.Load() != 2 {
		t.Fatalf("expected 2nd DNS lookup after TTL expiry, got %d", calls.Load())
	}
}

func TestPublicIPResolverCloudflareProxyFallsBackToPrivate(t *testing.T) {
	t.Parallel()

	// Verify all 15 official Cloudflare IPv4 CIDRs are matched.
	cfSamples := []string{
		"173.245.48.1", "103.21.244.1", "103.22.200.1", "103.31.4.1",
		"141.101.64.1", "108.162.192.1", "190.93.240.1", "188.114.96.1",
		"197.234.240.1", "198.41.128.1", "162.158.0.1", "104.16.0.1",
		"104.24.0.1", "172.64.0.1", "131.0.72.1",
	}
	for _, sample := range cfSamples {
		if !IsCloudflareIPv4(net.ParseIP(sample)) {
			t.Fatalf("IsCloudflareIPv4(%s) = false, want true", sample)
		}
	}
	if IsCloudflareIPv4(net.ParseIP("203.0.113.42")) {
		t.Fatal("IsCloudflareIPv4(203.0.113.42) = true, want false")
	}

	var calls atomic.Int32
	r := NewPublicIPResolverWithOptions(func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		return []net.IP{
			net.ParseIP("104.21.10.5"),
			net.ParseIP("172.67.140.22"),
		}, nil
	}, 30*time.Minute, time.Second)

	ip1, scope1 := r.Resolve("10.0.0.170", "proxied.example.com")
	if ip1 != "10.0.0.170" || scope1 != IPv4ScopePrivate {
		t.Fatalf("initial Resolve = (%q, %q), want (10.0.0.170, private)", ip1, scope1)
	}
	r.Wait()

	ip2, scope2 := r.Resolve("10.0.0.170", "proxied.example.com")
	if ip2 != "10.0.0.170" || scope2 != IPv4ScopePrivate {
		t.Fatalf("post-Cloudflare Resolve = (%q, %q), want (10.0.0.170, private)", ip2, scope2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 cached DNS lookup for Cloudflare-proxied host, got %d", calls.Load())
	}
}

func TestPublicIPResolverDNSErrorAndLocalHostsFallback(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	r := NewPublicIPResolverWithOptions(func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		return nil, errors.New("lookup timeout")
	}, 30*time.Minute, time.Second)

	// Localhost and private IP literals must never trigger DNS lookups.
	for _, h := range []string{"", "localhost", "node.localhost", "box.local", "127.0.0.1", "10.0.0.1", "104.16.1.1"} {
		ip, scope := r.Resolve("10.0.0.170", h)
		if ip != "10.0.0.170" || scope != IPv4ScopePrivate {
			t.Fatalf("Resolve(10.0.0.170, %q) = (%q, %q), want (10.0.0.170, private)", h, ip, scope)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 DNS lookups for local/private/Cloudflare-literal hosts, got %d", calls.Load())
	}

	// Non-Cloudflare public IPv4 literal in public_host resolves immediately without DNS.
	ipLit, scopeLit := r.Resolve("10.0.0.170", "203.0.113.55:443")
	if ipLit != "203.0.113.55" || scopeLit != IPv4ScopePublic {
		t.Fatalf("Resolve(literal public_host) = (%q, %q), want (203.0.113.55, public)", ipLit, scopeLit)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 DNS lookups for IP literal public_host, got %d", calls.Load())
	}

	// DNS error falls back honestly to private NIC IPv4 and avoids spamming lookups.
	ipErr1, scopeErr1 := r.Resolve("10.0.0.170", "broken.example.com")
	if ipErr1 != "10.0.0.170" || scopeErr1 != IPv4ScopePrivate {
		t.Fatalf("DNS error initial Resolve = (%q, %q), want (10.0.0.170, private)", ipErr1, scopeErr1)
	}
	r.Wait()
	ipErr2, scopeErr2 := r.Resolve("10.0.0.170", "broken.example.com")
	if ipErr2 != "10.0.0.170" || scopeErr2 != IPv4ScopePrivate {
		t.Fatalf("DNS error cached Resolve = (%q, %q), want (10.0.0.170, private)", ipErr2, scopeErr2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 cached failed DNS lookup, got %d", calls.Load())
	}

	// Empty NIC + empty public_host returns empty scope.
	ipEmpty, scopeEmpty := r.Resolve("", "")
	if ipEmpty != "" || scopeEmpty != "" {
		t.Fatalf("Resolve(empty, empty) = (%q, %q), want empty", ipEmpty, scopeEmpty)
	}
	if got := ClassifyIPv4Scope("198.51.100.10"); got != IPv4ScopePublic {
		t.Fatalf("ClassifyIPv4Scope(public) = %q", got)
	}
	if got := ClassifyIPv4Scope("10.0.0.170"); got != IPv4ScopePrivate {
		t.Fatalf("ClassifyIPv4Scope(private) = %q", got)
	}
	if got := ClassifyIPv4Scope(""); got != "" {
		t.Fatalf("ClassifyIPv4Scope(empty) = %q", got)
	}
}
