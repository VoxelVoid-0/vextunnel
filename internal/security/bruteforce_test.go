package security

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestAuthRateLimiterBanUnbanAndSuccessReset(t *testing.T) {
	t.Parallel()

	var (
		mu  sync.Mutex
		now = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	limiter := NewAuthRateLimiterWithClock(3, 60*time.Second, 300*time.Second, clock)
	ip := netip.MustParseAddr("198.51.100.25")
	mappedIP := netip.MustParseAddr("::ffff:198.51.100.25")

	if limiter.IsBanned(ip) {
		t.Fatal("fresh IP should not be banned")
	}

	banned, count := limiter.RecordFailure(ip)
	if banned || count != 1 {
		t.Fatalf("failure 1 = (%v, %d), want (false, 1)", banned, count)
	}
	banned, count = limiter.RecordFailure(mappedIP)
	if banned || count != 2 {
		t.Fatalf("failure 2 = (%v, %d), want (false, 2)", banned, count)
	}
	banned, count = limiter.RecordFailure(ip)
	if !banned || count != 3 {
		t.Fatalf("failure 3 = (%v, %d), want (true, 3)", banned, count)
	}
	if !limiter.IsBanned(ip) || !limiter.IsBanned(mappedIP) {
		t.Fatal("IP should be banned across both IPv4 and IPv4-mapped forms")
	}

	// Still banned before banDuration expires.
	advance(299 * time.Second)
	if !limiter.IsBanned(ip) {
		t.Fatal("IP should remain banned at 299s")
	}

	// Unbanned once banDuration elapses.
	advance(2 * time.Second)
	if limiter.IsBanned(ip) {
		t.Fatal("IP should be unbanned after 301s")
	}
	if limiter.Len() != 0 {
		t.Fatalf("Len() = %d, want 0 after expired ban cleanup", limiter.Len())
	}

	// RecordSuccess clears accumulated failures before ban threshold.
	limiter.RecordFailure(ip)
	limiter.RecordFailure(ip)
	limiter.RecordSuccess(ip)
	if limiter.Len() != 0 {
		t.Fatalf("Len() = %d after RecordSuccess, want 0", limiter.Len())
	}
	banned, count = limiter.RecordFailure(ip)
	if banned || count != 1 {
		t.Fatalf("failure after reset = (%v, %d), want (false, 1)", banned, count)
	}
}

func TestAuthRateLimiterSlidingWindowAndCleanup(t *testing.T) {
	t.Parallel()

	var (
		mu  sync.Mutex
		now = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	limiter := NewAuthRateLimiterWithClock(3, 30*time.Second, 120*time.Second, clock)
	ip := netip.MustParseAddr("203.0.113.10")

	limiter.RecordFailure(ip)
	limiter.RecordFailure(ip)
	advance(31 * time.Second)
	// Earlier failures expired from sliding window, so next failure starts at 1.
	banned, count := limiter.RecordFailure(ip)
	if banned || count != 1 {
		t.Fatalf("post-window failure = (%v, %d), want (false, 1)", banned, count)
	}

	// Populate many ephemeral IPs, advance past window, and verify automatic cleanup.
	for i := 1; i <= 200; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		limiter.RecordFailure(addr)
	}
	if limiter.Len() < 200 {
		t.Fatalf("Len() = %d, want >= 200", limiter.Len())
	}

	advance(65 * time.Second)
	// Next call triggers periodic sweep and removes all expired entries.
	_ = limiter.IsBanned(netip.MustParseAddr("203.0.113.99"))
	if limiter.Len() != 0 {
		t.Fatalf("Len() = %d after automatic cleanup, want 0", limiter.Len())
	}
}

func TestIsTorrentPortAndUDPPolicy(t *testing.T) {
	t.Parallel()

	pubIP := netip.MustParseAddr("1.1.1.1")
	for port := uint16(6881); port <= 6889; port++ {
		if !IsTorrentPort(port) {
			t.Fatalf("IsTorrentPort(%d) = false, want true", port)
		}
		if err := ValidateUDPTargetWithPolicy(pubIP, port, true); err == nil {
			t.Fatalf("ValidateUDPTargetWithPolicy(blockTorrent=true, %d) succeeded, want error", port)
		}
		if err := ValidateUDPTargetWithPolicy(pubIP, port, false); err != nil {
			t.Fatalf("ValidateUDPTargetWithPolicy(blockTorrent=false, %d) = %v, want nil", port, err)
		}
	}
	if !IsTorrentPort(6969) {
		t.Fatal("IsTorrentPort(6969) = false, want true")
	}
	if IsTorrentPort(443) {
		t.Fatal("IsTorrentPort(443) = true, want false")
	}
	if err := ValidateUDPTargetWithPolicy(pubIP, 6969, true); err == nil {
		t.Fatal("ValidateUDPTargetWithPolicy(blockTorrent=true, 6969) succeeded, want error")
	}
}
