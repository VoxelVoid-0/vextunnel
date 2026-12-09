package security

import (
	"net/netip"
	"sync"
	"time"
)

const (
	defaultAuthMaxFailures = 10
	defaultAuthBanDuration = 300 * time.Second
	defaultMaxTrackedIPs   = 65536
	maxCleanupInterval     = 60 * time.Second
)

type authAttemptEntry struct {
	failures    []time.Time
	bannedUntil time.Time
	lastSeen    time.Time
}

// AuthRateLimiter tracks per-client-IP SSH authentication failures over a
// sliding window and temporarily bans offending IPs, with bounded memory usage
// and periodic expired-entry cleanup.
type AuthRateLimiter struct {
	mu              sync.Mutex
	maxFailures     int
	window          time.Duration
	banDuration     time.Duration
	cleanupInterval time.Duration
	maxTrackedIPs   int
	now             func() time.Time
	entries         map[netip.Addr]*authAttemptEntry
	lastCleanup     time.Time
}

// NewAuthRateLimiter constructs an AuthRateLimiter using banDuration as both
// the failure sliding window and the temporary ban duration.
func NewAuthRateLimiter(maxFailures int, banDuration time.Duration) *AuthRateLimiter {
	if maxFailures <= 0 {
		maxFailures = defaultAuthMaxFailures
	}
	if banDuration <= 0 {
		banDuration = defaultAuthBanDuration
	}
	return NewAuthRateLimiterWithClock(maxFailures, banDuration, banDuration, time.Now)
}

// NewAuthRateLimiterWithClock constructs an AuthRateLimiter with explicit
// sliding window, ban duration, and clock source (useful for deterministic tests).
func NewAuthRateLimiterWithClock(maxFailures int, window, banDuration time.Duration, nowFn func() time.Time) *AuthRateLimiter {
	if maxFailures <= 0 {
		maxFailures = defaultAuthMaxFailures
	}
	if banDuration <= 0 {
		banDuration = defaultAuthBanDuration
	}
	if window <= 0 {
		window = banDuration
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	cleanupEvery := min(banDuration, maxCleanupInterval)
	if cleanupEvery <= 0 {
		cleanupEvery = time.Second
	}
	return &AuthRateLimiter{
		maxFailures:     maxFailures,
		window:          window,
		banDuration:     banDuration,
		cleanupInterval: cleanupEvery,
		maxTrackedIPs:   defaultMaxTrackedIPs,
		now:             nowFn,
		entries:         make(map[netip.Addr]*authAttemptEntry),
		lastCleanup:     nowFn(),
	}
}

// IsBanned reports whether ip is currently banned due to repeated auth failures.
func (l *AuthRateLimiter) IsBanned(ip netip.Addr) bool {
	if l == nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}

	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeCleanupLocked(now)
	entry, ok := l.entries[ip]
	if !ok {
		return false
	}
	if !entry.bannedUntil.IsZero() {
		if now.Before(entry.bannedUntil) {
			return true
		}
		entry.bannedUntil = time.Time{}
		entry.failures = pruneExpiredTimestamps(entry.failures, now.Add(-l.window))
		if len(entry.failures) == 0 {
			delete(l.entries, ip)
		}
	}
	return false
}

// RecordFailure records an authentication failure for ip, returning whether the
// IP is now banned and the current failure count within the active window.
func (l *AuthRateLimiter) RecordFailure(ip netip.Addr) (banned bool, failures int) {
	if l == nil {
		return false, 0
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false, 0
	}

	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeCleanupLocked(now)
	entry, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= l.maxTrackedIPs {
			l.cleanupLocked(now)
			if len(l.entries) >= l.maxTrackedIPs {
				l.evictOldestLocked()
			}
		}
		entry = &authAttemptEntry{}
		l.entries[ip] = entry
	}

	entry.lastSeen = now
	if !entry.bannedUntil.IsZero() && now.Before(entry.bannedUntil) {
		return true, len(entry.failures)
	}
	if !entry.bannedUntil.IsZero() {
		entry.bannedUntil = time.Time{}
	}

	entry.failures = pruneExpiredTimestamps(entry.failures, now.Add(-l.window))
	entry.failures = append(entry.failures, now)
	if len(entry.failures) >= l.maxFailures {
		entry.bannedUntil = now.Add(l.banDuration)
		entry.failures = entry.failures[:0]
		return true, l.maxFailures
	}
	return false, len(entry.failures)
}

// RecordSuccess clears any tracked failure state for ip.
func (l *AuthRateLimiter) RecordSuccess(ip netip.Addr) {
	if l == nil {
		return
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

// Cleanup evicts all expired bans and stale failure records.
func (l *AuthRateLimiter) Cleanup() {
	if l == nil {
		return
	}
	now := l.now()
	l.mu.Lock()
	l.cleanupLocked(now)
	l.mu.Unlock()
}

// Len returns the number of client IPs currently tracked by the limiter.
func (l *AuthRateLimiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	return n
}

func (l *AuthRateLimiter) maybeCleanupLocked(now time.Time) {
	if now.Sub(l.lastCleanup) < l.cleanupInterval {
		return
	}
	l.cleanupLocked(now)
}

func (l *AuthRateLimiter) cleanupLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	for ip, entry := range l.entries {
		if !entry.bannedUntil.IsZero() && now.Before(entry.bannedUntil) {
			continue
		}
		entry.bannedUntil = time.Time{}
		entry.failures = pruneExpiredTimestamps(entry.failures, cutoff)
		if len(entry.failures) == 0 {
			delete(l.entries, ip)
		}
	}
	l.lastCleanup = now
}

func (l *AuthRateLimiter) evictOldestLocked() {
	var (
		oldestIP   netip.Addr
		oldestTime time.Time
		found      bool
	)
	for ip, entry := range l.entries {
		if !found || entry.lastSeen.Before(oldestTime) {
			found = true
			oldestIP = ip
			oldestTime = entry.lastSeen
		}
	}
	if found {
		delete(l.entries, oldestIP)
	}
}

func pruneExpiredTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	rem := copy(ts, ts[idx:])
	return ts[:rem]
}
