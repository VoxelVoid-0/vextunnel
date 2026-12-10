package portal

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultRateLimitPerMin = 30
	rateLimitWindow        = time.Minute
	maxTrackedPortalIPs    = 16384
)

type ipWindow struct {
	hits     []time.Time
	lastSeen time.Time
}

// ipLimiter enforces a per-IP sliding 1-minute request rate limit with bounded memory.
type ipLimiter struct {
	mu      sync.Mutex
	limit   int
	now     func() time.Time
	entries map[netip.Addr]*ipWindow
}

func newIPLimiter(limitPerMin int, nowFn func() time.Time) *ipLimiter {
	if limitPerMin <= 0 {
		limitPerMin = defaultRateLimitPerMin
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ipLimiter{
		limit:   limitPerMin,
		now:     nowFn,
		entries: make(map[netip.Addr]*ipWindow),
	}
}

func (l *ipLimiter) Allow(ip netip.Addr) bool {
	if l == nil {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}

	now := l.now()
	cutoff := now.Add(-rateLimitWindow)

	l.mu.Lock()
	defer l.mu.Unlock()

	w, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= maxTrackedPortalIPs {
			l.pruneLocked(cutoff)
			if len(l.entries) >= maxTrackedPortalIPs {
				l.evictOldestLocked()
			}
		}
		w = &ipWindow{}
		l.entries[ip] = w
	}

	w.lastSeen = now
	w.hits = pruneOldHits(w.hits, cutoff)
	if len(w.hits) >= l.limit {
		return false
	}
	w.hits = append(w.hits, now)
	return true
}

func (l *ipLimiter) pruneLocked(cutoff time.Time) {
	for ip, w := range l.entries {
		w.hits = pruneOldHits(w.hits, cutoff)
		if len(w.hits) == 0 {
			delete(l.entries, ip)
		}
	}
}

func (l *ipLimiter) evictOldestLocked() {
	var (
		oldestIP netip.Addr
		oldestTS time.Time
		found    bool
	)
	for ip, w := range l.entries {
		if !found || w.lastSeen.Before(oldestTS) {
			found = true
			oldestIP = ip
			oldestTS = w.lastSeen
		}
	}
	if found {
		delete(l.entries, oldestIP)
	}
}

func pruneOldHits(hits []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(hits) && hits[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return hits
	}
	n := copy(hits, hits[idx:])
	return hits[:n]
}

// resolveClientIP extracts the real client IP for portal requests.
// CF-Connecting-IP is trusted ONLY when the direct TCP peer is loopback
// (i.e. local cloudflared tunnel daemon) or belongs to Cloudflare's IPv4 CIDRs.
func resolveClientIP(r *http.Request, cfMatcher *security.CloudflareMatcher) netip.Addr {
	peer := parseRemoteAddrIP(r.RemoteAddr)
	if !peer.IsValid() {
		return netip.Addr{}
	}
	if peer.IsLoopback() || (cfMatcher != nil && cfMatcher.Contains(peer)) {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if parsed, err := netip.ParseAddr(cfIP); err == nil {
				parsed = parsed.Unmap()
				if parsed.IsValid() {
					return parsed
				}
			}
		}
	}
	return peer
}

func parseRemoteAddrIP(remoteAddr string) netip.Addr {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap()
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return ip.Unmap()
	}
	return security.PeerIP(nil)
}
