package vless

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultUDPDNSCacheMaxEntries = 1024
	defaultUDPDNSPositiveTTL     = 60 * time.Second
	defaultUDPDNSNegativeTTL     = 5 * time.Second
	defaultUDPDNSLookupTimeout   = 2 * time.Second
)

type dnsCacheEntry struct {
	ip        netip.Addr
	err       error
	expiresAt time.Time
	seq       uint64
}

type dnsInFlight struct {
	done           chan struct{}
	ip             netip.Addr
	err            error
	callerCanceled bool
}

// udpDNSCache is a bounded, in-flight-coalesced IPv4 DNS cache for XUDP
// domain targets. It never holds its mutex across network I/O and never caches
// context.Canceled errors caused by stream teardown.
type udpDNSCache struct {
	resolver      UDPResolver
	maxEntries    int
	posTTL        time.Duration
	negTTL        time.Duration
	lookupTimeout time.Duration
	now           func() time.Time

	mu       sync.Mutex
	seq      uint64
	entries  map[string]dnsCacheEntry
	inflight map[string]*dnsInFlight
}

func newUDPDNSCache(resolver UDPResolver, dialTimeout time.Duration, nowFn func() time.Time) *udpDNSCache {
	if nowFn == nil {
		nowFn = time.Now
	}
	timeout := defaultUDPDNSLookupTimeout
	if dialTimeout > 0 && dialTimeout < timeout {
		timeout = dialTimeout
	}
	return &udpDNSCache{
		resolver:      resolver,
		maxEntries:    defaultUDPDNSCacheMaxEntries,
		posTTL:        defaultUDPDNSPositiveTTL,
		negTTL:        defaultUDPDNSNegativeTTL,
		lookupTimeout: timeout,
		now:           nowFn,
		entries:       make(map[string]dnsCacheEntry),
		inflight:      make(map[string]*dnsInFlight),
	}
}

// LookupIPv4 resolves host to an unmapped IPv4 address using the bounded cache
// and coalescing concurrent lookups for the same hostname.
func (c *udpDNSCache) LookupIPv4(ctx context.Context, host string) (netip.Addr, error) {
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return netip.Addr{}, ErrInvalidAddress
	}
	if ip, err := netip.ParseAddr(key); err == nil {
		ip = ip.Unmap()
		if !ip.IsValid() || !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
		}
		return ip, nil
	}
	if c == nil || c.resolver == nil {
		return netip.Addr{}, errors.New("vless: nil udp dns resolver")
	}

	for {
		if err := ctx.Err(); err != nil {
			return netip.Addr{}, err
		}

		now := c.now()
		c.mu.Lock()
		if ent, ok := c.entries[key]; ok {
			if now.Before(ent.expiresAt) {
				c.mu.Unlock()
				return ent.ip, ent.err
			}
			delete(c.entries, key)
		}
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-call.done:
				if call.callerCanceled && ctx.Err() == nil {
					continue
				}
				return call.ip, call.err
			case <-ctx.Done():
				return netip.Addr{}, ctx.Err()
			}
		}

		call := &dnsInFlight{done: make(chan struct{})}
		c.inflight[key] = call
		c.mu.Unlock()

		ip, err := c.doLookup(ctx, key)
		canceled := errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled)

		call.ip = ip
		call.err = err
		call.callerCanceled = canceled

		c.mu.Lock()
		delete(c.inflight, key)
		if !canceled {
			c.storeLocked(key, ip, err)
		}
		c.mu.Unlock()

		close(call.done)
		return ip, err
	}
}

func (c *udpDNSCache) doLookup(ctx context.Context, host string) (netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, c.lookupTimeout)
	defer cancel()

	ip, err := c.resolver.LookupIPv4(lookupCtx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return netip.Addr{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
	}
	return ip, nil
}

func (c *udpDNSCache) storeLocked(key string, ip netip.Addr, err error) {
	now := c.now()
	ttl := c.posTTL
	if err != nil {
		ttl = c.negTTL
	}

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		c.evictLocked(now)
	}
	c.seq++
	c.entries[key] = dnsCacheEntry{
		ip:        ip,
		err:       err,
		expiresAt: now.Add(ttl),
		seq:       c.seq,
	}
}

func (c *udpDNSCache) evictLocked(now time.Time) {
	// Pass 1: evict expired entries first.
	for k, ent := range c.entries {
		if !now.Before(ent.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.maxEntries {
		return
	}

	// Pass 2: evict oldest entry by monotonic insertion sequence.
	var oldestKey string
	var oldestSeq uint64
	first := true
	for k, ent := range c.entries {
		if first || ent.seq < oldestSeq {
			first = false
			oldestKey = k
			oldestSeq = ent.seq
		}
	}
	if !first {
		delete(c.entries, oldestKey)
	}
}
