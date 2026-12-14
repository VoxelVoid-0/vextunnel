package telemetry

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// IPv4ScopePublic indicates a globally routable public IPv4 address.
	IPv4ScopePublic = "public"
	// IPv4ScopePrivate indicates a local/RFC1918/CGNAT IPv4 address (e.g. behind cloud NAT).
	IPv4ScopePrivate = "private"

	defaultPublicIPTTL           = 30 * time.Minute
	defaultPublicIPErrorTTL      = 2 * time.Minute
	defaultPublicIPLookupTimeout = 2 * time.Second
)

// IPv4LookupFunc resolves IPv4 A records for host within ctx.
type IPv4LookupFunc func(ctx context.Context, host string) ([]net.IP, error)

// cloudflareIPv4Prefixes holds Cloudflare's 15 official published IPv4 proxy CIDRs
// so Cloudflare-proxied hostnames are never reported as the VPS origin IPv4.
var cloudflareIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("173.245.48.0/20"),
	netip.MustParsePrefix("103.21.244.0/22"),
	netip.MustParsePrefix("103.22.200.0/22"),
	netip.MustParsePrefix("103.31.4.0/22"),
	netip.MustParsePrefix("141.101.64.0/18"),
	netip.MustParsePrefix("108.162.192.0/18"),
	netip.MustParsePrefix("190.93.240.0/20"),
	netip.MustParsePrefix("188.114.96.0/20"),
	netip.MustParsePrefix("197.234.240.0/22"),
	netip.MustParsePrefix("198.41.128.0/17"),
	netip.MustParsePrefix("162.158.0.0/15"),
	netip.MustParsePrefix("104.16.0.0/13"),
	netip.MustParsePrefix("104.24.0.0/14"),
	netip.MustParsePrefix("172.64.0.0/13"),
	netip.MustParsePrefix("131.0.72.0/22"),
}

// PublicIPResolver determines the best server IPv4 address and scope ("public" or "private")
// without making any external third-party HTTP calls.
//
// Resolution priority:
//  1. Direct public global unicast IPv4 on the primary host NIC -> "public".
//  2. Cached, non-blocking background DNS A lookup for configured public_host, ignoring
//     private/loopback/link-local/CGNAT and Cloudflare proxy CIDRs -> "public".
//  3. Honest fallback to the primary private NIC IPv4 -> "private".
type PublicIPResolver struct {
	mu            sync.Mutex
	wg            sync.WaitGroup
	now           func() time.Time
	lookupFn      IPv4LookupFunc
	ttl           time.Duration
	errorTTL      time.Duration
	lookupTimeout time.Duration

	cachedHost string
	cachedIP   string
	cachedAt   time.Time
	cachedErr  bool
	inFlight   bool
}

// NewPublicIPResolver returns a zero-phone-home resolver using Go's stdlib IPv4 DNS resolver.
func NewPublicIPResolver() *PublicIPResolver {
	return NewPublicIPResolverWithOptions(nil, defaultPublicIPTTL, defaultPublicIPLookupTimeout)
}

// NewPublicIPResolverWithOptions creates a resolver with injectable lookup function and timings.
func NewPublicIPResolverWithOptions(lookupFn IPv4LookupFunc, ttl, timeout time.Duration) *PublicIPResolver {
	if lookupFn == nil {
		lookupFn = defaultLookupIPv4
	}
	if ttl <= 0 {
		ttl = defaultPublicIPTTL
	}
	errTTL := defaultPublicIPErrorTTL
	if ttl < errTTL {
		errTTL = ttl
	}
	if timeout <= 0 {
		timeout = defaultPublicIPLookupTimeout
	}
	return &PublicIPResolver{
		now:           time.Now,
		lookupFn:      lookupFn,
		ttl:           ttl,
		errorTTL:      errTTL,
		lookupTimeout: timeout,
	}
}

func defaultLookupIPv4(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// ClassifyIPv4Scope returns "public" for globally routable public IPv4 addresses,
// "private" for non-public valid IPv4 addresses, or "" when empty/unparseable.
func ClassifyIPv4Scope(raw string) string {
	addr, ok := parseIPv4Addr(raw)
	if !ok {
		return ""
	}
	if isPublicGlobalIPv4(addr) {
		return IPv4ScopePublic
	}
	return IPv4ScopePrivate
}

// IsCloudflareIPv4 reports whether ip falls inside Cloudflare's official IPv4 proxy CIDRs.
func IsCloudflareIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(v4)
	if !ok {
		return false
	}
	return isCloudflareIPv4Addr(addr)
}

// Resolve returns the best server IPv4 and scope ("public", "private", or "") without blocking.
// On cache miss or expiry for a resolvable publicHost, it triggers an async background DNS A
// lookup and immediately returns the best cached or fallback value.
func (r *PublicIPResolver) Resolve(nicIPv4, publicHost string) (ip, scope string) {
	nicTrim := strings.TrimSpace(nicIPv4)
	if nicAddr, ok := parseIPv4Addr(nicTrim); ok && isPublicGlobalIPv4(nicAddr) {
		return nicAddr.String(), IPv4ScopePublic
	}

	host := normalizePublicHost(publicHost)
	if host != "" {
		if litAddr, err := netip.ParseAddr(host); err == nil {
			litAddr = litAddr.Unmap()
			if litAddr.Is4() && isPublicGlobalIPv4(litAddr) && !isCloudflareIPv4Addr(litAddr) {
				return litAddr.String(), IPv4ScopePublic
			}
			return fallbackNIC(nicTrim)
		}

		if r != nil && !isLocalHostname(host) {
			if resolved, ok := r.resolveCachedOrTrigger(host); ok {
				return resolved, IPv4ScopePublic
			}
		}
	}

	return fallbackNIC(nicTrim)
}

// Wait blocks until any in-flight background DNS lookup completes (primarily for deterministic tests).
func (r *PublicIPResolver) Wait() {
	if r == nil {
		return
	}
	r.wg.Wait()
}

func (r *PublicIPResolver) resolveCachedOrTrigger(host string) (string, bool) {
	r.mu.Lock()
	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	sameHost := r.cachedHost == host && !r.cachedAt.IsZero()
	if sameHost {
		age := now.Sub(r.cachedAt)
		maxAge := r.ttl
		if r.cachedErr {
			maxAge = r.errorTTL
		}
		if age >= 0 && age < maxAge {
			ip := r.cachedIP
			r.mu.Unlock()
			return ip, ip != ""
		}
	}

	staleIP := ""
	if sameHost {
		staleIP = r.cachedIP
	}
	if !r.inFlight {
		r.inFlight = true
		r.wg.Add(1)
		go r.refreshHost(host)
	}
	r.mu.Unlock()

	if staleIP != "" {
		return staleIP, true
	}
	return "", false
}

func (r *PublicIPResolver) refreshHost(host string) {
	defer r.wg.Done()

	r.mu.Lock()
	lookupFn := r.lookupFn
	timeout := r.lookupTimeout
	nowFn := r.now
	r.mu.Unlock()

	if lookupFn == nil {
		lookupFn = defaultLookupIPv4
	}
	if timeout <= 0 {
		timeout = defaultPublicIPLookupTimeout
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	ips, err := lookupFn(ctx, host)
	cancel()

	selected := ""
	if err == nil {
		selected = selectPublicOriginIPv4(ips)
	}

	r.mu.Lock()
	r.cachedHost = host
	r.cachedIP = selected
	r.cachedAt = nowFn()
	r.cachedErr = err != nil
	r.inFlight = false
	r.mu.Unlock()
}

func fallbackNIC(nicTrim string) (string, string) {
	if nicTrim == "" {
		return "", ""
	}
	if addr, ok := parseIPv4Addr(nicTrim); ok {
		return addr.String(), IPv4ScopePrivate
	}
	return nicTrim, IPv4ScopePrivate
}

func selectPublicOriginIPv4(ips []net.IP) string {
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(v4)
		if !ok {
			continue
		}
		if !isPublicGlobalIPv4(addr) || isCloudflareIPv4Addr(addr) {
			continue
		}
		return addr.String()
	}
	return ""
}

func parseIPv4Addr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, false
	}
	return addr, true
}

func isPublicGlobalIPv4(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	if b[0] == 0 {
		return false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return false
	}
	if b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255 {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return addr.IsGlobalUnicast()
}

func isCloudflareIPv4Addr(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	for _, pfx := range cloudflareIPv4Prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func normalizePublicHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if hostPart, _, err := net.SplitHostPort(h); err == nil {
		h = hostPart
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(strings.TrimSpace(h))
}

func isLocalHostname(host string) bool {
	return host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local")
}
