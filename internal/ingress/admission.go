package ingress

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultMaxConcurrentConns is the default global concurrent ingress connection cap.
	DefaultMaxConcurrentConns = 8192
	// DefaultMaxConnsPerIP is the default per-IP concurrent ingress connection cap.
	DefaultMaxConnsPerIP = 512

	defaultAdmissionLogInterval = 5 * time.Second
)

type connLimiter struct {
	maxTotal    int
	maxPerIP    int
	logInterval time.Duration
	now         func() time.Time

	mu               sync.Mutex
	total            int
	perIP            map[netip.Addr]int
	lastLogGlobal    time.Time
	lastLogPerIP     time.Time
	suppressedGlobal int64
	suppressedPerIP  int64
}

func newConnLimiter(maxTotal, maxPerIP int) *connLimiter {
	if maxTotal <= 0 {
		maxTotal = DefaultMaxConcurrentConns
	}
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxConnsPerIP
	}
	return &connLimiter{
		maxTotal:    maxTotal,
		maxPerIP:    maxPerIP,
		logInterval: defaultAdmissionLogInterval,
		now:         time.Now,
		perIP:       make(map[netip.Addr]int),
	}
}

func (l *connLimiter) acquire(ip netip.Addr) (allowed bool, reason string, shouldLog bool, suppressed int64) {
	return l.acquireConn(ip, false)
}

func (l *connLimiter) acquireConn(ip netip.Addr, skipPerIP bool) (allowed bool, reason string, shouldLog bool, suppressed int64) {
	if l == nil {
		return true, "", false, 0
	}
	ip = ip.Unmap()
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.total >= l.maxTotal {
		return false, "global_limit", l.shouldLogLocked(&l.lastLogGlobal, &l.suppressedGlobal, now, &suppressed), suppressed
	}

	if !skipPerIP && ip.IsValid() && l.perIP[ip] >= l.maxPerIP {
		return false, "per_ip_limit", l.shouldLogLocked(&l.lastLogPerIP, &l.suppressedPerIP, now, &suppressed), suppressed
	}

	l.total++
	if !skipPerIP && ip.IsValid() {
		l.perIP[ip]++
	}
	return true, "", false, 0
}

func (l *connLimiter) acquireIP(ip netip.Addr) (allowed bool, reason string, shouldLog bool, suppressed int64) {
	if l == nil {
		return true, "", false, 0
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true, "", false, 0
	}
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.perIP[ip] >= l.maxPerIP {
		return false, "per_ip_limit", l.shouldLogLocked(&l.lastLogPerIP, &l.suppressedPerIP, now, &suppressed), suppressed
	}
	l.perIP[ip]++
	return true, "", false, 0
}

func (l *connLimiter) shouldLogLocked(lastLog *time.Time, suppressedCount *int64, now time.Time, suppressed *int64) bool {
	if lastLog.IsZero() || now.Sub(*lastLog) >= l.logInterval {
		*lastLog = now
		*suppressed = *suppressedCount
		*suppressedCount = 0
		return true
	}
	*suppressedCount++
	return false
}

func (l *connLimiter) release(ip netip.Addr) {
	l.releaseConn(ip, false)
}

func (l *connLimiter) releaseConn(ip netip.Addr, skipPerIP bool) {
	if l == nil {
		return
	}
	ip = ip.Unmap()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.total > 0 {
		l.total--
	}
	if !skipPerIP && ip.IsValid() {
		l.decrementIPLocked(ip)
	}
}

func (l *connLimiter) releaseIP(ip netip.Addr) {
	if l == nil {
		return
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return
	}
	l.mu.Lock()
	l.decrementIPLocked(ip)
	l.mu.Unlock()
}

func (l *connLimiter) decrementIPLocked(ip netip.Addr) {
	if cur := l.perIP[ip]; cur <= 1 {
		delete(l.perIP, ip)
	} else {
		l.perIP[ip] = cur - 1
	}
}

func (s *Server) acquireRealIPSlot(ip netip.Addr, remote net.Addr) (func(), bool) {
	ok, reason, shouldLog, suppressed := s.limiter.acquireIP(ip)
	if !ok {
		if shouldLog {
			remoteStr := ""
			if remote != nil {
				remoteStr = remote.String()
			}
			s.opts.Logger.Warn("ingress connection rejected by admission limit",
				"reason", reason,
				"client_ip", ip.String(),
				"remote", remoteStr,
				"suppressed", suppressed,
			)
		}
		return nil, false
	}
	return func() { s.limiter.releaseIP(ip) }, true
}

func (s *Server) serveWithCFAdmission(ctx context.Context, conn net.Conn, meta ConnMeta, cfPeer bool) {
	if cfPeer {
		releaseIP, ok := s.acquireRealIPSlot(meta.ClientIP, meta.RemoteAddr)
		if !ok {
			return
		}
		defer releaseIP()
	}
	s.opts.Handler(ctx, conn, meta)
}
