package ingress

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultMaxConcurrentConns is the default global concurrent ingress connection cap.
	DefaultMaxConcurrentConns = 4096
	// DefaultMaxConnsPerIP is the default per-IP concurrent ingress connection cap.
	DefaultMaxConnsPerIP = 64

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
	if l == nil {
		return true, "", false, 0
	}
	ip = ip.Unmap()
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.total >= l.maxTotal {
		if l.lastLogGlobal.IsZero() || now.Sub(l.lastLogGlobal) >= l.logInterval {
			l.lastLogGlobal = now
			suppressed = l.suppressedGlobal
			l.suppressedGlobal = 0
			return false, "global_limit", true, suppressed
		}
		l.suppressedGlobal++
		return false, "global_limit", false, 0
	}

	if ip.IsValid() && l.perIP[ip] >= l.maxPerIP {
		if l.lastLogPerIP.IsZero() || now.Sub(l.lastLogPerIP) >= l.logInterval {
			l.lastLogPerIP = now
			suppressed = l.suppressedPerIP
			l.suppressedPerIP = 0
			return false, "per_ip_limit", true, suppressed
		}
		l.suppressedPerIP++
		return false, "per_ip_limit", false, 0
	}

	l.total++
	if ip.IsValid() {
		l.perIP[ip]++
	}
	return true, "", false, 0
}

func (l *connLimiter) release(ip netip.Addr) {
	if l == nil {
		return
	}
	ip = ip.Unmap()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.total > 0 {
		l.total--
	}
	if ip.IsValid() {
		if cur := l.perIP[ip]; cur <= 1 {
			delete(l.perIP, ip)
		} else {
			l.perIP[ip] = cur - 1
		}
	}
}
