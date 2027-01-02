package accounting

import (
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	bytesPerMbps     int64 = 125_000 // 1,000,000 bits / 8 = 125,000 B/s
	paceBurstNano    int64 = int64(50 * time.Millisecond)
	paceMaxDebtNano  int64 = int64(500 * time.Millisecond)
	minPaceChunkSize int   = 4096
	maxPaceChunkSize int   = 32768

	egressModeCodeInherit     int32 = 0
	egressModeCodeDirect      int32 = 1
	egressModeCodeWARP        int32 = 2
	egressModeCodeAIStreaming int32 = 3
)

// paceEpoch anchors monotonic nanosecond timestamps via time.Since(paceEpoch),
// making GCRA pacing immune to NTP/wall-clock jumps with zero heap allocations.
var paceEpoch = time.Now()

var paceTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		return t
	},
}

func monoNowNano() int64 {
	return time.Since(paceEpoch).Nanoseconds()
}

// paceQuantumBytes returns ~50ms of bytes clamped to [4096, 32768].
func paceQuantumBytes(rateBytesPerSec int64) int {
	if rateBytesPerSec <= 0 {
		return maxPaceChunkSize
	}
	q := rateBytesPerSec / 20
	if q < int64(minPaceChunkSize) {
		return minPaceChunkSize
	}
	if q > int64(maxPaceChunkSize) {
		return maxPaceChunkSize
	}
	return int(q)
}

func paceCostNano(n int, rateBytesPerSec int64) int64 {
	if n <= 0 || rateBytesPerSec <= 0 {
		return 0
	}
	const nsPerSec = int64(time.Second)
	var cost int64
	if int64(n) > math.MaxInt64/nsPerSec {
		cost = (int64(n) / rateBytesPerSec) * nsPerSec
	} else {
		cost = (int64(n) * nsPerSec) / rateBytesPerSec
	}
	if cost < 1 {
		return 1
	}
	return cost
}

func sleepPace(d time.Duration, done <-chan struct{}) error {
	if d <= 0 {
		return nil
	}
	t := paceTimerPool.Get().(*time.Timer)
	t.Reset(d)
	select {
	case <-t.C:
		paceTimerPool.Put(t)
		return nil
	case <-done:
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		paceTimerPool.Put(t)
		return net.ErrClosed
	}
}

// Done returns a channel that is closed once the session is closed or kicked.
func (s *Session) Done() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.done
}

func (s *Session) close() {
	if s == nil {
		return
	}
	if s.closed.CompareAndSwap(false, true) {
		if s.done != nil {
			close(s.done)
		}
		if s.cancel != nil {
			s.cancel()
		}
		if s.closeFn != nil {
			s.closeFn()
		}
	}
}

// BeginShutdown marks the manager as shutting down so per-session disconnects
// skip individual flushes in favor of the single batched Shutdown flush.
func (m *Manager) BeginShutdown() {
	if m == nil {
		return
	}
	m.shuttingDown.Store(true)
}

func (s *Session) paceChunkSize(bufLen int) int {
	if s == nil || s.user == nil || bufLen <= 0 {
		return bufLen
	}
	rate := s.user.rateBytesPerSec.Load()
	if rate <= 0 {
		return bufLen
	}
	q := paceQuantumBytes(rate)
	if q < bufLen {
		return q
	}
	return bufLen
}

// pace enforces lock-free per-user GCRA virtual-time pacing shared across all
// concurrent sessions/streams belonging to s.user, with independent upload and
// download slots and bounded <= 500ms backpressure so KickUser/Shutdown wake immediately.
func (s *Session) pace(n int, isUpload bool) error {
	if s == nil || s.user == nil || n <= 0 {
		return nil
	}
	if s.user.rateBytesPerSec.Load() <= 0 {
		return nil
	}
	if s.closed.Load() {
		return net.ErrClosed
	}

	slot := &s.user.nextDownFreeNano
	if isUpload {
		slot = &s.user.nextUpFreeNano
	}

	for {
		rate := s.user.rateBytesPerSec.Load()
		if rate <= 0 {
			return nil
		}
		if s.closed.Load() {
			return net.ErrClosed
		}

		nowNano := monoNowNano()
		costNano := paceCostNano(n, rate)
		prev := slot.Load()
		minBase := nowNano - paceBurstNano
		base := prev
		if base < minBase {
			base = minBase
		}
		next := base + costNano
		waitNano := next - nowNano

		if waitNano <= 0 {
			if slot.CompareAndSwap(prev, next) {
				return nil
			}
			continue
		}
		if waitNano <= paceMaxDebtNano || prev <= minBase {
			if slot.CompareAndSwap(prev, next) {
				return sleepPace(time.Duration(waitNano), s.done)
			}
			continue
		}

		// Over debt horizon under multi-stream contention: sleep backpressure
		// without advancing slot or minting free tokens, then retry CAS.
		backpressure := waitNano - paceMaxDebtNano + int64(10*time.Millisecond)
		if backpressure > paceMaxDebtNano {
			backpressure = paceMaxDebtNano
		}
		if err := sleepPace(time.Duration(backpressure), s.done); err != nil {
			return err
		}
	}
}

// SetSpeedLimitMbps updates the user's speed cap in Mbps (0 = unlimited).
// When the rate changes, GCRA virtual-time slots reset immediately so no stale
// pacing debt persists across live rate updates.
func (u *UserState) SetSpeedLimitMbps(mbps int) {
	if u == nil {
		return
	}
	if mbps < 0 {
		mbps = 0
	}
	newRate := int64(mbps) * bytesPerMbps
	if u.rateBytesPerSec.Swap(newRate) != newRate {
		u.nextUpFreeNano.Store(0)
		u.nextDownFreeNano.Store(0)
	}
}

// SetUserSpeedLimit applies a live bandwidth cap change for username in RAM
// without disconnecting active sessions.
func (m *Manager) SetUserSpeedLimit(username string, mbps int) {
	if m == nil || username == "" {
		return
	}
	nowUnix := m.now().UTC().Unix()
	m.mu.Lock()
	if uState := m.users[username]; uState != nil {
		uState.SetSpeedLimitMbps(mbps)
		if nowUnix > uState.configUpdatedUnix {
			uState.configUpdatedUnix = nowUnix
		}
	}
	m.mu.Unlock()
}

func encodeEgressModeCode(mode string) int32 {
	switch mode {
	case "", store.EgressModeInherit:
		return egressModeCodeInherit
	case store.EgressModeDirect:
		return egressModeCodeDirect
	case store.EgressModeWARP:
		return egressModeCodeWARP
	case store.EgressModeAIStreaming:
		return egressModeCodeAIStreaming
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case store.EgressModeDirect:
		return egressModeCodeDirect
	case store.EgressModeWARP:
		return egressModeCodeWARP
	case store.EgressModeAIStreaming:
		return egressModeCodeAIStreaming
	default:
		return egressModeCodeInherit
	}
}

func decodeEgressModeCode(code int32) string {
	switch code {
	case egressModeCodeDirect:
		return store.EgressModeDirect
	case egressModeCodeWARP:
		return store.EgressModeWARP
	case egressModeCodeAIStreaming:
		return store.EgressModeAIStreaming
	default:
		return store.EgressModeInherit
	}
}

// EgressMode returns the live canonical egress mode stored on u.
func (u *UserState) EgressMode() string {
	if u == nil {
		return store.EgressModeInherit
	}
	return decodeEgressModeCode(u.egressMode.Load())
}

// SetEgressMode atomically updates the user's live egress mode in RAM.
func (u *UserState) SetEgressMode(mode string) {
	if u == nil {
		return
	}
	u.egressMode.Store(encodeEgressModeCode(mode))
}

// SetUserEgressMode applies a live egress_mode change for username in RAM
// without disconnecting active sessions.
func (m *Manager) SetUserEgressMode(username, mode string) {
	if m == nil || username == "" {
		return
	}
	nowUnix := m.now().UTC().Unix()
	m.mu.Lock()
	if uState := m.users[username]; uState != nil {
		uState.SetEgressMode(mode)
		if nowUnix > uState.configUpdatedUnix {
			uState.configUpdatedUnix = nowUnix
		}
	}
	m.mu.Unlock()
}

// UserEgressMode returns the live in-RAM egress mode for username, defaulting
// to "inherit" when not cached.
func (m *Manager) UserEgressMode(username string) string {
	if m == nil || username == "" {
		return store.EgressModeInherit
	}
	m.mu.Lock()
	uState := m.users[username]
	m.mu.Unlock()
	if uState == nil {
		return store.EgressModeInherit
	}
	return uState.EgressMode()
}
