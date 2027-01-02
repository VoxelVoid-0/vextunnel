package accounting

import (
	"errors"
	"io"
	"math"
	"net"
	"sync/atomic"
	"time"
)

const speedWindowSamples = 3

var (
	// ErrQuotaExceeded indicates a user has reached or exceeded their byte quota.
	ErrQuotaExceeded = errors.New("accounting: quota exceeded")
	// ErrMaxDevicesReached indicates a user has reached their concurrent login cap.
	ErrMaxDevicesReached = errors.New("accounting: max devices limit reached")
	// ErrMaxStreamsReached indicates a user has reached their concurrent VLESS stream cap.
	ErrMaxStreamsReached = errors.New("accounting: max streams per user reached")
	// ErrUserExpired indicates the user account expiration timestamp has passed.
	ErrUserExpired = errors.New("accounting: user account expired")
	// ErrUserLocked indicates the user account is locked.
	ErrUserLocked = errors.New("accounting: user account locked")
)

// UserState holds lock-free atomic quota, pending delta, live speed, and expiry
// state for an active or recently active VPN user.
type UserState struct {
	Username       string
	QuotaBytes     atomic.Int64
	PersistedBytes atomic.Int64
	PendingUp      atomic.Int64
	PendingDown    atomic.Int64
	ExpiresAtUnix  atomic.Int64
	MaxDevices     atomic.Int32
	CutTriggered   atomic.Bool

	WindowUpBytes   atomic.Int64
	WindowDownBytes atomic.Int64
	LiveUpBPS       atomic.Int64
	LiveDownBPS     atomic.Int64
	ActiveUDP     atomic.Int32
	LastTouchUnix atomic.Int64

	// Lock-free GCRA per-user bandwidth limiter state (0 = unlimited).
	rateBytesPerSec  atomic.Int64
	nextUpFreeNano   atomic.Int64
	nextDownFreeNano atomic.Int64

	// Atomic per-user egress mode (0=inherit, 1=direct, 2=warp, 3=ai_streaming).
	egressMode atomic.Int32

	// Protected by Manager.mu.
	configUpdatedUnix       int64
	lastDisconnectFlushUnix int64
	upSamples               [speedWindowSamples]int64
	downSamples             [speedWindowSamples]int64
	sampleIdx               int
}

// PendingTotal returns the sum of unflushed upload and download bytes.
func (u *UserState) PendingTotal() int64 {
	if u == nil {
		return 0
	}
	return saturatingAdd(u.PendingUp.Load(), u.PendingDown.Load())
}

// TotalBytes returns persisted plus unflushed bytes (saturating at math.MaxInt64).
func (u *UserState) TotalBytes() int64 {
	if u == nil {
		return 0
	}
	return saturatingAdd(u.PersistedBytes.Load(), u.PendingTotal())
}

// IsQuotaExceeded reports whether the user's total usage meets or exceeds QuotaBytes.
func (u *UserState) IsQuotaExceeded() bool {
	if u == nil {
		return false
	}
	quota := u.QuotaBytes.Load()
	if quota <= 0 {
		return false
	}
	return u.TotalBytes() >= quota
}

// IsExpired reports whether ExpiresAtUnix is set and <= now.
func (u *UserState) IsExpired(now time.Time) bool {
	if u == nil {
		return false
	}
	exp := u.ExpiresAtUnix.Load()
	return exp > 0 && now.Unix() >= exp
}

func saturatingAdd(a, b int64) int64 {
	if a > 0 && b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

// CountingConn wraps a net.Conn and atomically counts RX (Read) and TX (Write)
// bytes against an attached Session, enforcing hard-cap quotas asynchronously.
type CountingConn struct {
	net.Conn
	session atomic.Pointer[Session]
}

// NewCountingConn wraps conn for live session byte accounting.
func NewCountingConn(conn net.Conn) *CountingConn {
	return &CountingConn{Conn: conn}
}

// Attach binds sess to this connection so subsequent I/O is accounted to it.
func (c *CountingConn) Attach(sess *Session) {
	if c == nil {
		return
	}
	c.session.Store(sess)
}

// Session returns the attached Session, or nil if not yet authenticated.
func (c *CountingConn) Session() *Session {
	if c == nil {
		return nil
	}
	return c.session.Load()
}

// Read delegates to the underlying net.Conn and records client-to-server bytes.
func (c *CountingConn) Read(p []byte) (int, error) {
	sess := c.session.Load()
	if sess != nil {
		if maxChunk := sess.paceChunkSize(len(p)); maxChunk < len(p) {
			p = p[:maxChunk]
		}
	}
	n, err := c.Conn.Read(p)
	if n > 0 && sess != nil {
		if limitErr := sess.AddBytes(int64(n), 0); limitErr != nil && err == nil {
			return n, limitErr
		}
		if err == nil {
			if paceErr := sess.pace(n, true); paceErr != nil {
				return n, paceErr
			}
		}
	}
	return n, err
}

// Write delegates to the underlying net.Conn and records server-to-client bytes.
func (c *CountingConn) Write(p []byte) (int, error) {
	sess := c.session.Load()
	if sess == nil || sess.user == nil || sess.user.rateBytesPerSec.Load() <= 0 {
		n, err := c.Conn.Write(p)
		if n > 0 && sess != nil {
			if limitErr := sess.AddBytes(0, int64(n)); limitErr != nil && err == nil {
				return n, limitErr
			}
		}
		return n, err
	}
	return writePaced(c.Conn, sess, p)
}

// CloseWrite forwards half-close to the underlying connection if supported.
func (c *CountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// CountingRWC wraps an io.ReadWriteCloser (such as a direct-tcpip or UDPGW
// channel) to atomically attribute traffic directly to a Session.
type CountingRWC struct {
	rwc  io.ReadWriteCloser
	sess *Session
}

// WrapReadWriteCloser wraps rwc with atomic RX/TX counting for sess.
func WrapReadWriteCloser(rwc io.ReadWriteCloser, sess *Session) io.ReadWriteCloser {
	if rwc == nil || sess == nil {
		return rwc
	}
	return &CountingRWC{rwc: rwc, sess: sess}
}

// Read reads from the underlying ReadWriteCloser and records upload bytes.
func (c *CountingRWC) Read(p []byte) (int, error) {
	if maxChunk := c.sess.paceChunkSize(len(p)); maxChunk < len(p) {
		p = p[:maxChunk]
	}
	n, err := c.rwc.Read(p)
	if n > 0 {
		if limitErr := c.sess.AddBytes(int64(n), 0); limitErr != nil && err == nil {
			return n, limitErr
		}
		if err == nil {
			if paceErr := c.sess.pace(n, true); paceErr != nil {
				return n, paceErr
			}
		}
	}
	return n, err
}

// Write writes to the underlying ReadWriteCloser and records download bytes.
func (c *CountingRWC) Write(p []byte) (int, error) {
	if c.sess == nil || c.sess.user == nil || c.sess.user.rateBytesPerSec.Load() <= 0 {
		n, err := c.rwc.Write(p)
		if n > 0 {
			if limitErr := c.sess.AddBytes(0, int64(n)); limitErr != nil && err == nil {
				return n, limitErr
			}
		}
		return n, err
	}
	return writePaced(c.rwc, c.sess, p)
}

func writePaced(w io.Writer, sess *Session, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		maxChunk := sess.paceChunkSize(len(p))
		sub := p[:maxChunk]
		if paceErr := sess.pace(len(sub), false); paceErr != nil {
			return total, paceErr
		}
		n, err := w.Write(sub)
		total += n
		p = p[n:]
		if n > 0 {
			if limitErr := sess.AddBytes(0, int64(n)); limitErr != nil && err == nil {
				return total, limitErr
			}
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// Close closes the underlying ReadWriteCloser.
func (c *CountingRWC) Close() error {
	return c.rwc.Close()
}

// CloseWrite forwards half-close when supported by the underlying stream.
func (c *CountingRWC) CloseWrite() error {
	if cw, ok := c.rwc.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// EgressMode returns the live per-user egress mode for s without taking locks.
func (s *Session) EgressMode() string {
	if s == nil || s.user == nil {
		return decodeEgressModeCode(egressModeCodeInherit)
	}
	return s.user.EgressMode()
}

// AddBytes atomically increments upload/download counters and live speed windows
// for the session and its owning UserState, asynchronously triggering disconnect
// on quota/expiry breach.
func (s *Session) AddBytes(upBytes, downBytes int64) error {
	if s == nil {
		return nil
	}
	var now time.Time
	if s.mgr != nil {
		now = s.mgr.now()
	} else {
		now = time.Now()
	}
	if upBytes > 0 {
		s.UpBytes.Add(upBytes)
		s.user.PendingUp.Add(upBytes)
		s.user.WindowUpBytes.Add(upBytes)
	}
	if downBytes > 0 {
		s.DownBytes.Add(downBytes)
		s.user.PendingDown.Add(downBytes)
		s.user.WindowDownBytes.Add(downBytes)
	}
	if upBytes > 0 || downBytes > 0 {
		s.user.LastTouchUnix.Store(now.Unix())
	}

	if s.user.IsQuotaExceeded() {
		if s.user.CutTriggered.CompareAndSwap(false, true) && s.mgr != nil {
			go s.mgr.HandleQuotaExceeded(s.Username)
		}
		return ErrQuotaExceeded
	}
	if s.mgr != nil && s.user.IsExpired(now) {
		if s.user.CutTriggered.CompareAndSwap(false, true) {
			go s.mgr.HandleUserExpired(s.Username)
		}
		return ErrUserExpired
	}
	return nil
}
