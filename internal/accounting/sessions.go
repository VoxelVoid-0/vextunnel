package accounting

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	defaultFlushInterval       = 15 * time.Second
	defaultExpiryCheckInterval = time.Second
	disconnectFlushTimeout     = 3 * time.Second
)

// UsageStore persists aggregated per-user RX/TX usage increments.
type UsageStore interface {
	AddUsageBatch(ctx context.Context, deltas []store.UsageDelta) error
}

// MultiLoginPolicy controls how logins exceeding max_devices are handled.
type MultiLoginPolicy string

const (
	// PolicyStrictReject rejects new logins when active sessions >= max_devices.
	PolicyStrictReject MultiLoginPolicy = "strict_reject"
	// PolicyKickOldest evicts the oldest active session when at max_devices.
	PolicyKickOldest MultiLoginPolicy = "kick_oldest"
	// PolicyUniqueIP rejects additional sessions from different client IPs when at max_devices.
	PolicyUniqueIP MultiLoginPolicy = "unique_ip"
)

// Options configures an accounting Manager.
type Options struct {
	Store               UsageStore
	FlushInterval       time.Duration
	ExpiryCheckInterval time.Duration
	MultiLoginPolicy    MultiLoginPolicy
	Now                 func() time.Time
	Logger              *slog.Logger
	OnQuotaExceeded     func(username string)
	OnUserExpired       func(username string)
	OnQuotaThreshold    func(username string, pct int, usedBytes, quotaBytes int64)
}

// Session represents an active authenticated VPN SSH session.
type Session struct {
	ID          uint64
	Username    string
	ClientIP    netip.Addr
	ConnectedAt time.Time
	UpBytes     atomic.Int64
	DownBytes   atomic.Int64

	cancel  context.CancelFunc
	closeFn func()
	user    *UserState
	mgr     *Manager
	closed  atomic.Bool
}

// SessionInfo is a read-only snapshot of an active Session.
type SessionInfo struct {
	ID          uint64
	Username    string
	ClientIP    netip.Addr
	ConnectedAt time.Time
	UpBytes     int64
	DownBytes   int64
}

func (s *Session) close() {
	if s == nil {
		return
	}
	if s.closed.CompareAndSwap(false, true) {
		if s.cancel != nil {
			s.cancel()
		}
		if s.closeFn != nil {
			s.closeFn()
		}
	}
}

// Manager tracks active VPN sessions, enforces multi-login/quota/expiry limits,
// and flushes delta byte usage to SQLite.
type Manager struct {
	store               UsageStore
	flushInterval       time.Duration
	expiryCheckInterval time.Duration
	policy              MultiLoginPolicy
	now              func() time.Time
	logger           *slog.Logger
	onQuotaExceeded  func(username string)
	onUserExpired    func(username string)
	onQuotaThreshold func(username string, pct int, usedBytes, quotaBytes int64)

	flushMu      sync.Mutex // lock ordering invariant: always acquire flushMu before mu
	mu           sync.Mutex
	nextID       atomic.Uint64
	users        map[string]*UserState
	sessions     map[string][]*Session
	shuttingDown atomic.Bool

	runMu     sync.Mutex
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// NewManager constructs an accounting Manager with safe defaults.
func NewManager(opts Options) *Manager {
	flushInterval := opts.FlushInterval
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}
	expiryInterval := opts.ExpiryCheckInterval
	if expiryInterval <= 0 {
		expiryInterval = defaultExpiryCheckInterval
	}
	policy := opts.MultiLoginPolicy
	if policy == "" {
		policy = PolicyStrictReject
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		store:               opts.Store,
		flushInterval:       flushInterval,
		expiryCheckInterval: expiryInterval,
		policy:              policy,
		now:                 nowFn,
		logger:              logger,
		onQuotaExceeded:     opts.OnQuotaExceeded,
		onUserExpired:       opts.OnUserExpired,
		onQuotaThreshold:    opts.OnQuotaThreshold,
		users:               make(map[string]*UserState),
		sessions:            make(map[string][]*Session),
	}
}

// RegisterSession enforces account status, expiry, quota, and max_devices,
// then registers and returns a tracked Session.
func (m *Manager) RegisterSession(user *store.User, clientIP netip.Addr, cancel context.CancelFunc, closeFn func()) (*Session, error) {
	if m == nil || user == nil {
		return nil, ErrUserLocked
	}
	now := m.now()
	if user.IsLocked() {
		return nil, ErrUserLocked
	}
	if user.IsExpired(now) {
		return nil, ErrUserExpired
	}

	var evicted []*Session
	m.mu.Lock()
	uState := m.getOrCreateUserStateLocked(user)
	if uState.IsExpired(now) {
		m.mu.Unlock()
		return nil, ErrUserExpired
	}
	if uState.IsQuotaExceeded() {
		m.mu.Unlock()
		return nil, ErrQuotaExceeded
	}

	maxDev := user.MaxDevices
	if maxDev <= 0 {
		maxDev = 1
	}
	active := m.sessions[user.Username]
	if len(active) >= maxDev {
		switch m.policy {
		case PolicyKickOldest:
			for len(active) >= maxDev {
				evicted = append(evicted, active[0])
				active = active[1:]
			}
			m.sessions[user.Username] = active
		case PolicyUniqueIP:
			if !hasSameIP(active, clientIP.Unmap()) {
				m.mu.Unlock()
				return nil, ErrMaxDevicesReached
			}
		default:
			m.mu.Unlock()
			return nil, ErrMaxDevicesReached
		}
	}

	sess := &Session{
		ID:          m.nextID.Add(1),
		Username:    user.Username,
		ClientIP:    clientIP.Unmap(),
		ConnectedAt: now,
		cancel:      cancel,
		closeFn:     closeFn,
		user:        uState,
		mgr:         m,
	}
	m.sessions[user.Username] = append(m.sessions[user.Username], sess)
	m.mu.Unlock()

	for _, old := range evicted {
		old.close()
	}
	return sess, nil
}

// UnregisterSession removes sess from active tracking and flushes pending
// usage for its user to the store.
func (m *Manager) UnregisterSession(sess *Session) {
	if m == nil || sess == nil {
		return
	}
	removed := false

	m.mu.Lock()
	list := m.sessions[sess.Username]
	for i, s := range list {
		if s == sess {
			list[i] = list[len(list)-1]
			list[len(list)-1] = nil
			list = list[:len(list)-1]
			if len(list) == 0 {
				delete(m.sessions, sess.Username)
			} else {
				m.sessions[sess.Username] = list
			}
			removed = true
			break
		}
	}
	m.mu.Unlock()

	if removed && m.store != nil && !m.shuttingDown.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectFlushTimeout)
		if err := m.FlushUser(ctx, sess.Username); err != nil {
			m.logger.Warn("accounting disconnect flush failed", "username", sess.Username, "err", err)
		}
		cancel()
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

func (m *Manager) getOrCreateUserStateLocked(user *store.User) *UserState {
	uState, ok := m.users[user.Username]
	if !ok {
		uState = &UserState{Username: user.Username}
		uState.PersistedBytes.Store(user.UsedBytes)
		m.users[user.Username] = uState
	} else {
		updatePersistedMonotonic(&uState.PersistedBytes, user.UsedBytes)
	}
	uState.QuotaBytes.Store(user.QuotaBytes)
	maxDev := user.MaxDevices
	if maxDev <= 0 {
		maxDev = 1
	}
	uState.MaxDevices.Store(int32(maxDev))
	if user.ExpiresAt.IsZero() {
		uState.ExpiresAtUnix.Store(0)
	} else {
		uState.ExpiresAtUnix.Store(user.ExpiresAt.UTC().Unix())
	}
	if !uState.IsQuotaExceeded() && !uState.IsExpired(m.now()) {
		uState.CutTriggered.Store(false)
	}
	return uState
}

func updatePersistedMonotonic(dst *atomic.Int64, candidate int64) {
	for {
		cur := dst.Load()
		if candidate <= cur {
			return
		}
		if dst.CompareAndSwap(cur, candidate) {
			return
		}
	}
}

func hasSameIP(list []*Session, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, s := range list {
		if s.ClientIP == ip {
			return true
		}
	}
	return false
}
