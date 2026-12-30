package accounting

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	defaultFlushInterval        = 15 * time.Second
	defaultExpiryCheckInterval  = time.Second
	disconnectFlushTimeout      = 3 * time.Second
	disconnectFlushCooldownSec  = 3
	defaultMaxStreamsPerUserCap = 512
)

// UsageStore persists aggregated per-user RX/TX usage increments.
type UsageStore interface {
	AddUsageBatch(ctx context.Context, deltas []store.UsageDelta) error
}

// MultiLoginPolicy controls how logins exceeding max_devices are handled.
type MultiLoginPolicy string

const (
	// PolicyStrictReject rejects new logins when active devices >= max_devices.
	PolicyStrictReject MultiLoginPolicy = "strict_reject"
	// PolicyKickOldest evicts the oldest active device slot when at max_devices.
	PolicyKickOldest MultiLoginPolicy = "kick_oldest"
	// PolicyUniqueIP rejects additional sessions from different client IPs when at max_devices.
	PolicyUniqueIP MultiLoginPolicy = "unique_ip"
)

// Options configures an accounting Manager.
type Options struct {
	Store               UsageStore
	FlushInterval       time.Duration
	ExpiryCheckInterval time.Duration
	QuotaResetInterval  time.Duration
	MultiLoginPolicy    MultiLoginPolicy
	MaxStreamsPerUser   int
	Now                 func() time.Time
	Logger              *slog.Logger
	OnQuotaExceeded     func(username string)
	OnUserExpired       func(username string)
	OnQuotaThreshold    func(username string, pct int, usedBytes, quotaBytes int64)
	OnSessionEvicted    func(username, oldIP, newIP string, count int)
}

// ManagerConfig is an alias for Options supporting Wave 1+ callers.
type ManagerConfig = Options

// Session represents an active authenticated VPN SSH session or VLESS stream.
type Session struct {
	ID          uint64
	Username    string
	ClientIP    netip.Addr
	Proto       SessionProto
	InboundID   string
	ConnectedAt time.Time
	UpBytes     atomic.Int64
	DownBytes   atomic.Int64

	cancel  context.CancelFunc
	closeFn func()
	user    *UserState
	mgr     *Manager
	done    chan struct{}
	closed  atomic.Bool
}

// SessionInfo is a read-only snapshot of an active Session.
type SessionInfo struct {
	ID          uint64
	Username    string
	ClientIP    netip.Addr
	Proto       SessionProto
	InboundID   string
	ConnectedAt time.Time
	UpBytes     int64
	DownBytes   int64
}

// Manager tracks active VPN sessions, enforces multi-login/quota/expiry limits,
// maintains lock-free live speed telemetry, and flushes delta byte usage to SQLite.
type Manager struct {
	store               UsageStore
	flushInterval       time.Duration
	expiryCheckInterval time.Duration
	quotaResetInterval  time.Duration
	policy              MultiLoginPolicy
	maxStreamsPerUser   int
	now                 func() time.Time
	logger              *slog.Logger
	onQuotaExceeded     func(username string)
	onUserExpired       func(username string)
	onQuotaThreshold    func(username string, pct int, usedBytes, quotaBytes int64)
	onSessionEvicted    func(username, oldIP, newIP string, count int)

	flushMu      sync.Mutex // lock ordering invariant: always acquire flushMu before mu
	mu           sync.Mutex
	nextID       atomic.Uint64
	users        map[string]*UserState
	sessions     map[string][]*Session
	shuttingDown atomic.Bool

	activeTCPConns    atomic.Int64
	activeUDPStreams  atomic.Int64
	globalUpBPS       atomic.Int64
	globalDownBPS     atomic.Int64
	globalUpSamples   [speedWindowSamples]int64
	globalDownSamples [speedWindowSamples]int64
	globalSampleIdx   int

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
	quotaResetInterval := opts.QuotaResetInterval
	if quotaResetInterval <= 0 {
		quotaResetInterval = defaultQuotaResetInterval
	}
	policy := opts.MultiLoginPolicy
	if policy == "" {
		policy = PolicyStrictReject
	}
	maxStreams := opts.MaxStreamsPerUser
	if maxStreams <= 0 {
		maxStreams = defaultMaxStreamsPerUserCap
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
		quotaResetInterval:  quotaResetInterval,
		policy:              policy,
		maxStreamsPerUser:   maxStreams,
		now:                 nowFn,
		logger:              logger,
		onQuotaExceeded:     opts.OnQuotaExceeded,
		onUserExpired:       opts.OnUserExpired,
		onQuotaThreshold:    opts.OnQuotaThreshold,
		onSessionEvicted:    opts.OnSessionEvicted,
		users:               make(map[string]*UserState),
		sessions:            make(map[string][]*Session),
	}
}

// RegisterSession registers a ProtoSSH session, preserving 100% backward compatibility.
func (m *Manager) RegisterSession(user *store.User, clientIP netip.Addr, cancel context.CancelFunc, closeFn func()) (*Session, error) {
	return m.RegisterSessionWithInbound(user, clientIP, "", cancel, closeFn)
}

// RegisterSessionWithProto enforces account status, expiry, quota, logical device
// slots, and per-user VLESS stream caps before registering a tracked Session.
func (m *Manager) RegisterSessionWithProto(user *store.User, clientIP string, proto SessionProto, cancel context.CancelFunc, closeFn func()) (*Session, error) {
	return m.RegisterSessionWithProtoAndInbound(user, clientIP, proto, "", cancel, closeFn)
}

func (m *Manager) registerSession(user *store.User, addr netip.Addr, proto SessionProto, inboundID string, cancel context.CancelFunc, closeFn func()) (*Session, error) {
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
	remaining, evicted, err := admitDeviceSlot(
		m.sessions[user.Username],
		addr,
		proto,
		maxDev,
		m.maxStreamsPerUser,
		m.policy,
	)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}

	sess := &Session{
		ID:          m.nextID.Add(1),
		Username:    user.Username,
		ClientIP:    addr,
		Proto:       proto,
		InboundID:   strings.ToLower(strings.TrimSpace(inboundID)),
		ConnectedAt: now,
		cancel:      cancel,
		closeFn:     closeFn,
		user:        uState,
		mgr:         m,
		done:        make(chan struct{}),
	}
	m.sessions[user.Username] = append(remaining, sess)
	m.activeTCPConns.Add(int64(1 - len(evicted)))
	uState.LastTouchUnix.Store(now.Unix())
	policy := m.policy
	m.mu.Unlock()

	for _, old := range evicted {
		old.close()
	}
	if len(evicted) > 0 {
		oldIP := formatEvictedIPs(evicted)
		newIP := formatClientIP(addr)
		if m.logger != nil {
			m.logger.Warn("evicted oldest device session",
				"event", "session_evicted",
				"policy", string(policy),
				"username", user.Username,
				"old_ip", oldIP,
				"new_ip", newIP,
				"evicted_count", len(evicted),
			)
		}
		if m.onSessionEvicted != nil {
			m.onSessionEvicted(user.Username, oldIP, newIP, len(evicted))
		}
	}
	return sess, nil
}

// UnregisterSession removes sess from active tracking and performs a throttled
// immediate FlushUser when the user's last active session disconnects.
func (m *Manager) UnregisterSession(sess *Session) {
	if m == nil || sess == nil {
		return
	}
	shouldFlush := false

	m.mu.Lock()
	list := m.sessions[sess.Username]
	for i, s := range list {
		if s == sess {
			copy(list[i:], list[i+1:])
			list[len(list)-1] = nil
			list = list[:len(list)-1]
			m.activeTCPConns.Add(-1)
			if len(list) == 0 {
				delete(m.sessions, sess.Username)
				shouldFlush = m.shouldFlushOnIdleDisconnectLocked(sess.Username)
			} else {
				m.sessions[sess.Username] = list
			}
			break
		}
	}
	m.mu.Unlock()

	if shouldFlush && m.store != nil && !m.shuttingDown.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectFlushTimeout)
		if err := m.FlushUser(ctx, sess.Username); err != nil {
			m.logger.Warn("accounting disconnect flush failed", "username", sess.Username, "err", err)
		}
		cancel()
	}
}

func (m *Manager) getOrCreateUserStateLocked(user *store.User) *UserState {
	var userUpdatedUnix int64
	if !user.UpdatedAt.IsZero() {
		userUpdatedUnix = user.UpdatedAt.UTC().Unix()
	}
	uState, ok := m.users[user.Username]
	if !ok {
		uState = &UserState{
			Username:          user.Username,
			configUpdatedUnix: userUpdatedUnix,
		}
		uState.PersistedBytes.Store(user.UsedBytes)
		uState.SetSpeedLimitMbps(user.MaxSpeedMbps)
		m.users[user.Username] = uState
	} else {
		updatePersistedMonotonic(&uState.PersistedBytes, user.UsedBytes)
		if userUpdatedUnix >= uState.configUpdatedUnix {
			uState.SetSpeedLimitMbps(user.MaxSpeedMbps)
			uState.configUpdatedUnix = userUpdatedUnix
		}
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
