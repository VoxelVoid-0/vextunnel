package accounting

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// KickUser immediately disconnects all active sessions for username.
func (m *Manager) KickUser(username string) int {
	if m == nil || username == "" {
		return 0
	}
	m.mu.Lock()
	toClose := append([]*Session(nil), m.sessions[username]...)
	delete(m.sessions, username)
	if len(toClose) > 0 {
		m.activeTCPConns.Add(-int64(len(toClose)))
	}
	m.mu.Unlock()

	for _, sess := range toClose {
		sess.close()
	}
	if m.store != nil && !m.shuttingDown.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectFlushTimeout)
		if err := m.FlushUser(ctx, username); err != nil {
			m.logger.Warn("accounting kick flush failed", "username", username, "err", err)
		}
		cancel()
	}
	return len(toClose)
}

// KickSession disconnects a single active session or VLESS stream by decimal ID.
func (m *Manager) KickSession(sessionID string) bool {
	if m == nil {
		return false
	}
	raw := strings.TrimPrefix(strings.TrimSpace(sessionID), "sess-")
	id, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || id == 0 {
		return false
	}

	var (
		found       *Session
		shouldFlush bool
	)
	m.mu.Lock()
	for username, list := range m.sessions {
		for i, s := range list {
			if s.ID == id {
				found = s
				copy(list[i:], list[i+1:])
				list[len(list)-1] = nil
				list = list[:len(list)-1]
				m.activeTCPConns.Add(-1)
				if len(list) == 0 {
					delete(m.sessions, username)
					shouldFlush = m.shouldFlushOnIdleDisconnectLocked(username)
				} else {
					m.sessions[username] = list
				}
				break
			}
		}
		if found != nil {
			break
		}
	}
	m.mu.Unlock()

	if found == nil {
		return false
	}
	found.close()
	if shouldFlush && m.store != nil && !m.shuttingDown.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectFlushTimeout)
		if err := m.FlushUser(ctx, found.Username); err != nil {
			m.logger.Warn("accounting kick session flush failed", "username", found.Username, "err", err)
		}
		cancel()
	}
	return true
}

// KickAll disconnects every active session managed by m.
func (m *Manager) KickAll() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	var toClose []*Session
	for username, list := range m.sessions {
		toClose = append(toClose, list...)
		delete(m.sessions, username)
	}
	if len(toClose) > 0 {
		m.activeTCPConns.Add(-int64(len(toClose)))
	}
	m.mu.Unlock()

	for _, sess := range toClose {
		sess.close()
	}
	return len(toClose)
}

// HandleQuotaExceeded logs a hard-cap violation and terminates active sessions.
func (m *Manager) HandleQuotaExceeded(username string) {
	if m == nil {
		return
	}
	kicked := m.KickUser(username)
	m.logger.Warn("user quota exceeded, sessions terminated",
		"event", "quota_exceeded",
		"username", username,
		"kicked_sessions", kicked,
	)
	if m.onQuotaExceeded != nil {
		m.onQuotaExceeded(username)
	}
}

// HandleUserExpired logs account expiry and terminates active sessions.
func (m *Manager) HandleUserExpired(username string) {
	if m == nil {
		return
	}
	kicked := m.KickUser(username)
	m.logger.Info("user expired, sessions terminated",
		"event", "user_expired",
		"username", username,
		"kicked_sessions", kicked,
	)
	if m.onUserExpired != nil {
		m.onUserExpired(username)
	}
}

// SyncUser refreshes in-memory limits from an updated store.User and immediately
// kicks active sessions if the user is now locked, expired, or over quota.
func (m *Manager) SyncUser(user *store.User) {
	if m == nil || user == nil {
		return
	}
	m.flushMu.Lock()
	m.mu.Lock()
	uState := m.getOrCreateUserStateLocked(user)
	shouldKick := user.IsLocked() || uState.IsExpired(m.now()) || uState.IsQuotaExceeded()
	m.mu.Unlock()
	m.flushMu.Unlock()

	if shouldKick {
		m.KickUser(user.Username)
	}
}

// SyncUserExpiry updates a user's cached expiration timestamp (for example after
// first-use expiry activation) and kicks active sessions if already expired.
func (m *Manager) SyncUserExpiry(username string, expiresAt time.Time) {
	if m == nil || username == "" {
		return
	}
	var expUnix int64
	if !expiresAt.IsZero() {
		expUnix = expiresAt.UTC().Unix()
	}

	var shouldKick bool
	m.mu.Lock()
	if uState := m.users[username]; uState != nil {
		uState.ExpiresAtUnix.Store(expUnix)
		shouldKick = uState.IsExpired(m.now())
		if !shouldKick && !uState.IsQuotaExceeded() {
			uState.CutTriggered.Store(false)
		}
	}
	m.mu.Unlock()

	if shouldKick {
		m.KickUser(username)
	}
}

// PendingBytes returns the currently unflushed RAM bytes for username.
func (m *Manager) PendingBytes(username string) int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	uState := m.users[username]
	m.mu.Unlock()
	return uState.PendingTotal()
}

// PendingUsage returns the currently unflushed RAM upload and download bytes for username.
func (m *Manager) PendingUsage(username string) (up int64, down int64) {
	if m == nil || username == "" {
		return 0, 0
	}
	m.mu.Lock()
	uState := m.users[username]
	m.mu.Unlock()
	if uState == nil {
		return 0, 0
	}
	return uState.PendingUp.Load(), uState.PendingDown.Load()
}

// TotalPendingBytes returns aggregate unflushed RAM upload and download bytes across all tracked users.
func (m *Manager) TotalPendingBytes() (up int64, down int64) {
	if m == nil {
		return 0, 0
	}
	m.mu.Lock()
	for _, uState := range m.users {
		up = saturatingAdd(up, uState.PendingUp.Load())
		down = saturatingAdd(down, uState.PendingDown.Load())
	}
	m.mu.Unlock()
	return up, down
}

// ResetUserQuota coordinates against concurrent flushes, executes persistReset
// against durable storage FIRST, and zeroes in-memory pending/session counters
// only after DB persistence succeeds.
func (m *Manager) ResetUserQuota(ctx context.Context, username string, persistReset func(context.Context) error) error {
	if m == nil || username == "" {
		if persistReset != nil {
			return persistReset(ctx)
		}
		return nil
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()

	if persistReset != nil {
		if err := persistReset(ctx); err != nil {
			return err
		}
	}
	m.resetUserStateLocked(username)
	return nil
}

// ResetUsersQuotaBatch coordinates against concurrent flushes for a batch of
// users, holding flushMu across persistTx and in-memory UserState/Session byte
// zeroing so the periodic flusher cannot race and re-credit stale bytes.
func (m *Manager) ResetUsersQuotaBatch(ctx context.Context, usernames []string, persistTx func(context.Context) error) error {
	if m == nil {
		if persistTx != nil {
			return persistTx(ctx)
		}
		return nil
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()

	if persistTx != nil {
		if err := persistTx(ctx); err != nil {
			return err
		}
	}
	if len(usernames) == 0 {
		return nil
	}

	m.mu.Lock()
	states := make([]*UserState, 0, len(usernames))
	var sessions []*Session
	for _, username := range usernames {
		if username == "" {
			continue
		}
		if uState := m.users[username]; uState != nil {
			states = append(states, uState)
		}
		if list := m.sessions[username]; len(list) > 0 {
			sessions = append(sessions, list...)
		}
	}
	m.mu.Unlock()

	for _, uState := range states {
		uState.PersistedBytes.Store(0)
		uState.PendingUp.Store(0)
		uState.PendingDown.Store(0)
		uState.CutTriggered.Store(false)
	}
	for _, sess := range sessions {
		sess.UpBytes.Store(0)
		sess.DownBytes.Store(0)
	}
	return nil
}

// ResetUserState zeroes in-memory usage counters and clears cut triggers for username.
func (m *Manager) ResetUserState(username string) {
	if m == nil || username == "" {
		return
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	m.resetUserStateLocked(username)
}

func (m *Manager) resetUserStateLocked(username string) {
	m.mu.Lock()
	uState := m.users[username]
	sessions := append([]*Session(nil), m.sessions[username]...)
	m.mu.Unlock()

	if uState != nil {
		uState.PersistedBytes.Store(0)
		uState.PendingUp.Store(0)
		uState.PendingDown.Store(0)
		uState.CutTriggered.Store(false)
	}
	for _, sess := range sessions {
		sess.UpBytes.Store(0)
		sess.DownBytes.Store(0)
	}
}

// DeleteUserState kicks all active sessions for username and removes cached state.
func (m *Manager) DeleteUserState(username string) int {
	if m == nil || username == "" {
		return 0
	}
	kicked := m.KickUser(username)
	m.mu.Lock()
	delete(m.users, username)
	m.mu.Unlock()
	return kicked
}

// ActiveSessionCount returns the number of active sessions for username.
func (m *Manager) ActiveSessionCount(username string) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	n := len(m.sessions[username])
	m.mu.Unlock()
	return n
}

// ActiveSessions returns a point-in-time snapshot of all active sessions.
func (m *Manager) ActiveSessions() []SessionInfo {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	var out []SessionInfo
	for _, list := range m.sessions {
		for _, s := range list {
			out = append(out, SessionInfo{
				ID:          s.ID,
				Username:    s.Username,
				ClientIP:    s.ClientIP,
				Proto:       s.Proto,
				ConnectedAt: s.ConnectedAt,
				UpBytes:     s.UpBytes.Load(),
				DownBytes:   s.DownBytes.Load(),
			})
		}
	}
	m.mu.Unlock()
	return out
}
