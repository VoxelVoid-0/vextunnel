package accounting

import (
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
	m.mu.Unlock()

	for _, sess := range toClose {
		sess.close()
	}
	return len(toClose)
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
}

// SyncUser refreshes in-memory limits from an updated store.User and immediately
// kicks active sessions if the user is now locked, expired, or over quota.
func (m *Manager) SyncUser(user *store.User) {
	if m == nil || user == nil {
		return
	}
	m.mu.Lock()
	uState := m.getOrCreateUserStateLocked(user)
	shouldKick := user.IsLocked() || uState.IsExpired(m.now()) || uState.IsQuotaExceeded()
	m.mu.Unlock()

	if shouldKick {
		m.KickUser(user.Username)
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
				ConnectedAt: s.ConnectedAt,
				UpBytes:     s.UpBytes.Load(),
				DownBytes:   s.DownBytes.Load(),
			})
		}
	}
	m.mu.Unlock()
	return out
}
