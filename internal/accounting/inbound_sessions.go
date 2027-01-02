package accounting

import (
	"context"
	"net/netip"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// InboundLiveStats reports active sessions and unique online users for a named inbound.
type InboundLiveStats struct {
	ActiveSessions int
	OnlineUsers    int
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

// RegisterSessionWithInbound registers a ProtoSSH session associated with inboundID.
func (m *Manager) RegisterSessionWithInbound(
	user *store.User,
	clientIP netip.Addr,
	inboundID string,
	cancel context.CancelFunc,
	closeFn func(),
) (*Session, error) {
	return m.registerSession(user, clientIP.Unmap(), ProtoSSH, inboundID, cancel, closeFn)
}

// RegisterSessionWithProtoAndInbound enforces account status, expiry, quota,
// logical device slots, and per-user VLESS stream caps before registering a
// tracked Session bound to inboundID.
func (m *Manager) RegisterSessionWithProtoAndInbound(
	user *store.User,
	clientIP string,
	proto SessionProto,
	inboundID string,
	cancel context.CancelFunc,
	closeFn func(),
) (*Session, error) {
	if proto == "" {
		proto = ProtoSSH
	}
	return m.registerSession(user, parseClientIP(clientIP), proto, inboundID, cancel, closeFn)
}

// KickDisallowedInbounds selectively disconnects active sessions for username
// whose inbound ID or protocol is no longer permitted by user, leaving allowed
// sessions uninterrupted. If remaining sessions drop to 0, usage is flushed.
func (m *Manager) KickDisallowedInbounds(username string, user *store.User) int {
	if m == nil || username == "" || user == nil {
		return 0
	}

	var (
		revoked   []*Session
		remaining int
	)

	m.mu.Lock()
	list := m.sessions[username]
	if len(list) == 0 {
		m.mu.Unlock()
		return 0
	}
	kept := make([]*Session, 0, len(list))
	for _, sess := range list {
		if user.AllowsInbound(sess.InboundID) && user.HasProtocol(string(sess.Proto)) {
			kept = append(kept, sess)
		} else {
			revoked = append(revoked, sess)
		}
	}
	if len(revoked) == 0 {
		m.mu.Unlock()
		return 0
	}
	m.activeTCPConns.Add(-int64(len(revoked)))
	remaining = len(kept)
	if remaining == 0 {
		delete(m.sessions, username)
	} else {
		m.sessions[username] = kept
	}
	m.mu.Unlock()

	for _, sess := range revoked {
		sess.close()
	}
	if remaining == 0 && m.store != nil && !m.shuttingDown.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectFlushTimeout)
		if err := m.FlushUser(ctx, username); err != nil {
			m.logger.Warn("accounting inbound kick flush failed", "username", username, "err", err)
		}
		cancel()
	}
	return len(revoked)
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
				InboundID:   s.InboundID,
				ConnectedAt: s.ConnectedAt,
				UpBytes:     s.UpBytes.Load(),
				DownBytes:   s.DownBytes.Load(),
			})
		}
	}
	m.mu.Unlock()
	return out
}

// ActiveInboundStats returns active session and unique online user counts keyed
// by canonical inbound ID.
func (m *Manager) ActiveInboundStats() map[string]InboundLiveStats {
	stats := make(map[string]InboundLiveStats)
	if m == nil {
		return stats
	}
	m.mu.Lock()
	for _, list := range m.sessions {
		if len(list) == 0 {
			continue
		}
		seen := make(map[string]struct{}, 4)
		for _, s := range list {
			if s.InboundID == "" {
				continue
			}
			cur := stats[s.InboundID]
			cur.ActiveSessions++
			if _, ok := seen[s.InboundID]; !ok {
				seen[s.InboundID] = struct{}{}
				cur.OnlineUsers++
			}
			stats[s.InboundID] = cur
		}
	}
	m.mu.Unlock()
	return stats
}
