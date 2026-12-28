package vless

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/netip"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (s *Server) handleHeaderError(ctx context.Context, err error, rawUUID [16]byte, clientIP netip.Addr, proto accounting.SessionProto, inboundID string) {
	if errors.Is(err, ErrInvalidVersion) {
		_ = subtle.ConstantTimeCompare(rawUUID[:], s.dummyUUID[:])
		s.recordAuthFailure(clientIP, err.Error(), inboundID)
		return
	}
	if errors.Is(err, ErrUnsupportedFlow) || errors.Is(err, ErrUnsupportedCommand) || errors.Is(err, ErrInvalidAddress) {
		user, ok := s.authenticateUUID(ctx, rawUUID, clientIP, inboundID)
		if !ok {
			return
		}
		if s.rateLimiter != nil {
			s.rateLimiter.RecordSuccess(clientIP)
		}
		s.logger.Warn("vless session denied",
			"event", "vless_session_denied",
			"reason", err.Error(),
			"ip", clientIP.String(),
			"username", user.Username,
			"proto", string(proto),
			"inbound", inboundID,
		)
		return
	}
	s.logger.Debug("vless pre-auth read failed", "ip", clientIP.String(), "inbound", inboundID, "err", err)
}

func (s *Server) authenticateUUID(ctx context.Context, rawUUID [16]byte, clientIP netip.Addr, inboundID string) (*store.User, bool) {
	dbCtx, cancel := context.WithTimeout(ctx, authDBTimeout)
	defer cancel()

	user, err := s.store.GetUserByUUID(dbCtx, store.FormatUUID(rawUUID))
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) || errors.Is(err, store.ErrInvalidInput) {
			_ = subtle.ConstantTimeCompare(rawUUID[:], s.dummyUUID[:])
			s.recordAuthFailure(clientIP, ErrAuthFailed.Error(), inboundID)
			return nil, false
		}
		s.logger.Warn("vless auth lookup error",
			"event", "vless_auth_error",
			"reason", err.Error(),
			"ip", clientIP.String(),
			"inbound", inboundID,
		)
		return nil, false
	}

	expected, parseErr := store.ParseUUID(user.UUID)
	if parseErr != nil || subtle.ConstantTimeCompare(rawUUID[:], expected[:]) != 1 {
		s.recordAuthFailure(clientIP, ErrAuthFailed.Error(), inboundID)
		return nil, false
	}
	return user, true
}

func (s *Server) recordAuthFailure(clientIP netip.Addr, reason, inboundID string) {
	if s.rateLimiter != nil {
		banned, failures := s.rateLimiter.RecordFailure(clientIP)
		if banned {
			s.logger.Warn("vless client ip temporarily banned",
				"event", "vless_ip_banned",
				"ip", clientIP.String(),
				"inbound", inboundID,
				"failures", failures,
			)
			if s.onIPBanned != nil {
				s.onIPBanned(clientIP, failures)
			}
		}
	}
	s.logger.Warn("vless auth failed",
		"event", "vless_auth_failed",
		"reason", reason,
		"ip", clientIP.String(),
		"inbound", inboundID,
	)
}

func (s *Server) checkPolicy(user *store.User, proto accounting.SessionProto, inboundID string, cmd byte) string {
	if user.IsLocked() {
		return accounting.ErrUserLocked.Error()
	}
	if !user.HasProtocol(string(proto)) {
		return ErrProtocolNotAllowed.Error()
	}
	if !user.AllowsInbound(inboundID) {
		return ErrInboundNotAllowed.Error()
	}
	if user.IsExpired(s.now().UTC()) {
		return accounting.ErrUserExpired.Error()
	}
	var pending int64
	if s.acct != nil {
		pending = s.acct.PendingBytes(user.Username)
	}
	if user.IsQuotaExceeded(pending) {
		return accounting.ErrQuotaExceeded.Error()
	}
	if (cmd == CmdUDP || cmd == CmdMux) && !s.udpEnabled {
		return ErrUDPDisabled.Error()
	}
	return ""
}

func (s *Server) activateOrTouchUser(ctx context.Context, user *store.User, clientIP netip.Addr, now time.Time, prevTouchUnix int64) {
	dbCtx, cancel := context.WithTimeout(ctx, authDBTimeout)
	defer cancel()

	if user.StartAfterFirstUse && user.ExpiresAt.IsZero() && user.ExpiryDays > 0 {
		expAt, _, err := s.store.ActivateFirstUseExpiry(dbCtx, user.Username, clientIP.String(), now)
		if err == nil && !expAt.IsZero() {
			user.ExpiresAt = expAt
			if s.acct != nil {
				s.acct.SyncUserExpiry(user.Username, expAt)
			}
			s.markTouched(user.Username, now.Unix())
		}
		return
	}

	nowUnix := now.Unix()
	if prevTouchUnix > 0 && nowUnix-prevTouchUnix < touchDBIntervalSec {
		return
	}
	if !user.LastConnectedAt.IsZero() && now.Sub(user.LastConnectedAt) < touchDBIntervalSec*time.Second {
		return
	}
	if !s.claimTouchWindow(user.Username, nowUnix) {
		return
	}
	_ = s.store.TouchUserConnection(dbCtx, user.Username, clientIP.String(), now)
}

func (s *Server) claimTouchWindow(username string, nowUnix int64) bool {
	s.touchMu.Lock()
	defer s.touchMu.Unlock()

	if len(s.lastDBTouch) > maxTouchCacheEntries {
		for k, ts := range s.lastDBTouch {
			if nowUnix-ts >= touchDBIntervalSec {
				delete(s.lastDBTouch, k)
			}
		}
	}
	if prev, ok := s.lastDBTouch[username]; ok && nowUnix-prev < touchDBIntervalSec {
		return false
	}
	s.lastDBTouch[username] = nowUnix
	return true
}

func (s *Server) markTouched(username string, nowUnix int64) {
	s.touchMu.Lock()
	s.lastDBTouch[username] = nowUnix
	s.touchMu.Unlock()
}
