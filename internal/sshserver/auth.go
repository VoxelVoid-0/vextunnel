package sshserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"maps"
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// ErrAuthFailed is returned when SSH credentials are invalid.
var ErrAuthFailed = errors.New("sshserver: authentication failed")

// ErrProtocolNotAllowed indicates the user account is not permitted to use SSH.
var ErrProtocolNotAllowed = errors.New("sshserver: ssh protocol not allowed for user")

// ErrInboundNotAllowed indicates the user account is not permitted on this inbound.
var ErrInboundNotAllowed = errors.New("sshserver: inbound not allowed for user")

// Authenticator verifies SSH password authentication attempts.
type Authenticator interface {
	Authenticate(username string, password []byte, clientIP netip.Addr) error
}

// UserAuthenticator extends Authenticator to return the resolved store.User
// record for session registration and quota accounting.
type UserAuthenticator interface {
	Authenticator
	AuthenticateUser(username string, password []byte, clientIP netip.Addr) (*store.User, error)
}

// StaticAuthenticator validates passwords against a Phase 1 PoC config user map
// using constant-time comparison.
type StaticAuthenticator struct {
	users     map[string][]byte
	dummyPass []byte
}

// NewStaticAuthenticator copies users into an immutable constant-time verifier.
func NewStaticAuthenticator(users map[string]string) *StaticAuthenticator {
	copied := make(map[string][]byte, len(users))
	for k, v := range maps.Clone(users) {
		copied[k] = []byte(v)
	}
	return &StaticAuthenticator{
		users:     copied,
		dummyPass: []byte("vextunnel-dummy-constant-time-pad"),
	}
}

// Authenticate verifies username and password in constant time.
func (a *StaticAuthenticator) Authenticate(username string, password []byte, _ netip.Addr) error {
	if a == nil || username == "" {
		return ErrAuthFailed
	}
	expected, ok := a.users[username]
	if !ok {
		_ = subtle.ConstantTimeCompare(password, a.dummyPass)
		return ErrAuthFailed
	}
	if subtle.ConstantTimeCompare(password, expected) != 1 {
		return ErrAuthFailed
	}
	return nil
}

type connectionTracker interface {
	onAuthSuccess(user *store.User, clientIP netip.Addr, prevTouchUnix int64)
}

func (s *Server) serverConfigFor(
	clientIP netip.Addr,
	inboundID string,
	cancel context.CancelFunc,
	closeRaw func(),
	countedConn *accounting.CountingConn,
) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		Config:        s.sshAlgConfig,
		ServerVersion: defaultServerVersion,
		MaxAuthTries:  defaultMaxAuthTries,
		NoClientAuth:  false,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return s.authenticateConn(meta.User(), password, clientIP, inboundID, cancel, closeRaw, countedConn)
		},
	}
	for _, key := range s.hostKeys {
		cfg.AddHostKey(key)
	}
	return cfg
}

func (s *Server) authenticateConn(
	username string,
	password []byte,
	clientIP netip.Addr,
	inboundID string,
	cancel context.CancelFunc,
	closeRaw func(),
	countedConn *accounting.CountingConn,
) (*ssh.Permissions, error) {
	inboundID = strings.ToLower(strings.TrimSpace(inboundID))
	if s.rateLimiter != nil && s.rateLimiter.IsBanned(clientIP) {
		s.logger.Warn("ssh auth failed",
			"event", "ssh_auth_failed",
			"reason", "rate_limited",
			"ip", clientIP.String(),
			"username", username,
			"inbound", inboundID,
		)
		return nil, ErrAuthFailed
	}

	var (
		user *store.User
		err  error
	)
	if ua, ok := s.auth.(UserAuthenticator); ok {
		user, err = ua.AuthenticateUser(username, password, clientIP)
	} else {
		err = s.auth.Authenticate(username, password, clientIP)
		if err == nil {
			user = &store.User{
				Username:   username,
				Status:     store.StatusActive,
				MaxDevices: 1,
			}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrAuthFailed):
			if s.rateLimiter != nil {
				banned, failures := s.rateLimiter.RecordFailure(clientIP)
				if banned {
					s.logger.Warn("ssh client ip temporarily banned",
						"event", "ssh_ip_banned",
						"ip", clientIP.String(),
						"inbound", inboundID,
						"failures", failures,
					)
					if s.onIPBanned != nil {
						s.onIPBanned(clientIP, failures)
					}
				}
			}
			s.logger.Warn("ssh auth failed",
				"event", "ssh_auth_failed",
				"reason", err.Error(),
				"ip", clientIP.String(),
				"username", username,
				"inbound", inboundID,
			)
		case isSessionDeniedError(err):
			if s.rateLimiter != nil {
				s.rateLimiter.RecordSuccess(clientIP)
			}
			s.logger.Warn("ssh session denied",
				"event", "ssh_session_denied",
				"reason", err.Error(),
				"ip", clientIP.String(),
				"username", username,
				"inbound", inboundID,
			)
		default:
			s.logger.Warn("ssh auth error",
				"event", "ssh_auth_error",
				"reason", err.Error(),
				"ip", clientIP.String(),
				"username", username,
				"inbound", inboundID,
			)
		}
		return nil, ErrAuthFailed
	}

	if !user.AllowsInbound(inboundID) {
		if s.rateLimiter != nil {
			s.rateLimiter.RecordSuccess(clientIP)
		}
		s.logger.Warn("ssh session denied",
			"event", "ssh_session_denied",
			"reason", ErrInboundNotAllowed.Error(),
			"ip", clientIP.String(),
			"username", username,
			"inbound", inboundID,
		)
		return nil, ErrAuthFailed
	}

	if s.rateLimiter != nil {
		s.rateLimiter.RecordSuccess(clientIP)
	}

	var prevTouchUnix int64
	if s.accounting != nil {
		prevTouchUnix = s.accounting.UserLiveMetrics(user.Username).LastTouchUnix
		sess, regErr := s.accounting.RegisterSessionWithInbound(user, clientIP, inboundID, cancel, closeRaw)
		if regErr != nil {
			s.logger.Warn("ssh session denied",
				"event", "ssh_session_denied",
				"reason", regErr.Error(),
				"ip", clientIP.String(),
				"username", username,
				"inbound", inboundID,
			)
			return nil, ErrAuthFailed
		}
		countedConn.Attach(sess)
	}
	if tracker, ok := s.auth.(connectionTracker); ok {
		tracker.onAuthSuccess(user, clientIP, prevTouchUnix)
	}

	s.logger.Info("ssh auth succeeded",
		"event", "ssh_auth_succeeded",
		"ip", clientIP.String(),
		"username", username,
		"inbound", inboundID,
	)
	return &ssh.Permissions{
		Extensions: map[string]string{
			"username":    username,
			"client_ip":   clientIP.String(),
			"inbound":     inboundID,
			"egress_mode": user.EgressMode,
		},
	}, nil
}

func isSessionDeniedError(err error) bool {
	return errors.Is(err, accounting.ErrQuotaExceeded) ||
		errors.Is(err, accounting.ErrUserExpired) ||
		errors.Is(err, accounting.ErrUserLocked) ||
		errors.Is(err, accounting.ErrMaxDevicesReached) ||
		errors.Is(err, ErrProtocolNotAllowed) ||
		errors.Is(err, ErrInboundNotAllowed)
}
