package sshserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"maps"
	"net/netip"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const authDBLookupTimeout = 3 * time.Second

// ErrAuthFailed is returned when SSH credentials are invalid.
var ErrAuthFailed = errors.New("sshserver: authentication failed")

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

// SQLiteAuthenticator verifies VPN accounts stored in SQLite using PBKDF2/Argon2id
// and enforces lock, expiry, and quota states before granting SSH access.
type SQLiteAuthenticator struct {
	store *store.Store
	acct  *accounting.Manager
}

// NewSQLiteAuthenticator constructs an Authenticator backed by st and optional
// live accounting state acct.
func NewSQLiteAuthenticator(st *store.Store, acct *accounting.Manager) *SQLiteAuthenticator {
	return &SQLiteAuthenticator{
		store: st,
		acct:  acct,
	}
}

// Authenticate verifies credentials and account eligibility against SQLite.
func (a *SQLiteAuthenticator) Authenticate(username string, password []byte, clientIP netip.Addr) error {
	_, err := a.AuthenticateUser(username, password, clientIP)
	return err
}

// AuthenticateUser verifies credentials and returns the resolved User record.
func (a *SQLiteAuthenticator) AuthenticateUser(username string, password []byte, _ netip.Addr) (*store.User, error) {
	if a == nil || a.store == nil || username == "" || len(password) == 0 {
		security.DummyVerifyPassword(password)
		return nil, ErrAuthFailed
	}

	ctx, cancel := context.WithTimeout(context.Background(), authDBLookupTimeout)
	defer cancel()

	user, err := a.store.GetUser(ctx, username)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			security.DummyVerifyPassword(password)
			return nil, ErrAuthFailed
		}
		return nil, err
	}

	if !security.VerifyPassword(user.PasswordHash, password) {
		return nil, ErrAuthFailed
	}
	if user.IsLocked() {
		return nil, accounting.ErrUserLocked
	}
	if user.IsExpired(time.Now().UTC()) {
		return nil, accounting.ErrUserExpired
	}
	var pending int64
	if a.acct != nil {
		pending = a.acct.PendingBytes(username)
	}
	if user.IsQuotaExceeded(pending) {
		return nil, accounting.ErrQuotaExceeded
	}
	return user, nil
}

func (s *Server) serverConfigFor(
	clientIP netip.Addr,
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
			return s.authenticateConn(meta.User(), password, clientIP, cancel, closeRaw, countedConn)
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
	cancel context.CancelFunc,
	closeRaw func(),
	countedConn *accounting.CountingConn,
) (*ssh.Permissions, error) {
	if s.rateLimiter != nil && s.rateLimiter.IsBanned(clientIP) {
		s.logger.Warn("ssh auth failed",
			"event", "ssh_auth_failed",
			"reason", "rate_limited",
			"ip", clientIP.String(),
			"username", username,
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
			)
		case isSessionDeniedError(err):
			s.logger.Warn("ssh session denied",
				"event", "ssh_session_denied",
				"reason", err.Error(),
				"ip", clientIP.String(),
				"username", username,
			)
		default:
			s.logger.Warn("ssh auth error",
				"event", "ssh_auth_error",
				"reason", err.Error(),
				"ip", clientIP.String(),
				"username", username,
			)
		}
		return nil, ErrAuthFailed
	}

	if s.rateLimiter != nil {
		s.rateLimiter.RecordSuccess(clientIP)
	}

	if s.accounting != nil {
		sess, regErr := s.accounting.RegisterSession(user, clientIP, cancel, closeRaw)
		if regErr != nil {
			s.logger.Warn("ssh session denied",
				"event", "ssh_session_denied",
				"reason", regErr.Error(),
				"ip", clientIP.String(),
				"username", username,
			)
			return nil, ErrAuthFailed
		}
		countedConn.Attach(sess)
	}

	s.logger.Info("ssh auth succeeded",
		"event", "ssh_auth_succeeded",
		"ip", clientIP.String(),
		"username", username,
	)
	return &ssh.Permissions{
		Extensions: map[string]string{
			"username":  username,
			"client_ip": clientIP.String(),
		},
	}, nil
}

func isSessionDeniedError(err error) bool {
	return errors.Is(err, accounting.ErrQuotaExceeded) ||
		errors.Is(err, accounting.ErrUserExpired) ||
		errors.Is(err, accounting.ErrUserLocked) ||
		errors.Is(err, accounting.ErrMaxDevicesReached)
}
