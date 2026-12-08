package sshserver

import (
	"crypto/subtle"
	"errors"
	"maps"
	"net/netip"
)

// ErrAuthFailed is returned when SSH credentials are invalid.
var ErrAuthFailed = errors.New("sshserver: authentication failed")

// Authenticator verifies SSH password authentication attempts.
type Authenticator interface {
	Authenticate(username string, password []byte, clientIP netip.Addr) error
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
