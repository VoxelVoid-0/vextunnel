package sshserver

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const authDBLookupTimeout = 3 * time.Second

// SQLiteAuthenticator verifies VPN accounts stored in SQLite using PBKDF2/Argon2id
// and enforces lock, expiry, and quota states before granting SSH access.
type SQLiteAuthenticator struct {
	store       *store.Store
	acct        *accounting.Manager
	touchMu     sync.Mutex
	lastDBTouch map[string]int64
}

// NewSQLiteAuthenticator constructs an Authenticator backed by st and optional
// live accounting state acct.
func NewSQLiteAuthenticator(st *store.Store, acct *accounting.Manager) *SQLiteAuthenticator {
	return &SQLiteAuthenticator{
		store:       st,
		acct:        acct,
		lastDBTouch: make(map[string]int64),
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
	if !user.HasProtocol(store.ProtoSSH) {
		return nil, ErrProtocolNotAllowed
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

func (a *SQLiteAuthenticator) onAuthSuccess(user *store.User, clientIP netip.Addr, prevTouchUnix int64) {
	if a == nil || a.store == nil || user == nil {
		return
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), authDBLookupTimeout)
	defer cancel()

	if user.StartAfterFirstUse && user.ExpiresAt.IsZero() && user.ExpiryDays > 0 {
		expAt, _, err := a.store.ActivateFirstUseExpiry(ctx, user.Username, clientIP.String(), now)
		if err == nil && !expAt.IsZero() {
			user.ExpiresAt = expAt
			if a.acct != nil {
				a.acct.SyncUserExpiry(user.Username, expAt)
			}
			a.touchMu.Lock()
			if a.lastDBTouch == nil {
				a.lastDBTouch = make(map[string]int64)
			}
			a.lastDBTouch[user.Username] = now.Unix()
			a.touchMu.Unlock()
		}
		return
	}

	nowUnix := now.Unix()
	if prevTouchUnix > 0 && nowUnix-prevTouchUnix < 60 {
		return
	}
	if !user.LastConnectedAt.IsZero() && now.Sub(user.LastConnectedAt) < 60*time.Second {
		return
	}
	a.touchMu.Lock()
	if a.lastDBTouch == nil {
		a.lastDBTouch = make(map[string]int64)
	}
	if len(a.lastDBTouch) > 4096 {
		clear(a.lastDBTouch)
	}
	prev, ok := a.lastDBTouch[user.Username]
	if ok && nowUnix-prev < 60 {
		a.touchMu.Unlock()
		return
	}
	a.lastDBTouch[user.Username] = nowUnix
	a.touchMu.Unlock()

	_ = a.store.TouchUserConnection(ctx, user.Username, clientIP.String(), now)
}
