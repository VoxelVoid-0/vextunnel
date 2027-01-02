package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SetLocked locks or unlocks a user account and recomputes its effective status
// from expiry and quota state when unlocking.
func (s *Store) SetLocked(ctx context.Context, username string, locked bool) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	var (
		res sql.Result
		err error
	)
	if locked {
		res, err = s.writeDB.ExecContext(ctx, `
			UPDATE users SET locked = 1, status = ?, updated_at = ?
			WHERE username = ?`,
			StatusLocked, nowUnix, username,
		)
	} else {
		res, err = s.writeDB.ExecContext(ctx, `
			UPDATE users
			SET locked = 0,
			    status = CASE
			        WHEN expires_at > 0 AND expires_at <= ? THEN ?
			        WHEN quota_bytes > 0 AND used_bytes >= quota_bytes THEN ?
			        ELSE ?
			    END,
			    updated_at = ?
			WHERE username = ?`,
			nowUnix, StatusExpired, StatusExhausted, StatusActive, nowUnix, username,
		)
	}
	if err != nil {
		return fmt.Errorf("store: set locked for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// UpdatePassword updates a user's stored password hash.
func (s *Store) UpdatePassword(ctx context.Context, username, passwordHash string) error {
	if s == nil || strings.TrimSpace(passwordHash) == "" {
		return fmt.Errorf("%w: password_hash must not be empty", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET password_hash = ?, updated_at = ?
		WHERE username = ?`,
		passwordHash, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: update password for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// UpdateQuota updates a user's byte quota limit (0 means unlimited) and recomputes status.
func (s *Store) UpdateQuota(ctx context.Context, username string, quotaBytes int64) error {
	if s == nil || quotaBytes < 0 {
		return fmt.Errorf("%w: quota_bytes must be non-negative", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET quota_bytes = ?,
		    status = CASE
		        WHEN locked = 1 THEN ?
		        WHEN expires_at > 0 AND expires_at <= ? THEN ?
		        WHEN ? > 0 AND used_bytes >= ? THEN ?
		        ELSE ?
		    END,
		    updated_at = ?
		WHERE username = ?`,
		quotaBytes, StatusLocked, nowUnix, StatusExpired,
		quotaBytes, quotaBytes, StatusExhausted, StatusActive,
		nowUnix, username,
	)
	if err != nil {
		return fmt.Errorf("store: update quota for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// UpdateExpiry updates a user's expiration timestamp (zero clears expiration) and recomputes status.
func (s *Store) UpdateExpiry(ctx context.Context, username string, expiresAt time.Time) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	var expUnix int64
	if !expiresAt.IsZero() {
		expUnix = expiresAt.UTC().Unix()
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET expires_at = ?,
		    alert_flags = CASE
		        WHEN ? = 0 OR ? > ? THEN alert_flags - (alert_flags & ?)
		        ELSE alert_flags
		    END,
		    status = CASE
		        WHEN locked = 1 THEN ?
		        WHEN ? > 0 AND ? <= ? THEN ?
		        WHEN quota_bytes > 0 AND used_bytes >= quota_bytes THEN ?
		        ELSE ?
		    END,
		    updated_at = ?
		WHERE username = ?`,
		expUnix, expUnix, expUnix, nowUnix, AlertFlagExpired,
		StatusLocked, expUnix, expUnix, nowUnix, StatusExpired,
		StatusExhausted, StatusActive, nowUnix, username,
	)
	if err != nil {
		return fmt.Errorf("store: update expiry for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}
