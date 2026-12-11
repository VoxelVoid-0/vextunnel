package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UserUpdate describes a partial multi-field update applied atomically in one transaction.
type UserUpdate struct {
	PasswordHash *string
	MaxDevices   *int
	QuotaBytes   *int64
	ExpiresAt    *time.Time
	ClearExpiry  bool
	Locked       *bool
	Note         *string
}

func (u UserUpdate) isEmpty() bool {
	return u.PasswordHash == nil && u.MaxDevices == nil && u.QuotaBytes == nil &&
		u.ExpiresAt == nil && !u.ClearExpiry && u.Locked == nil && u.Note == nil
}

// UpdateUserAtomic applies all requested user field changes and optionally inserts
// an audit_logs entry inside a single SQLite write transaction.
func (s *Store) UpdateUserAtomic(ctx context.Context, username string, upd UserUpdate, auditEvent, auditClientIP, auditDetail string) (*User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if upd.isEmpty() {
		return nil, fmt.Errorf("%w: empty user update", ErrInvalidInput)
	}
	if upd.PasswordHash != nil && strings.TrimSpace(*upd.PasswordHash) == "" {
		return nil, fmt.Errorf("%w: password_hash must not be empty", ErrInvalidInput)
	}
	if upd.MaxDevices != nil && *upd.MaxDevices < 1 {
		return nil, fmt.Errorf("%w: max_devices must be >= 1", ErrInvalidInput)
	}
	if upd.QuotaBytes != nil && *upd.QuotaBytes < 0 {
		return nil, fmt.Errorf("%w: quota_bytes must be non-negative", ErrInvalidInput)
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin atomic update tx for %q: %w", username, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row := tx.QueryRowContext(ctx, `
		SELECT id, username, password_hash, sub_token, status, locked,
		       max_devices, quota_bytes, used_up_bytes, used_down_bytes, used_bytes,
		       alert_flags, expires_at, note, created_at, updated_at
		FROM users WHERE username = ?`, username)

	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return nil, fmt.Errorf("store: load user %q for atomic update: %w", username, err)
	}

	if upd.PasswordHash != nil {
		u.PasswordHash = *upd.PasswordHash
	}
	if upd.MaxDevices != nil {
		u.MaxDevices = *upd.MaxDevices
	}
	if upd.QuotaBytes != nil {
		u.QuotaBytes = *upd.QuotaBytes
	}
	if upd.ClearExpiry {
		u.ExpiresAt = time.Time{}
	} else if upd.ExpiresAt != nil {
		if upd.ExpiresAt.IsZero() {
			u.ExpiresAt = time.Time{}
		} else {
			u.ExpiresAt = time.Unix(upd.ExpiresAt.UTC().Unix(), 0).UTC()
		}
	}
	if upd.Locked != nil {
		u.Locked = *upd.Locked
	}
	if upd.Note != nil {
		u.Note = *upd.Note
	}

	now := time.Now().UTC().Truncate(time.Second)
	if u.Locked {
		u.Status = StatusLocked
	} else {
		u.Status = computeUnlockedStatus(u.ExpiresAt, u.QuotaBytes, u.UsedBytes, now)
	}
	u.UpdatedAt = now

	var expUnix int64
	if !u.ExpiresAt.IsZero() {
		expUnix = u.ExpiresAt.UTC().Unix()
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET password_hash = ?, status = ?, locked = ?, max_devices = ?,
		    quota_bytes = ?, expires_at = ?, note = ?, updated_at = ?
		WHERE username = ?`,
		u.PasswordHash, u.Status, boolToInt(u.Locked), u.MaxDevices,
		u.QuotaBytes, expUnix, u.Note, u.UpdatedAt.Unix(), username,
	)
	if err != nil {
		return nil, fmt.Errorf("store: update user %q: %w", username, err)
	}
	if err := ensureOneRowAffected(res, username); err != nil {
		return nil, err
	}

	if auditEvent != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO audit_logs (ts, event, username, client_ip, detail)
			VALUES (?, ?, ?, ?, ?)`,
			now.Unix(), auditEvent, username, auditClientIP, auditDetail,
		); err != nil {
			return nil, fmt.Errorf("store: record audit for %q: %w", username, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit atomic update for %q: %w", username, err)
	}
	return &u, nil
}

func computeUnlockedStatus(expiresAt time.Time, quotaBytes, usedBytes int64, now time.Time) string {
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		return StatusExpired
	}
	if quotaBytes > 0 && usedBytes >= quotaBytes {
		return StatusExhausted
	}
	return StatusActive
}
