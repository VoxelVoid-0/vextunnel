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
	PasswordHash       *string
	MaxDevices         *int
	QuotaBytes         *int64
	ExpiresAt          *time.Time
	ClearExpiry        bool
	Locked             *bool
	Note               *string
	Protocols          *string
	AllowedInbounds    *string
	GroupName          *string
	StartAfterFirstUse *bool
	ExpiryDays         *int
	MaxSpeedMbps       *int
	QuotaResetCycle    *string
}

func (u UserUpdate) isEmpty() bool {
	return u.PasswordHash == nil && u.MaxDevices == nil && u.QuotaBytes == nil &&
		u.ExpiresAt == nil && !u.ClearExpiry && u.Locked == nil && u.Note == nil &&
		u.Protocols == nil && u.AllowedInbounds == nil && u.GroupName == nil &&
		u.StartAfterFirstUse == nil && u.ExpiryDays == nil &&
		u.MaxSpeedMbps == nil && u.QuotaResetCycle == nil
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
	if upd.ExpiryDays != nil && *upd.ExpiryDays < 0 {
		return nil, fmt.Errorf("%w: expiry_days must be non-negative", ErrInvalidInput)
	}
	if upd.MaxSpeedMbps != nil {
		if err := ValidateMaxSpeedMbps(*upd.MaxSpeedMbps); err != nil {
			return nil, err
		}
	}
	var normalizedCycle string
	if upd.QuotaResetCycle != nil {
		norm, err := NormalizeQuotaResetCycle(*upd.QuotaResetCycle)
		if err != nil {
			return nil, err
		}
		normalizedCycle = norm
	}
	var normalizedProtos string
	if upd.Protocols != nil {
		norm, err := NormalizeProtocols(SplitProtocols(*upd.Protocols))
		if err != nil {
			return nil, err
		}
		normalizedProtos = norm
	}
	var normalizedInbounds string
	if upd.AllowedInbounds != nil {
		norm, err := NormalizeInbounds([]string{*upd.AllowedInbounds})
		if err != nil {
			return nil, err
		}
		normalizedInbounds = norm
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin atomic update tx for %q: %w", username, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row := tx.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE username = ?`, username)

	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return nil, fmt.Errorf("store: load user %q for atomic update: %w", username, err)
	}

	prevCycle, prevNext := u.QuotaResetCycle, u.NextQuotaResetAt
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
	if upd.Protocols != nil {
		u.Protocols = normalizedProtos
	}
	if upd.AllowedInbounds != nil {
		u.AllowedInbounds = normalizedInbounds
	}
	if upd.GroupName != nil {
		u.GroupName = strings.TrimSpace(*upd.GroupName)
	}
	if upd.StartAfterFirstUse != nil {
		u.StartAfterFirstUse = *upd.StartAfterFirstUse
	}
	if upd.ExpiryDays != nil {
		u.ExpiryDays = *upd.ExpiryDays
	}
	if upd.MaxSpeedMbps != nil {
		u.MaxSpeedMbps = *upd.MaxSpeedMbps
	}
	if upd.QuotaResetCycle != nil {
		u.QuotaResetCycle = normalizedCycle
	}
	if u.StartAfterFirstUse && u.ExpiryDays <= 0 && u.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: start_after_first_use requires expiry_days > 0", ErrInvalidInput)
	}

	now := time.Now().UTC().Truncate(time.Second)
	u.NextQuotaResetAt = ComputeUpdatedNextQuotaReset(prevCycle, u.QuotaResetCycle, prevNext, u.StartAfterFirstUse, u.ExpiresAt, now)
	if upd.ClearExpiry ||
		(upd.ExpiresAt != nil && (u.ExpiresAt.IsZero() || u.ExpiresAt.After(now))) ||
		(u.StartAfterFirstUse && u.ExpiresAt.IsZero()) {
		u.AlertFlags &^= AlertFlagExpired
	}
	if u.Locked {
		u.Status = StatusLocked
	} else {
		u.Status = computeUnlockedStatus(u.ExpiresAt, u.QuotaBytes, u.UsedBytes, now)
	}
	u.UpdatedAt = now

	var expUnix, nextResetUnix int64
	if !u.ExpiresAt.IsZero() {
		expUnix = u.ExpiresAt.UTC().Unix()
	}
	if !u.NextQuotaResetAt.IsZero() {
		nextResetUnix = u.NextQuotaResetAt.UTC().Unix()
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET password_hash = ?, protocols = ?, allowed_inbounds = ?, group_name = ?, status = ?, locked = ?,
		    max_devices = ?, quota_bytes = ?, alert_flags = ?, expires_at = ?, start_after_first_use = ?,
		    expiry_days = ?, note = ?, max_speed_mbps = ?, quota_reset_cycle = ?, next_quota_reset_at = ?, updated_at = ?
		WHERE username = ?`,
		u.PasswordHash, u.Protocols, u.AllowedInbounds, u.GroupName, u.Status, boolToInt(u.Locked),
		u.MaxDevices, u.QuotaBytes, u.AlertFlags, expUnix, boolToInt(u.StartAfterFirstUse),
		u.ExpiryDays, u.Note, u.MaxSpeedMbps, u.QuotaResetCycle, nextResetUnix, u.UpdatedAt.Unix(), username,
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

func computeUnlockedStatus(expiresAt time.Time, quotaBytes, usedBytes int64, now time.Time) string {
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		return StatusExpired
	}
	if quotaBytes > 0 && usedBytes >= quotaBytes {
		return StatusExhausted
	}
	return StatusActive
}
