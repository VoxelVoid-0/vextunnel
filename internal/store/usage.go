package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

const userSelectColumns = `
	id, username, password_hash, sub_token, uuid, protocols, allowed_inbounds, group_name,
	status, locked, max_devices, quota_bytes, used_up_bytes, used_down_bytes, used_bytes,
	alert_flags, expires_at, start_after_first_use, expiry_days,
	last_connected_at, last_client_ip, note, created_at, updated_at,
	max_speed_mbps, quota_reset_cycle, next_quota_reset_at, egress_mode`

// AddUsageBytes atomically increments a user's RX/TX usage and daily stats.
func (s *Store) AddUsageBytes(ctx context.Context, username string, upBytes, downBytes int64) error {
	return s.AddUsageBatch(ctx, []UsageDelta{{
		Username:  username,
		UpBytes:   upBytes,
		DownBytes: downBytes,
	}})
}

// AddUsageBatch persists a slice of user usage increments inside one transaction.
func (s *Store) AddUsageBatch(ctx context.Context, deltas []UsageDelta) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if len(deltas) == 0 {
		return nil
	}

	merged := make(map[string]UsageDelta, len(deltas))
	for _, d := range deltas {
		if d.UpBytes < 0 || d.DownBytes < 0 {
			return fmt.Errorf("%w: negative usage delta", ErrInvalidInput)
		}
		if d.Username == "" || (d.UpBytes == 0 && d.DownBytes == 0) {
			continue
		}
		cur := merged[d.Username]
		cur.Username = d.Username
		if cur.UpBytes > math.MaxInt64-d.UpBytes || cur.DownBytes > math.MaxInt64-d.DownBytes {
			return fmt.Errorf("%w: usage delta overflow", ErrInvalidInput)
		}
		cur.UpBytes += d.UpBytes
		cur.DownBytes += d.DownBytes
		merged[d.Username] = cur
	}
	if len(merged) == 0 {
		return nil
	}

	now := time.Now().UTC()
	nowUnix := now.Unix()
	dayUTC := now.Format("2006-01-02")

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin usage batch tx: %w", err)
	}

	for _, d := range merged {
		if d.UpBytes > math.MaxInt64-d.DownBytes {
			_ = tx.Rollback()
			return fmt.Errorf("%w: combined usage overflow", ErrInvalidInput)
		}
		totalDelta := d.UpBytes + d.DownBytes
		var userID int64
		err := tx.QueryRowContext(ctx, `
			UPDATE users
			SET used_up_bytes   = used_up_bytes + ?,
			    used_down_bytes = used_down_bytes + ?,
			    used_bytes      = used_bytes + ?,
			    status = CASE
			        WHEN locked = 0 AND quota_bytes > 0 AND (used_bytes + ?) >= quota_bytes THEN ?
			        ELSE status
			    END,
			    updated_at      = ?
			WHERE username = ?
			RETURNING id`,
			d.UpBytes, d.DownBytes, totalDelta, totalDelta, StatusExhausted, nowUnix, d.Username,
		).Scan(&userID)
		if err != nil {
			_ = tx.Rollback()
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrUserNotFound, d.Username)
			}
			return fmt.Errorf("store: add usage for %q: %w", d.Username, err)
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO daily_usage (user_id, day_utc, up_bytes, down_bytes)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(user_id, day_utc) DO UPDATE SET
				up_bytes   = daily_usage.up_bytes + excluded.up_bytes,
				down_bytes = daily_usage.down_bytes + excluded.down_bytes`,
			userID, dayUTC, d.UpBytes, d.DownBytes,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: update daily_usage for %q: %w", d.Username, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit usage batch: %w", err)
	}
	return nil
}

// RecordAudit inserts a security/lifecycle event into audit_logs.
func (s *Store) RecordAudit(ctx context.Context, event, username, clientIP, detail string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if _, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO audit_logs (ts, event, username, client_ip, detail)
		VALUES (?, ?, ?, ?, ?)`,
		time.Now().UTC().Unix(), event, username, clientIP, detail,
	); err != nil {
		return fmt.Errorf("store: record audit %q: %w", event, err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(sc rowScanner) (User, error) {
	var (
		u             User
		lockedInt     int
		expUnix       int64
		startFirstInt int
		lastConnUnix  int64
		createUnix    int64
		updateUnix    int64
		nextResetUnix int64
	)
	err := sc.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.SubToken, &u.UUID, &u.Protocols, &u.AllowedInbounds, &u.GroupName,
		&u.Status, &lockedInt, &u.MaxDevices, &u.QuotaBytes, &u.UsedUpBytes, &u.UsedDownBytes, &u.UsedBytes,
		&u.AlertFlags, &expUnix, &startFirstInt, &u.ExpiryDays,
		&lastConnUnix, &u.LastClientIP, &u.Note, &createUnix, &updateUnix,
		&u.MaxSpeedMbps, &u.QuotaResetCycle, &nextResetUnix, &u.EgressMode,
	)
	if err != nil {
		return User{}, err
	}
	u.Locked = lockedInt != 0
	u.StartAfterFirstUse = startFirstInt != 0
	if expUnix > 0 {
		u.ExpiresAt = time.Unix(expUnix, 0).UTC()
	}
	if lastConnUnix > 0 {
		u.LastConnectedAt = time.Unix(lastConnUnix, 0).UTC()
	}
	if u.QuotaResetCycle == "" {
		u.QuotaResetCycle = QuotaResetNone
	}
	if u.EgressMode == "" {
		u.EgressMode = EgressModeInherit
	}
	if nextResetUnix > 0 {
		u.NextQuotaResetAt = time.Unix(nextResetUnix, 0).UTC()
	}
	u.CreatedAt = time.Unix(createUnix, 0).UTC()
	u.UpdatedAt = time.Unix(updateUnix, 0).UTC()
	return u, nil
}

func ensureOneRowAffected(res sql.Result, username string) error {
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: rows affected for %q: %w", username, err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: %s", ErrUserNotFound, username)
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
