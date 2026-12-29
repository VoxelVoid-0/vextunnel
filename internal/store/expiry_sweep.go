package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	defaultExpirySweepLimit = 32
	maxExpirySweepLimit     = 500
)

// ListExpiredSweepCandidates queries the read pool for up to limit unlocked
// expired users (locked = 0 AND expires_at > 0 AND expires_at <= nowUnix)
// that either still have status != 'expired' OR lack AlertFlagExpired (when
// includeUnalerted is true). Returns 0 rows with zero write-lock contention
// during steady state.
func (s *Store) ListExpiredSweepCandidates(ctx context.Context, now time.Time, includeUnalerted bool, limit int) ([]User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()
	if limit <= 0 {
		limit = defaultExpirySweepLimit
	} else if limit > maxExpirySweepLimit {
		limit = maxExpirySweepLimit
	}

	var (
		rows *sql.Rows
		err  error
	)
	if includeUnalerted {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT `+userSelectColumns+`
			FROM users
			WHERE locked = 0 AND expires_at > 0 AND expires_at <= ?
			  AND (status != ? OR (alert_flags & ?) = 0)
			ORDER BY expires_at ASC, id ASC
			LIMIT ?`,
			nowUnix, StatusExpired, AlertFlagExpired, limit,
		)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT `+userSelectColumns+`
			FROM users
			WHERE locked = 0 AND expires_at > 0 AND expires_at <= ?
			  AND status != ?
			ORDER BY expires_at ASC, id ASC
			LIMIT ?`,
			nowUnix, StatusExpired, limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list expired sweep candidates: %w", err)
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan expired sweep candidate: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate expired sweep candidates: %w", err)
	}
	return out, nil
}

// ExpireUserNow atomically transitions an unlocked expired user's persisted
// status to 'expired', records one "user_expired" audit_logs row if status
// newly transitioned, and (when markAlertFlag is true) sets AlertFlagExpired
// if unset. Returns the current User snapshot and newlyAlerted == true strictly
// on the single winning transition of AlertFlagExpired from 0 -> 1.
func (s *Store) ExpireUserNow(ctx context.Context, username string, now time.Time, markAlertFlag bool) (*User, bool, error) {
	if s == nil || strings.TrimSpace(username) == "" {
		return nil, false, fmt.Errorf("%w: invalid expire user input", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("store: begin expire user tx for %q: %w", username, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	row := tx.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE username = ?`, username)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return nil, false, fmt.Errorf("store: load user %q for expiry: %w", username, err)
	}

	if u.Locked || u.ExpiresAt.IsZero() || u.ExpiresAt.UTC().Unix() > nowUnix {
		return &u, false, nil
	}

	statusChanged := u.Status != StatusExpired
	newlyAlerted := markAlertFlag && (u.AlertFlags&AlertFlagExpired) == 0
	if !statusChanged && !newlyAlerted {
		return &u, false, nil
	}

	if statusChanged {
		u.Status = StatusExpired
	}
	if newlyAlerted {
		u.AlertFlags |= AlertFlagExpired
	}
	u.UpdatedAt = time.Unix(nowUnix, 0).UTC()

	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET status = ?, alert_flags = ?, updated_at = ?
		WHERE id = ?`,
		u.Status, u.AlertFlags, nowUnix, u.ID,
	); err != nil {
		return nil, false, fmt.Errorf("store: expire user %q: %w", username, err)
	}

	if statusChanged {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO audit_logs (ts, event, username, client_ip, detail)
			VALUES (?, ?, ?, ?, ?)`,
			nowUnix, "user_expired", u.Username, "", "account expired",
		); err != nil {
			return nil, false, fmt.Errorf("store: record expiry audit for %q: %w", username, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("store: commit expire user %q: %w", username, err)
	}
	return &u, newlyAlerted, nil
}

// ClearAlertFlag clears bit mask flag on username (used if notification queue drops).
func (s *Store) ClearAlertFlag(ctx context.Context, username string, flag int) error {
	if s == nil || flag == 0 || strings.TrimSpace(username) == "" {
		return fmt.Errorf("%w: invalid clear alert flag input", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET alert_flags = alert_flags - (alert_flags & ?),
		    updated_at  = ?
		WHERE username = ?`,
		flag, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: clear alert flag for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}
