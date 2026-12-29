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
	// AlertFlag80 tracks whether an 80% quota warning has been emitted.
	AlertFlag80 = 1 << 0
	// AlertFlag90 tracks whether a 90% quota warning has been emitted.
	AlertFlag90 = 1 << 1
	// AlertFlag100 tracks whether a 100% quota exceeded alert has been emitted.
	AlertFlag100 = 1 << 2
	// AlertFlagExpired tracks whether an account expiry alert has been emitted.
	AlertFlagExpired = 1 << 3
)

// DailyUsage represents aggregated upload/download traffic for a single UTC day.
type DailyUsage struct {
	DayUTC    string `json:"day_utc"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// AuditLog represents an administrative or security event entry.
type AuditLog struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"ts"`
	Event     string    `json:"event"`
	Username  string    `json:"username"`
	ClientIP  string    `json:"client_ip"`
	Detail    string    `json:"detail"`
}

// DBStats summarizes user counts and persisted traffic across the store.
type DBStats struct {
	TotalUsers     int   `json:"total_users"`
	ActiveUsers    int   `json:"active_users"`
	LockedUsers    int   `json:"locked_users"`
	ExpiredUsers   int   `json:"expired_users"`
	ExhaustedUsers int   `json:"exhausted_users"`
	DepletingUsers int   `json:"depleting_users"`
	TotalUpBytes   int64 `json:"total_up_bytes"`
	TotalDownBytes int64 `json:"total_down_bytes"`
	TotalUsedBytes int64 `json:"total_used_bytes"`
}

// GetUserBySubToken fetches a user by their 32-hex subscription token from the read pool.
func (s *Store) GetUserBySubToken(ctx context.Context, subToken string) (*User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	subToken = strings.TrimSpace(subToken)
	if subToken == "" {
		return nil, fmt.Errorf("%w: sub_token must not be empty", ErrInvalidInput)
	}
	row := s.readDB.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE sub_token = ?`, subToken)

	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: sub_token", ErrUserNotFound)
		}
		return nil, fmt.Errorf("store: get user by sub_token: %w", err)
	}
	return &u, nil
}

// UpdateMaxDevices updates a user's concurrent device cap (>= 1).
func (s *Store) UpdateMaxDevices(ctx context.Context, username string, maxDevices int) error {
	if s == nil || maxDevices < 1 {
		return fmt.Errorf("%w: max_devices must be >= 1", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET max_devices = ?, updated_at = ?
		WHERE username = ?`,
		maxDevices, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: update max_devices for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// UpdateNote updates the administrative note associated with a user.
func (s *Store) UpdateNote(ctx context.Context, username, note string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET note = ?, updated_at = ?
		WHERE username = ?`,
		note, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: update note for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// ResetUserQuota zeroes persisted usage counters and alert flags for username,
// restoring exhausted unlocked users back to active (or expired if past expiry).
func (s *Store) ResetUserQuota(ctx context.Context, username string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET used_up_bytes   = 0,
		    used_down_bytes = 0,
		    used_bytes      = 0,
		    alert_flags     = CASE
		        WHEN expires_at > 0 AND expires_at <= ? THEN (alert_flags & ?)
		        ELSE 0
		    END,
		    status = CASE
		        WHEN locked = 0 AND status = ? THEN
		            CASE WHEN expires_at > 0 AND expires_at <= ? THEN ? ELSE ? END
		        ELSE status
		    END,
		    updated_at      = ?
		WHERE username = ?`,
		nowUnix, AlertFlagExpired, StatusExhausted, nowUnix, StatusExpired, StatusActive, nowUnix, username,
	)
	if err != nil {
		return fmt.Errorf("store: reset quota for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// MarkAlertFlag atomically sets the bitmask flag on username if not already set.
// It returns true only when the flag transitioned from unset to set.
func (s *Store) MarkAlertFlag(ctx context.Context, username string, flag int) (bool, error) {
	if s == nil || flag == 0 || strings.TrimSpace(username) == "" {
		return false, fmt.Errorf("%w: invalid alert flag input", ErrInvalidInput)
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin alert flag tx: %w", err)
	}

	var curFlags int
	if err := tx.QueryRowContext(ctx,
		`SELECT alert_flags FROM users WHERE username = ?`, username,
	).Scan(&curFlags); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return false, fmt.Errorf("store: read alert flags for %q: %w", username, err)
	}

	if (curFlags & flag) != 0 {
		_ = tx.Rollback()
		return false, nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET alert_flags = alert_flags | ?, updated_at = ? WHERE username = ?`,
		flag, time.Now().UTC().Unix(), username,
	); err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("store: set alert flag for %q: %w", username, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit alert flag for %q: %w", username, err)
	}
	return true, nil
}

// ListDailyUsage returns per-day RX/TX totals ordered newest-first.
// When username is empty, usage is aggregated across all users.
func (s *Store) ListDailyUsage(ctx context.Context, username string, days int) ([]DailyUsage, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if days <= 0 {
		days = 30
	} else if days > 365 {
		days = 365
	}

	var (
		rows *sql.Rows
		err  error
	)
	username = strings.TrimSpace(username)
	if username != "" {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT d.day_utc, d.up_bytes, d.down_bytes
			FROM daily_usage d
			INNER JOIN users u ON u.id = d.user_id
			WHERE u.username = ?
			ORDER BY d.day_utc DESC
			LIMIT ?`, username, days)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT day_utc, COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0)
			FROM daily_usage
			GROUP BY day_utc
			ORDER BY day_utc DESC
			LIMIT ?`, days)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list daily usage: %w", err)
	}
	defer rows.Close()

	var out []DailyUsage
	for rows.Next() {
		var d DailyUsage
		if err := rows.Scan(&d.DayUTC, &d.UpBytes, &d.DownBytes); err != nil {
			return nil, fmt.Errorf("store: scan daily usage: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate daily usage: %w", err)
	}
	return out, nil
}

// ListAuditLogs returns recent audit_logs rows ordered newest-first.
func (s *Store) ListAuditLogs(ctx context.Context, username string, limit int) ([]AuditLog, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = 50
	} else if limit > 500 {
		limit = 500
	}

	var (
		rows *sql.Rows
		err  error
	)
	username = strings.TrimSpace(username)
	if username != "" {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT id, ts, event, username, client_ip, detail
			FROM audit_logs
			WHERE username = ?
			ORDER BY ts DESC, id DESC
			LIMIT ?`, username, limit)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT id, ts, event, username, client_ip, detail
			FROM audit_logs
			ORDER BY ts DESC, id DESC
			LIMIT ?`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list audit logs: %w", err)
	}
	defer rows.Close()

	var out []AuditLog
	for rows.Next() {
		var (
			entry  AuditLog
			tsUnix int64
		)
		if err := rows.Scan(&entry.ID, &tsUnix, &entry.Event, &entry.Username, &entry.ClientIP, &entry.Detail); err != nil {
			return nil, fmt.Errorf("store: scan audit log: %w", err)
		}
		entry.Timestamp = time.Unix(tsUnix, 0).UTC()
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate audit logs: %w", err)
	}
	return out, nil
}

// Stats returns aggregate user counts and byte totals from the read pool.
func (s *Store) Stats(ctx context.Context) (DBStats, error) {
	if s == nil {
		return DBStats{}, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	soonUnix := nowUnix + int64((72 * time.Hour).Seconds())
	var st DBStats
	err := s.readDB.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN locked = 0 AND status != ? AND (expires_at = 0 OR expires_at > ?) AND (quota_bytes = 0 OR used_bytes < quota_bytes) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN locked = 1 OR status = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN locked = 0 AND status != ? AND expires_at > 0 AND expires_at <= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN locked = 0 AND status != ? AND (expires_at = 0 OR expires_at > ?) AND (status = ? OR (quota_bytes > 0 AND used_bytes >= quota_bytes)) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN locked = 0 AND status != ? AND status != ? AND (expires_at = 0 OR expires_at > ?) AND (quota_bytes = 0 OR used_bytes < quota_bytes) AND ((quota_bytes > 0 AND used_bytes * 100 >= quota_bytes * 80) OR (expires_at > ? AND expires_at <= ?)) THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(used_up_bytes), 0),
			COALESCE(SUM(used_down_bytes), 0),
			COALESCE(SUM(used_bytes), 0)
		FROM users`,
		StatusLocked, nowUnix,
		StatusLocked,
		StatusLocked, nowUnix,
		StatusLocked, nowUnix, StatusExhausted,
		StatusLocked, StatusExhausted, nowUnix, nowUnix, soonUnix,
	).Scan(
		&st.TotalUsers,
		&st.ActiveUsers,
		&st.LockedUsers,
		&st.ExpiredUsers,
		&st.ExhaustedUsers,
		&st.DepletingUsers,
		&st.TotalUpBytes,
		&st.TotalDownBytes,
		&st.TotalUsedBytes,
	)
	if err != nil {
		return DBStats{}, fmt.Errorf("store: query stats: %w", err)
	}
	return st, nil
}
