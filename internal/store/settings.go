package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrSettingNotFound indicates a requested settings key does not exist.
	ErrSettingNotFound = errors.New("store: setting not found")
	// ErrSessionNotFound indicates an admin session token_hash does not exist.
	ErrSessionNotFound = errors.New("store: admin session not found")
)

// AdminSession represents a persisted web-panel administrative session.
type AdminSession struct {
	TokenHash string    `json:"token_hash"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
}

// IsExpired reports whether the admin session expiration timestamp has passed.
func (a AdminSession) IsExpired(now time.Time) bool {
	return !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt)
}

// GetSetting fetches the value stored under key from the read pool.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	if s == nil {
		return "", fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", fmt.Errorf("%w: setting key must not be empty", ErrInvalidInput)
	}
	var val string
	err := s.readDB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: %s", ErrSettingNotFound, key)
		}
		return "", fmt.Errorf("store: get setting %q: %w", key, err)
	}
	return val, nil
}

// UpsertSetting inserts or updates key with value.
func (s *Store) UpsertSetting(ctx context.Context, key, value string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("%w: setting key must not be empty", ErrInvalidInput)
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value      = excluded.value,
			updated_at = excluded.updated_at`,
		key, value, time.Now().UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("store: upsert setting %q: %w", key, err)
	}
	return nil
}

// ListSettings returns all key/value settings from the read pool.
func (s *Store) ListSettings(ctx context.Context) (map[string]string, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	rows, err := s.readDB.QueryContext(ctx, `SELECT key, value FROM settings ORDER BY key ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list settings: %w", err)
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("store: scan setting: %w", err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate settings: %w", err)
	}
	return out, nil
}

// DeleteSetting removes key from settings if present.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("%w: setting key must not be empty", ErrInvalidInput)
	}
	if _, err := s.writeDB.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key); err != nil {
		return fmt.Errorf("store: delete setting %q: %w", key, err)
	}
	return nil
}

// CreateAdminSession persists a new admin panel session record.
func (s *Store) CreateAdminSession(ctx context.Context, sess AdminSession) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	sess.TokenHash = strings.TrimSpace(sess.TokenHash)
	if sess.TokenHash == "" || sess.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: token_hash and expires_at are required", ErrInvalidInput)
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO admin_sessions (token_hash, created_at, expires_at, ip, user_agent)
		VALUES (?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.CreatedAt.UTC().Unix(), sess.ExpiresAt.UTC().Unix(),
		strings.TrimSpace(sess.IP), sess.UserAgent,
	)
	if err != nil {
		return fmt.Errorf("store: create admin session: %w", err)
	}
	return nil
}

// GetAdminSession fetches an admin session by its SHA-256 token_hash.
func (s *Store) GetAdminSession(ctx context.Context, tokenHash string) (*AdminSession, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	tokenHash = strings.TrimSpace(tokenHash)
	if tokenHash == "" {
		return nil, fmt.Errorf("%w: token_hash must not be empty", ErrInvalidInput)
	}
	var (
		sess    AdminSession
		cUnix   int64
		expUnix int64
	)
	err := s.readDB.QueryRowContext(ctx, `
		SELECT token_hash, created_at, expires_at, ip, user_agent
		FROM admin_sessions WHERE token_hash = ?`, tokenHash,
	).Scan(&sess.TokenHash, &cUnix, &expUnix, &sess.IP, &sess.UserAgent)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("store: get admin session: %w", err)
	}
	sess.CreatedAt = time.Unix(cUnix, 0).UTC()
	sess.ExpiresAt = time.Unix(expUnix, 0).UTC()
	return &sess, nil
}

// DeleteAdminSession removes an admin session by token_hash.
func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	tokenHash = strings.TrimSpace(tokenHash)
	if tokenHash == "" {
		return fmt.Errorf("%w: token_hash must not be empty", ErrInvalidInput)
	}
	if _, err := s.writeDB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("store: delete admin session: %w", err)
	}
	return nil
}

// PruneExpiredAdminSessions deletes admin_sessions with expires_at <= now.
func (s *Store) PruneExpiredAdminSessions(ctx context.Context, now time.Time) (int64, error) {
	if s == nil {
		return 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now()
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("store: prune expired admin sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: pruned admin sessions count: %w", err)
	}
	return n, nil
}

// ListAdminSessions returns persisted admin sessions ordered newest first.
func (s *Store) ListAdminSessions(ctx context.Context) ([]AdminSession, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT token_hash, created_at, expires_at, ip, user_agent
		FROM admin_sessions
		ORDER BY created_at DESC, rowid DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list admin sessions: %w", err)
	}
	defer rows.Close()

	sessions := make([]AdminSession, 0)
	for rows.Next() {
		var (
			sess    AdminSession
			cUnix   int64
			expUnix int64
		)
		if err := rows.Scan(&sess.TokenHash, &cUnix, &expUnix, &sess.IP, &sess.UserAgent); err != nil {
			return nil, fmt.Errorf("store: scan admin session: %w", err)
		}
		sess.CreatedAt = time.Unix(cUnix, 0).UTC()
		sess.ExpiresAt = time.Unix(expUnix, 0).UTC()
		sessions = append(sessions, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate admin sessions: %w", err)
	}
	return sessions, nil
}

// CreateAdminSessionWithCap atomically prunes expired sessions, inserts sess,
// and evicts oldest sessions beyond maxSessions inside a single writeDB transaction.
func (s *Store) CreateAdminSessionWithCap(ctx context.Context, sess AdminSession, maxSessions int) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	sess.TokenHash = strings.TrimSpace(sess.TokenHash)
	if sess.TokenHash == "" || sess.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: token_hash and expires_at are required", ErrInvalidInput)
	}
	if maxSessions < 1 {
		return fmt.Errorf("%w: max_sessions must be >= 1", ErrInvalidInput)
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}

	nowUnix := sess.CreatedAt.UTC().Unix()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin create admin session tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, nowUnix); err != nil {
		return fmt.Errorf("store: prune expired admin sessions in tx: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO admin_sessions (token_hash, created_at, expires_at, ip, user_agent)
		VALUES (?, ?, ?, ?, ?)`,
		sess.TokenHash, nowUnix, sess.ExpiresAt.UTC().Unix(),
		strings.TrimSpace(sess.IP), sess.UserAgent,
	); err != nil {
		return fmt.Errorf("store: insert admin session: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM admin_sessions
		WHERE token_hash NOT IN (
			SELECT token_hash FROM admin_sessions
			ORDER BY created_at DESC, rowid DESC
			LIMIT ?
		)`, maxSessions,
	); err != nil {
		return fmt.Errorf("store: evict excess admin sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit create admin session tx: %w", err)
	}
	return nil
}

// DeleteOtherAdminSessions revokes all admin sessions except keepTokenHash.
func (s *Store) DeleteOtherAdminSessions(ctx context.Context, keepTokenHash string) (int64, error) {
	if s == nil {
		return 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	keepTokenHash = strings.TrimSpace(keepTokenHash)
	if keepTokenHash == "" {
		return 0, fmt.Errorf("%w: keep token_hash must not be empty", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash != ?`, keepTokenHash)
	if err != nil {
		return 0, fmt.Errorf("store: delete other admin sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: deleted other admin sessions count: %w", err)
	}
	return n, nil
}

// DeleteAllAdminSessions removes every row from admin_sessions.
func (s *Store) DeleteAllAdminSessions(ctx context.Context) (int64, error) {
	if s == nil {
		return 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM admin_sessions`)
	if err != nil {
		return 0, fmt.Errorf("store: delete all admin sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: deleted all admin sessions count: %w", err)
	}
	return n, nil
}
