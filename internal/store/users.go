package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	StatusActive    = "active"
	StatusLocked    = "locked"
	StatusExpired   = "expired"
	StatusExhausted = "exhausted"
)

var (
	ErrUserNotFound = errors.New("store: user not found")
	ErrUserExists   = errors.New("store: user already exists")
	ErrInvalidInput = errors.New("store: invalid input")
)

// User represents a persisted VPN client account.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	SubToken      string
	Status        string
	Locked        bool
	MaxDevices    int
	QuotaBytes    int64
	UsedUpBytes   int64
	UsedDownBytes int64
	UsedBytes     int64
	AlertFlags    int
	ExpiresAt     time.Time
	Note          string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// UsageDelta represents incremental RX/TX byte usage for a user.
type UsageDelta struct {
	Username  string
	UpBytes   int64
	DownBytes int64
}

// IsLocked reports whether the user account is disabled/locked.
func (u User) IsLocked() bool {
	return u.Locked || u.Status == StatusLocked
}

// IsExpired reports whether the user has an expiration timestamp in the past.
func (u User) IsExpired(now time.Time) bool {
	return !u.ExpiresAt.IsZero() && !now.Before(u.ExpiresAt)
}

// IsQuotaExceeded reports whether persisted + pending bytes meet or exceed QuotaBytes.
func (u User) IsQuotaExceeded(pendingBytes int64) bool {
	if u.QuotaBytes <= 0 {
		return false
	}
	if pendingBytes < 0 {
		pendingBytes = 0
	}
	if u.UsedBytes >= u.QuotaBytes {
		return true
	}
	return pendingBytes >= u.QuotaBytes-u.UsedBytes
}

// EffectiveStatus computes the live account status from lock, expiry, and quota state.
func (u *User) EffectiveStatus(now time.Time, pendingBytes int64) string {
	if u == nil {
		return ""
	}
	if u.IsLocked() {
		return StatusLocked
	}
	if u.IsExpired(now) {
		return StatusExpired
	}
	if u.IsQuotaExceeded(pendingBytes) {
		return StatusExhausted
	}
	return StatusActive
}

// HashPassword hashes password using the v1-compatible PBKDF2-SHA256 format.
func HashPassword(password string) (string, error) {
	return security.HashPasswordPBKDF2(password)
}

// VerifyPassword verifies password against encodedHash in constant time.
func VerifyPassword(encodedHash string, password []byte) bool {
	return security.VerifyPassword(encodedHash, password)
}

// DummyVerifyPassword performs a constant-cost hash check for nonexistent users.
func DummyVerifyPassword(password []byte) {
	security.DummyVerifyPassword(password)
}

// CreateUser inserts a new VPN user into SQLite and returns the persisted record.
func (s *Store) CreateUser(ctx context.Context, u User) (*User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	u.Username = strings.TrimSpace(u.Username)
	if u.Username == "" || strings.TrimSpace(u.PasswordHash) == "" {
		return nil, fmt.Errorf("%w: username and password_hash are required", ErrInvalidInput)
	}
	if u.MaxDevices < 0 || u.QuotaBytes < 0 {
		return nil, fmt.Errorf("%w: max_devices and quota_bytes must be non-negative", ErrInvalidInput)
	}
	if u.MaxDevices == 0 {
		u.MaxDevices = 1
	}
	if u.SubToken == "" {
		tok, err := generateSubToken()
		if err != nil {
			return nil, err
		}
		u.SubToken = tok
	}
	if u.Status == "" {
		u.Status = StatusActive
	}
	if u.Locked {
		u.Status = StatusLocked
	}
	now := time.Now().UTC().Truncate(time.Second)
	u.CreatedAt = now
	u.UpdatedAt = now

	var expUnix int64
	if !u.ExpiresAt.IsZero() {
		expUnix = u.ExpiresAt.UTC().Unix()
		u.ExpiresAt = time.Unix(expUnix, 0).UTC()
	}

	res, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO users (
			username, password_hash, sub_token, status, locked,
			max_devices, quota_bytes, used_up_bytes, used_down_bytes, used_bytes,
			alert_flags, expires_at, note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.SubToken, u.Status, boolToInt(u.Locked),
		u.MaxDevices, u.QuotaBytes, u.UsedUpBytes, u.UsedDownBytes, u.UsedBytes,
		u.AlertFlags, expUnix, u.Note, u.CreatedAt.Unix(), u.UpdatedAt.Unix(),
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return nil, fmt.Errorf("%w: %s", ErrUserExists, u.Username)
		}
		return nil, fmt.Errorf("store: create user %q: %w", u.Username, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("store: last insert id for %q: %w", u.Username, err)
	}
	u.ID = id
	return &u, nil
}

// GetUser fetches a user by username from the read pool.
func (s *Store) GetUser(ctx context.Context, username string) (*User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	row := s.readDB.QueryRowContext(ctx, `
		SELECT id, username, password_hash, sub_token, status, locked,
		       max_devices, quota_bytes, used_up_bytes, used_down_bytes, used_bytes,
		       alert_flags, expires_at, note, created_at, updated_at
		FROM users WHERE username = ?`, username)

	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return nil, fmt.Errorf("store: get user %q: %w", username, err)
	}
	return &u, nil
}

// ListUsers returns all users ordered alphabetically by username.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, username, password_hash, sub_token, status, locked,
		       max_devices, quota_bytes, used_up_bytes, used_down_bytes, used_bytes,
		       alert_flags, expires_at, note, created_at, updated_at
		FROM users ORDER BY username ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate users: %w", err)
	}
	return users, nil
}

// DeleteUser removes a user by username.
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM users WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("store: delete user %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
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

// UpdateQuota updates a user's byte quota limit (0 means unlimited).
func (s *Store) UpdateQuota(ctx context.Context, username string, quotaBytes int64) error {
	if s == nil || quotaBytes < 0 {
		return fmt.Errorf("%w: quota_bytes must be non-negative", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET quota_bytes = ?,
		    status = CASE
		        WHEN locked = 0 AND status = ? AND (? = 0 OR used_bytes < ?) THEN ?
		        ELSE status
		    END,
		    updated_at = ?
		WHERE username = ?`,
		quotaBytes, StatusExhausted, quotaBytes, quotaBytes, StatusActive,
		time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: update quota for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

// UpdateExpiry updates a user's expiration timestamp (zero clears expiration).
func (s *Store) UpdateExpiry(ctx context.Context, username string, expiresAt time.Time) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	var expUnix int64
	if !expiresAt.IsZero() {
		expUnix = expiresAt.UTC().Unix()
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET expires_at = ?, updated_at = ?
		WHERE username = ?`,
		expUnix, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return fmt.Errorf("store: update expiry for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}

func generateSubToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("store: generate sub_token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func isSQLiteUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}
