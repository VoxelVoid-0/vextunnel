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
)

// GenerateUUID generates a random RFC 4122 version 4 UUID string using crypto/rand.
func GenerateUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant 10xx
	return FormatUUID(b), nil
}

// ParseUUID parses a canonical 36-character hyphenated UUID into 16 raw bytes.
func ParseUUID(raw string) ([16]byte, error) {
	var out [16]byte
	if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return out, fmt.Errorf("%w: invalid uuid %q", ErrInvalidInput, raw)
	}
	var src [36]byte
	copy(src[:], raw)

	segments := [5]struct{ srcStart, srcEnd, dstStart int }{
		{0, 8, 0},
		{9, 13, 4},
		{14, 18, 6},
		{19, 23, 8},
		{24, 36, 10},
	}
	for _, seg := range segments {
		if _, err := hex.Decode(out[seg.dstStart:], src[seg.srcStart:seg.srcEnd]); err != nil {
			return [16]byte{}, fmt.Errorf("%w: invalid uuid %q", ErrInvalidInput, raw)
		}
	}
	return out, nil
}

// FormatUUID formats 16 raw UUID bytes into a canonical lowercase 36-char string.
func FormatUUID(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

// NormalizeProtocols validates, deduplicates, and canonically orders protocol tokens
// into a comma-separated list ("ssh", "vless_tcp", "vless_ws").
func NormalizeProtocols(tokens []string) (string, error) {
	var hasSSH, hasVLESSTCP, hasVLESSWS bool
	for _, item := range tokens {
		for _, part := range strings.Split(item, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" {
				continue
			}
			switch tok {
			case ProtoSSH:
				hasSSH = true
			case ProtoVLESSTCP:
				hasVLESSTCP = true
			case ProtoVLESSWS:
				hasVLESSWS = true
			default:
				return "", fmt.Errorf("%w: unsupported protocol %q", ErrInvalidInput, part)
			}
		}
	}
	out := make([]string, 0, 3)
	if hasSSH {
		out = append(out, ProtoSSH)
	}
	if hasVLESSTCP {
		out = append(out, ProtoVLESSTCP)
	}
	if hasVLESSWS {
		out = append(out, ProtoVLESSWS)
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%w: at least one protocol is required", ErrInvalidInput)
	}
	return strings.Join(out, ","), nil
}

// SplitProtocols splits a comma-separated protocols column into trimmed non-empty tokens.
func SplitProtocols(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if tok := strings.TrimSpace(p); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

// HasProtocol reports whether user u is permitted to authenticate using proto.
// An empty Protocols field defaults to ProtoSSH for legacy in-memory User structs.
func (u User) HasProtocol(proto string) bool {
	proto = strings.TrimSpace(proto)
	if proto == "" {
		return false
	}
	raw := strings.TrimSpace(u.Protocols)
	if raw == "" {
		return proto == ProtoSSH
	}
	for _, tok := range SplitProtocols(raw) {
		if tok == proto {
			return true
		}
	}
	return false
}

// GetUserByUUID validates uuid as a canonical 36-char UUID and fetches the matching
// user from the read pool via idx_users_uuid.
func (s *Store) GetUserByUUID(ctx context.Context, uuid string) (*User, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	parsed, err := ParseUUID(strings.TrimSpace(uuid))
	if err != nil {
		return nil, err
	}
	canonical := FormatUUID(parsed)

	row := s.readDB.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE uuid = ?`, canonical)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: uuid", ErrUserNotFound)
		}
		return nil, fmt.Errorf("store: get user by uuid: %w", err)
	}
	return &u, nil
}

// RotateSubToken generates and persists a fresh 32-hex subscription token for username.
func (s *Store) RotateSubToken(ctx context.Context, username string) (string, error) {
	if s == nil || strings.TrimSpace(username) == "" {
		return "", fmt.Errorf("%w: username must not be empty", ErrInvalidInput)
	}
	tok, err := generateSubToken()
	if err != nil {
		return "", err
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET sub_token = ?, updated_at = ?
		WHERE username = ?`,
		tok, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return "", fmt.Errorf("store: rotate sub_token for %q: %w", username, err)
	}
	if err := ensureOneRowAffected(res, username); err != nil {
		return "", err
	}
	return tok, nil
}

// RotateUserUUID generates and persists a fresh RFC 4122 v4 UUID for username.
func (s *Store) RotateUserUUID(ctx context.Context, username string) (string, error) {
	if s == nil || strings.TrimSpace(username) == "" {
		return "", fmt.Errorf("%w: username must not be empty", ErrInvalidInput)
	}
	uid, err := GenerateUUID()
	if err != nil {
		return "", err
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users SET uuid = ?, updated_at = ?
		WHERE username = ?`,
		uid, time.Now().UTC().Unix(), username,
	)
	if err != nil {
		return "", fmt.Errorf("store: rotate uuid for %q: %w", username, err)
	}
	if err := ensureOneRowAffected(res, username); err != nil {
		return "", err
	}
	return uid, nil
}

// ActivateFirstUseExpiry atomically computes expires_at on first connection when
// start_after_first_use is enabled, and updates last_connected_at and last_client_ip.
// It returns (expiresAt, true, nil) on the single winning activation and false thereafter.
func (s *Store) ActivateFirstUseExpiry(ctx context.Context, username, clientIP string, now time.Time) (time.Time, bool, error) {
	if s == nil {
		return time.Time{}, false, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return time.Time{}, false, fmt.Errorf("%w: username must not be empty", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := now.UTC().Unix()
	clientIP = strings.TrimSpace(clientIP)

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("store: begin first-use expiry tx for %q: %w", username, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var prevExpUnix int64
	if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM users WHERE username = ?`, username).Scan(&prevExpUnix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, false, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return time.Time{}, false, fmt.Errorf("store: inspect expiry for %q: %w", username, err)
	}

	var newExpUnix int64
	err = tx.QueryRowContext(ctx, `
		UPDATE users
		SET expires_at = CASE
		        WHEN start_after_first_use = 1 AND expires_at = 0 AND expiry_days > 0
		        THEN ? + (expiry_days * 86400)
		        ELSE expires_at
		    END,
		    next_quota_reset_at = CASE
		        WHEN start_after_first_use = 1 AND expires_at = 0 AND expiry_days > 0 AND next_quota_reset_at = 0
		        THEN CASE quota_reset_cycle
		            WHEN 'weekly' THEN ? + ?
		            WHEN 'monthly' THEN ? + ?
		            ELSE next_quota_reset_at
		        END
		        ELSE next_quota_reset_at
		    END,
		    alert_flags = CASE
		        WHEN start_after_first_use = 1 AND expires_at = 0 AND expiry_days > 0
		        THEN alert_flags - (alert_flags & ?)
		        ELSE alert_flags
		    END,
		    last_connected_at = ?,
		    last_client_ip = ?,
		    updated_at = ?
		WHERE username = ?
		RETURNING expires_at`,
		nowUnix, nowUnix, WeeklyResetSeconds, nowUnix, MonthlyResetSeconds,
		AlertFlagExpired, nowUnix, clientIP, nowUnix, username,
	).Scan(&newExpUnix)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, false, fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return time.Time{}, false, fmt.Errorf("store: activate first-use expiry for %q: %w", username, err)
	}

	if err := tx.Commit(); err != nil {
		return time.Time{}, false, fmt.Errorf("store: commit first-use expiry for %q: %w", username, err)
	}

	var expTime time.Time
	if newExpUnix > 0 {
		expTime = time.Unix(newExpUnix, 0).UTC()
	}
	activated := prevExpUnix == 0 && newExpUnix > 0
	return expTime, activated, nil
}

// TouchUserConnection updates last_connected_at and last_client_ip for username.
func (s *Store) TouchUserConnection(ctx context.Context, username, clientIP string, now time.Time) error {
	if s == nil || strings.TrimSpace(username) == "" {
		return fmt.Errorf("%w: username must not be empty", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := now.UTC().Unix()
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE users
		SET last_connected_at = ?, last_client_ip = ?, updated_at = ?
		WHERE username = ?`,
		nowUnix, strings.TrimSpace(clientIP), nowUnix, username,
	)
	if err != nil {
		return fmt.Errorf("store: touch connection for %q: %w", username, err)
	}
	return ensureOneRowAffected(res, username)
}
