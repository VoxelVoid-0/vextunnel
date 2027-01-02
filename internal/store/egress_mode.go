package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// EgressModeInherit delegates outbound routing to the inbound/global WARP policy.
	EgressModeInherit = "inherit"
	// EgressModeDirect forces direct VPS egress on direct inbounds (even if global WARP is "all").
	EgressModeDirect = "direct"
	// EgressModeWARP forces Cloudflare WARP egress (fail-closed if WARP is disabled/unhealthy).
	EgressModeWARP = "warp"
	// EgressModeAIStreaming routes matched AI/streaming + custom domains (minus excludes) over WARP.
	EgressModeAIStreaming = "ai_streaming"

	// MaxWARPUsersPreview is the default maximum number of usernames returned in WARP user impact previews.
	MaxWARPUsersPreview = 5
)

// NormalizeEgressMode validates and normalizes a user or plan egress_mode value.
// Empty string normalizes to EgressModeInherit.
func NormalizeEgressMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", EgressModeInherit:
		return EgressModeInherit, nil
	case EgressModeDirect:
		return EgressModeDirect, nil
	case EgressModeWARP:
		return EgressModeWARP, nil
	case EgressModeAIStreaming:
		return EgressModeAIStreaming, nil
	default:
		return "", fmt.Errorf("%w: invalid egress_mode %q (want inherit|direct|warp|ai_streaming)", ErrInvalidInput, raw)
	}
}

// ListActiveWARPEgressUsers returns a snapshot-consistent count of active accounts configured
// with egress_mode='warp' (plus up to previewLimit alphabetical usernames) and active accounts
// configured with egress_mode='ai_streaming'.
func (s *Store) ListActiveWARPEgressUsers(ctx context.Context, now time.Time, previewLimit int) (warpCount int, preview []string, aiStreamingCount int, err error) {
	if s == nil {
		return 0, nil, 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if previewLimit < 0 {
		previewLimit = 0
	}
	nowUnix := now.UTC().Unix()

	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, 0, fmt.Errorf("store: begin active warp egress users tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	const activeWhere = `
		WHERE egress_mode != 'inherit'
		  AND egress_mode = ?
		  AND locked = 0
		  AND status != ?
		  AND (expires_at = 0 OR expires_at > ?)
		  AND (quota_bytes = 0 OR used_bytes < quota_bytes)`

	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users`+activeWhere,
		EgressModeWARP, StatusLocked, nowUnix,
	).Scan(&warpCount); err != nil {
		return 0, nil, 0, fmt.Errorf("store: count active warp egress users: %w", err)
	}

	if previewLimit > 0 && warpCount > 0 {
		rows, err := tx.QueryContext(ctx,
			`SELECT username FROM users`+activeWhere+` ORDER BY username ASC LIMIT ?`,
			EgressModeWARP, StatusLocked, nowUnix, previewLimit,
		)
		if err != nil {
			return 0, nil, 0, fmt.Errorf("store: list active warp egress preview: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var username string
			if err := rows.Scan(&username); err != nil {
				return 0, nil, 0, fmt.Errorf("store: scan warp egress username: %w", err)
			}
			preview = append(preview, username)
		}
		if err := rows.Err(); err != nil {
			return 0, nil, 0, fmt.Errorf("store: iterate warp egress preview: %w", err)
		}
	}

	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users`+activeWhere,
		EgressModeAIStreaming, StatusLocked, nowUnix,
	).Scan(&aiStreamingCount); err != nil {
		return 0, nil, 0, fmt.Errorf("store: count active ai_streaming egress users: %w", err)
	}

	return warpCount, preview, aiStreamingCount, nil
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
