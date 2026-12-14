package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAdminSessionTTLHours is the default absolute lifetime for WebAdmin sessions.
	DefaultAdminSessionTTLHours = 8
	// SettingAdminSessionTTLHours stores the configured WebAdmin session TTL in hours.
	SettingAdminSessionTTLHours = "webadmin.session_ttl_hours"
)

var (
	// ErrTOTPReplay indicates a TOTP time step was already consumed or is out of order.
	ErrTOTPReplay = errors.New("store: totp step already consumed")
	// ErrAdmin2FANotEnabled indicates an operation requires admin 2FA to be enabled.
	ErrAdmin2FANotEnabled = errors.New("store: admin 2fa is not enabled")
)

// Admin2FAState represents the persisted singleton operator 2FA state.
type Admin2FAState struct {
	Enabled           bool   `json:"totp_enabled"`
	EnabledAt         string `json:"totp_enabled_at"`
	RecoveryRemaining int    `json:"recovery_codes_remaining"`
	Secret            string `json:"-"`
	LastStep          int64  `json:"-"`
}

// AllowedAdminSessionTTLHours returns the allowed WebAdmin absolute session TTL values.
func AllowedAdminSessionTTLHours() []int {
	return []int{2, 4, 8, 12, 16}
}

// IsValidAdminSessionTTLHours reports whether hours is in the allowed TTL set {2, 4, 8, 12, 16}.
func IsValidAdminSessionTTLHours(hours int) bool {
	switch hours {
	case 2, 4, 8, 12, 16:
		return true
	default:
		return false
	}
}

// GetAdminSessionTTLHours returns the configured admin session TTL in hours,
// defaulting to DefaultAdminSessionTTLHours (8) when unset.
func (s *Store) GetAdminSessionTTLHours(ctx context.Context) (int, error) {
	if s == nil {
		return 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	raw, err := s.GetSetting(ctx, SettingAdminSessionTTLHours)
	if err != nil {
		if errors.Is(err, ErrSettingNotFound) {
			return DefaultAdminSessionTTLHours, nil
		}
		return 0, err
	}
	hours, parseErr := strconv.Atoi(strings.TrimSpace(raw))
	if parseErr != nil || !IsValidAdminSessionTTLHours(hours) {
		return DefaultAdminSessionTTLHours, nil
	}
	return hours, nil
}

// SetAdminSessionTTLHours validates and persists the admin session TTL in hours.
func (s *Store) SetAdminSessionTTLHours(ctx context.Context, hours int) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if !IsValidAdminSessionTTLHours(hours) {
		return fmt.Errorf("%w: session_ttl_hours must be one of 2, 4, 8, 12, 16", ErrInvalidInput)
	}
	return s.UpsertSetting(ctx, SettingAdminSessionTTLHours, strconv.Itoa(hours))
}

// GetAdmin2FAState returns the current operator 2FA state and remaining recovery code count.
func (s *Store) GetAdmin2FAState(ctx context.Context) (Admin2FAState, error) {
	if s == nil {
		return Admin2FAState{}, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	var (
		state      Admin2FAState
		enabledInt int
	)
	err := s.readDB.QueryRowContext(ctx, `
		SELECT totp_enabled, totp_secret, totp_last_step, totp_enabled_at
		FROM admin_2fa WHERE id = 1`,
	).Scan(&enabledInt, &state.Secret, &state.LastStep, &state.EnabledAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Admin2FAState{}, nil
		}
		return Admin2FAState{}, fmt.Errorf("store: get admin 2fa state: %w", err)
	}
	state.Enabled = enabledInt != 0

	var rem int
	if err := s.readDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM admin_2fa_recovery_codes WHERE used_at = 0`,
	).Scan(&rem); err != nil {
		return Admin2FAState{}, fmt.Errorf("store: count admin 2fa recovery codes: %w", err)
	}
	state.RecoveryRemaining = rem
	return state, nil
}

// EnableAdmin2FA atomically enables operator TOTP 2FA and persists single-use
// recovery code SHA-256 hashes inside a single write transaction.
func (s *Store) EnableAdmin2FA(ctx context.Context, secret string, lastStep int64, recoveryHashes []string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	secret = strings.TrimSpace(secret)
	if secret == "" || lastStep < 0 {
		return fmt.Errorf("%w: valid totp secret and non-negative last_step are required", ErrInvalidInput)
	}
	cleanHashes, err := validateRecoveryHashes(recoveryHashes)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin enable admin 2fa tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO admin_2fa (id, totp_enabled, totp_secret, totp_last_step, totp_enabled_at, updated_at)
		VALUES (1, 1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			totp_enabled    = 1,
			totp_secret     = excluded.totp_secret,
			totp_last_step  = excluded.totp_last_step,
			totp_enabled_at = excluded.totp_enabled_at,
			updated_at      = excluded.updated_at`,
		secret, lastStep, now.Format(time.RFC3339), now.Unix(),
	); err != nil {
		return fmt.Errorf("store: upsert admin 2fa state: %w", err)
	}
	if err := replaceRecoveryHashesTx(ctx, tx, cleanHashes, now.Unix()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit enable admin 2fa tx: %w", err)
	}
	return nil
}

// ReplaceAdmin2FARecoveryCodes atomically replaces all stored recovery code hashes
// for an enabled 2FA configuration.
func (s *Store) ReplaceAdmin2FARecoveryCodes(ctx context.Context, recoveryHashes []string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	cleanHashes, err := validateRecoveryHashes(recoveryHashes)
	if err != nil {
		return err
	}

	nowUnix := time.Now().UTC().Unix()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin replace recovery codes tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var enabled int
	if err := tx.QueryRowContext(ctx, `SELECT totp_enabled FROM admin_2fa WHERE id = 1`).Scan(&enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAdmin2FANotEnabled
		}
		return fmt.Errorf("store: check admin 2fa enabled: %w", err)
	}
	if enabled == 0 {
		return ErrAdmin2FANotEnabled
	}
	if err := replaceRecoveryHashesTx(ctx, tx, cleanHashes, nowUnix); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit replace recovery codes tx: %w", err)
	}
	return nil
}

// UpdateAdmin2FALastStep atomically advances totp_last_step monotonically.
// Returns ErrTOTPReplay if 2FA is disabled or step <= stored totp_last_step.
func (s *Store) UpdateAdmin2FALastStep(ctx context.Context, step int64) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if step <= 0 {
		return fmt.Errorf("%w: totp step must be positive", ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE admin_2fa
		SET totp_last_step = ?, updated_at = ?
		WHERE id = 1 AND totp_enabled = 1 AND totp_last_step < ?`,
		step, time.Now().UTC().Unix(), step,
	)
	if err != nil {
		return fmt.Errorf("store: update admin 2fa last step: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: admin 2fa last step rows affected: %w", err)
	}
	if n == 0 {
		return ErrTOTPReplay
	}
	return nil
}

// ConsumeAdmin2FARecoveryCode atomically deletes and consumes a single recovery code hash.
// Returns true only on the first valid consumption while 2FA is enabled.
func (s *Store) ConsumeAdmin2FARecoveryCode(ctx context.Context, codeHash string) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	codeHash = strings.TrimSpace(codeHash)
	if codeHash == "" {
		return false, nil
	}
	res, err := s.writeDB.ExecContext(ctx, `
		DELETE FROM admin_2fa_recovery_codes
		WHERE code_hash = ? AND used_at = 0
		  AND EXISTS (SELECT 1 FROM admin_2fa WHERE id = 1 AND totp_enabled = 1)`,
		codeHash,
	)
	if err != nil {
		return false, fmt.Errorf("store: consume admin 2fa recovery code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume recovery code rows affected: %w", err)
	}
	return n == 1, nil
}

// ResetAdmin2FA clears the operator TOTP secret, disables 2FA, resets totp_last_step,
// and wipes all stored recovery code hashes. Intended strictly for host CLI/TUI use.
func (s *Store) ResetAdmin2FA(ctx context.Context) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin reset admin 2fa tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO admin_2fa (id, totp_enabled, totp_secret, totp_last_step, totp_enabled_at, updated_at)
		VALUES (1, 0, '', 0, '', ?)
		ON CONFLICT(id) DO UPDATE SET
			totp_enabled    = 0,
			totp_secret     = '',
			totp_last_step  = 0,
			totp_enabled_at = '',
			updated_at      = excluded.updated_at`,
		nowUnix,
	); err != nil {
		return fmt.Errorf("store: reset admin 2fa state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_2fa_recovery_codes`); err != nil {
		return fmt.Errorf("store: wipe admin 2fa recovery codes: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit reset admin 2fa tx: %w", err)
	}
	return nil
}

func validateRecoveryHashes(hashes []string) ([]string, error) {
	if len(hashes) == 0 {
		return nil, fmt.Errorf("%w: at least one recovery code hash is required", ErrInvalidInput)
	}
	out := make([]string, 0, len(hashes))
	seen := make(map[string]struct{}, len(hashes))
	for _, raw := range hashes {
		h := strings.TrimSpace(raw)
		if h == "" {
			return nil, fmt.Errorf("%w: recovery code hash must not be empty", ErrInvalidInput)
		}
		if _, dup := seen[h]; dup {
			return nil, fmt.Errorf("%w: duplicate recovery code hash", ErrInvalidInput)
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

func replaceRecoveryHashesTx(ctx context.Context, tx *sql.Tx, hashes []string, nowUnix int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_2fa_recovery_codes`); err != nil {
		return fmt.Errorf("store: clear admin 2fa recovery codes: %w", err)
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO admin_2fa_recovery_codes (code_hash, created_at, used_at)
			VALUES (?, ?, 0)`, h, nowUnix,
		); err != nil {
			return fmt.Errorf("store: insert admin 2fa recovery code: %w", err)
		}
	}
	return nil
}
