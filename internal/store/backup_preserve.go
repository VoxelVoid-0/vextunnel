package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
)

type preservedSettingRow struct {
	key       string
	value     string
	updatedAt int64
}

type preserved2FARow struct {
	enabled   int
	secret    string
	lastStep  int64
	enabledAt string
	updatedAt int64
}

type preservedRecoveryRow struct {
	codeHash  string
	createdAt int64
	usedAt    int64
}

func preserveOperatorAuthFromRollback(ctx context.Context, dst *Store, rollbackPath string) (bool, bool, error) {
	if _, err := os.Lstat(rollbackPath); err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("store: stat rollback db: %w", err)
	}

	srcDB, err := sql.Open(sqliteDriverName, buildValidateReadOnlyURI(rollbackPath))
	if err != nil {
		return false, false, fmt.Errorf("store: open rollback db read-only: %w", err)
	}
	srcDB.SetMaxOpenConns(1)
	srcDB.SetMaxIdleConns(1)
	defer srcDB.Close()

	tables, err := queryExistingTables(ctx, srcDB)
	if err != nil {
		return false, false, err
	}
	if !tables["settings"] {
		return false, false, nil
	}

	sRows, err := srcDB.QueryContext(ctx, `
		SELECT key, value, updated_at FROM settings
		WHERE key IN (?, ?, ?, ?, ?)`,
		settingWebAdminUsername,
		settingWebAdminPasswordHash,
		settingWebAdminPasswordChangedAt,
		settingWebAdminCSRFSecret,
		SettingAdminSessionTTLHours,
	)
	if err != nil {
		return false, false, fmt.Errorf("store: read rollback operator settings: %w", err)
	}
	var (
		settingsToCopy []preservedSettingRow
		srcUser        string
		srcHash        string
	)
	for sRows.Next() {
		var r preservedSettingRow
		if err := sRows.Scan(&r.key, &r.value, &r.updatedAt); err != nil {
			_ = sRows.Close()
			return false, false, fmt.Errorf("store: scan rollback operator setting: %w", err)
		}
		settingsToCopy = append(settingsToCopy, r)
		switch r.key {
		case settingWebAdminUsername:
			srcUser = r.value
		case settingWebAdminPasswordHash:
			srcHash = r.value
		}
	}
	if err := sRows.Close(); err != nil {
		return false, false, fmt.Errorf("store: close rollback settings cursor: %w", err)
	}
	if err := sRows.Err(); err != nil {
		return false, false, fmt.Errorf("store: iterate rollback settings cursor: %w", err)
	}
	if !isValidWebAdminCredentials(srcUser, srcHash) {
		return false, false, nil
	}

	var (
		copy2FA   bool
		twoFARow  preserved2FARow
		recovRows []preservedRecoveryRow
	)
	if tables["admin_2fa"] {
		err := srcDB.QueryRowContext(ctx, `
			SELECT totp_enabled, totp_secret, totp_last_step, totp_enabled_at, updated_at
			FROM admin_2fa WHERE id = 1`,
		).Scan(&twoFARow.enabled, &twoFARow.secret, &twoFARow.lastStep, &twoFARow.enabledAt, &twoFARow.updatedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, false, fmt.Errorf("store: read rollback admin_2fa: %w", err)
		}
		if err == nil && twoFARow.enabled != 0 && strings.TrimSpace(twoFARow.secret) != "" {
			copy2FA = true
			if tables["admin_2fa_recovery_codes"] {
				rRows, qErr := srcDB.QueryContext(ctx, `
					SELECT code_hash, created_at, used_at FROM admin_2fa_recovery_codes`)
				if qErr != nil {
					return false, false, fmt.Errorf("store: read rollback recovery codes: %w", qErr)
				}
				for rRows.Next() {
					var rc preservedRecoveryRow
					if sErr := rRows.Scan(&rc.codeHash, &rc.createdAt, &rc.usedAt); sErr != nil {
						_ = rRows.Close()
						return false, false, fmt.Errorf("store: scan rollback recovery code: %w", sErr)
					}
					recovRows = append(recovRows, rc)
				}
				if cErr := rRows.Close(); cErr != nil {
					return false, false, fmt.Errorf("store: close rollback recovery codes: %w", cErr)
				}
				if iErr := rRows.Err(); iErr != nil {
					return false, false, fmt.Errorf("store: iterate rollback recovery codes: %w", iErr)
				}
			}
		}
	}

	tx, err := dst.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("store: begin preserve operator auth tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, r := range settingsToCopy {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET
				value      = excluded.value,
				updated_at = excluded.updated_at`,
			r.key, r.value, r.updatedAt,
		); err != nil {
			return false, false, fmt.Errorf("store: preserve operator setting %q: %w", r.key, err)
		}
	}

	if copy2FA {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO admin_2fa (id, totp_enabled, totp_secret, totp_last_step, totp_enabled_at, updated_at)
			VALUES (1, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				totp_enabled    = excluded.totp_enabled,
				totp_secret     = excluded.totp_secret,
				totp_last_step  = excluded.totp_last_step,
				totp_enabled_at = excluded.totp_enabled_at,
				updated_at      = excluded.updated_at`,
			twoFARow.enabled, twoFARow.secret, twoFARow.lastStep, twoFARow.enabledAt, twoFARow.updatedAt,
		); err != nil {
			return false, false, fmt.Errorf("store: preserve admin_2fa: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_2fa_recovery_codes`); err != nil {
			return false, false, fmt.Errorf("store: clear dst admin_2fa_recovery_codes: %w", err)
		}
		for _, rc := range recovRows {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO admin_2fa_recovery_codes (code_hash, created_at, used_at)
				VALUES (?, ?, ?)`,
				rc.codeHash, rc.createdAt, rc.usedAt,
			); err != nil {
				return false, false, fmt.Errorf("store: preserve recovery code: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return false, false, fmt.Errorf("store: commit preserve operator auth tx: %w", err)
	}
	return true, copy2FA, nil
}
