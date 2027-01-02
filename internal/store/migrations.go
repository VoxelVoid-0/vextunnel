package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	stmts   []string
	postTx  func(ctx context.Context, tx *sql.Tx) error
}

var schemaMigrations = []migration{
	{
		version: 1,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS users (
				id              INTEGER PRIMARY KEY AUTOINCREMENT,
				username        TEXT    NOT NULL UNIQUE,
				password_hash   TEXT    NOT NULL,
				sub_token       TEXT    NOT NULL UNIQUE,
				status          TEXT    NOT NULL DEFAULT 'active',
				locked          INTEGER NOT NULL DEFAULT 0,
				max_devices     INTEGER NOT NULL DEFAULT 1,
				quota_bytes     INTEGER NOT NULL DEFAULT 0,
				used_up_bytes   INTEGER NOT NULL DEFAULT 0,
				used_down_bytes INTEGER NOT NULL DEFAULT 0,
				used_bytes      INTEGER NOT NULL DEFAULT 0,
				alert_flags     INTEGER NOT NULL DEFAULT 0,
				expires_at      INTEGER NOT NULL DEFAULT 0,
				note            TEXT    NOT NULL DEFAULT '',
				created_at      INTEGER NOT NULL,
				updated_at      INTEGER NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);`,
			`CREATE TABLE IF NOT EXISTS daily_usage (
				user_id    INTEGER NOT NULL,
				day_utc    TEXT    NOT NULL,
				up_bytes   INTEGER NOT NULL DEFAULT 0,
				down_bytes INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY (user_id, day_utc),
				FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
			);`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				id        INTEGER PRIMARY KEY AUTOINCREMENT,
				ts        INTEGER NOT NULL,
				event     TEXT    NOT NULL,
				username  TEXT    NOT NULL DEFAULT '',
				client_ip TEXT    NOT NULL DEFAULT '',
				detail    TEXT    NOT NULL DEFAULT ''
			);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts);`,
			`CREATE INDEX IF NOT EXISTS idx_audit_logs_username ON audit_logs(username);`,
		},
	},
	{
		version: 2,
		stmts: []string{
			`ALTER TABLE users ADD COLUMN uuid TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE users ADD COLUMN protocols TEXT NOT NULL DEFAULT 'ssh';`,
			`ALTER TABLE users ADD COLUMN group_name TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE users ADD COLUMN start_after_first_use INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE users ADD COLUMN expiry_days INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE users ADD COLUMN last_connected_at INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE users ADD COLUMN last_client_ip TEXT NOT NULL DEFAULT '';`,
			`CREATE TABLE IF NOT EXISTS settings (
				key        TEXT PRIMARY KEY,
				value      TEXT NOT NULL,
				updated_at INTEGER NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS admin_sessions (
				token_hash TEXT PRIMARY KEY,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL,
				ip         TEXT NOT NULL DEFAULT '',
				user_agent TEXT NOT NULL DEFAULT ''
			);`,
			`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at);`,
		},
		postTx: backfillUserUUIDsV2,
	},
	{
		version: 3,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS admin_2fa (
				id              INTEGER PRIMARY KEY CHECK (id = 1),
				totp_enabled    INTEGER NOT NULL DEFAULT 0,
				totp_secret     TEXT    NOT NULL DEFAULT '',
				totp_last_step  INTEGER NOT NULL DEFAULT 0,
				totp_enabled_at TEXT    NOT NULL DEFAULT '',
				updated_at      INTEGER NOT NULL DEFAULT 0
			);`,
			`CREATE TABLE IF NOT EXISTS admin_2fa_recovery_codes (
				code_hash  TEXT    PRIMARY KEY,
				created_at INTEGER NOT NULL,
				used_at    INTEGER NOT NULL DEFAULT 0
			);`,
		},
	},
	{
		version: 4,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS user_plans (
				id                    INTEGER PRIMARY KEY AUTOINCREMENT,
				name                  TEXT    NOT NULL UNIQUE COLLATE NOCASE,
				quota_bytes           INTEGER NOT NULL DEFAULT 0,
				expiry_days           INTEGER NOT NULL DEFAULT 0,
				start_after_first_use INTEGER NOT NULL DEFAULT 0,
				max_devices           INTEGER NOT NULL DEFAULT 1,
				protocols             TEXT    NOT NULL DEFAULT 'ssh',
				group_name            TEXT    NOT NULL DEFAULT '',
				note                  TEXT    NOT NULL DEFAULT '',
				created_at            INTEGER NOT NULL,
				updated_at            INTEGER NOT NULL
			);`,
		},
	},
	{
		version: 5,
		stmts: []string{
			`ALTER TABLE users ADD COLUMN allowed_inbounds TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE user_plans ADD COLUMN allowed_inbounds TEXT NOT NULL DEFAULT '';`,
		},
	},
	{
		version: 6,
		stmts: []string{
			`ALTER TABLE users ADD COLUMN max_speed_mbps INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE users ADD COLUMN quota_reset_cycle TEXT NOT NULL DEFAULT 'none';`,
			`ALTER TABLE users ADD COLUMN next_quota_reset_at INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE user_plans ADD COLUMN max_speed_mbps INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE user_plans ADD COLUMN quota_reset_cycle TEXT NOT NULL DEFAULT 'none';`,
			`CREATE INDEX IF NOT EXISTS idx_users_next_quota_reset ON users(next_quota_reset_at) WHERE next_quota_reset_at > 0;`,
		},
	},
	{
		version: 7,
		stmts: []string{
			`ALTER TABLE users ADD COLUMN egress_mode TEXT NOT NULL DEFAULT 'inherit';`,
			`ALTER TABLE user_plans ADD COLUMN egress_mode TEXT NOT NULL DEFAULT 'inherit';`,
			`CREATE INDEX IF NOT EXISTS idx_users_egress_mode ON users(egress_mode, username) WHERE egress_mode != 'inherit';`,
		},
	},
}

// LatestSchemaVersion returns the highest embedded SQLite schema migration version.
func LatestSchemaVersion() int {
	if len(schemaMigrations) == 0 {
		return 0
	}
	return schemaMigrations[len(schemaMigrations)-1].version
}

func backfillUserUUIDsV2(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM users WHERE uuid = '' ORDER BY id ASC`)
	if err != nil {
		return fmt.Errorf("query users missing uuid: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan user id for uuid backfill: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close uuid backfill cursor: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate uuid backfill cursor: %w", err)
	}

	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		var uid string
		for {
			candidate, err := GenerateUUID()
			if err != nil {
				return err
			}
			if _, exists := seen[candidate]; !exists {
				seen[candidate] = struct{}{}
				uid = candidate
				break
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET uuid = ? WHERE id = ?`, uid, id); err != nil {
			return fmt.Errorf("backfill uuid for user id %d: %w", id, err)
		}
	}

	indexStmts := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_uuid ON users(uuid);`,
		`CREATE INDEX IF NOT EXISTS idx_users_group_name ON users(group_name);`,
	}
	for _, stmt := range indexStmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create v2 user index: %w", err)
		}
	}
	return nil
}

func runMigrations(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("store: ensure schema_migrations table: %w", err)
	}

	for _, m := range schemaMigrations {
		var exists int
		err := db.QueryRowContext(ctx,
			`SELECT 1 FROM schema_migrations WHERE version = ?`, m.version,
		).Scan(&exists)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("store: check migration v%d: %w", m.version, err)
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration v%d: %w", m.version, err)
		}

		for _, stmt := range m.stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: apply migration v%d: %w", m.version, err)
			}
		}
		if m.postTx != nil {
			if err := m.postTx(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: post-tx migration v%d: %w", m.version, err)
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			m.version, time.Now().UTC().Unix(),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration v%d: %w", m.version, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration v%d: %w", m.version, err)
		}
	}
	return nil
}
