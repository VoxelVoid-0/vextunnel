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
