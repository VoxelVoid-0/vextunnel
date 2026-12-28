package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func (s *Store) runBulkTx(
	ctx context.Context,
	usernames []string,
	now time.Time,
	auditEvent string,
	action string,
	auditClientIP string,
	fn func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error),
) (BulkUserResult, error) {
	names, err := prepareBulkUsernames(s, usernames)
	if err != nil {
		return BulkUserResult{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return BulkUserResult{}, fmt.Errorf("store: begin bulk %s tx: %w", action, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	res, extra, err := fn(tx, names, now)
	if err != nil {
		return BulkUserResult{}, err
	}
	detail := fmt.Sprintf("action=%s requested=%d affected=%d", action, len(names), res.Affected)
	if extra != "" {
		detail += " " + extra
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (ts, event, username, client_ip, detail)
		VALUES (?, ?, '', ?, ?)`,
		now.Unix(), auditEvent, strings.TrimSpace(auditClientIP), detail,
	); err != nil {
		return BulkUserResult{}, fmt.Errorf("store: insert bulk audit %q: %w", auditEvent, err)
	}
	if err := tx.Commit(); err != nil {
		return BulkUserResult{}, fmt.Errorf("store: commit bulk %s tx: %w", action, err)
	}
	return res, nil
}

func prepareBulkUsernames(s *Store, usernames []string) ([]string, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(usernames))
	out := make([]string, 0, len(usernames))
	for _, raw := range usernames {
		u := strings.TrimSpace(raw)
		if u == "" {
			return nil, fmt.Errorf("%w: username must not be empty", ErrInvalidInput)
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
		if len(out) > MaxBulkUsers {
			return nil, fmt.Errorf("%w: at most %d unique usernames per bulk request", ErrInvalidInput, MaxBulkUsers)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one username is required", ErrInvalidInput)
	}
	return out, nil
}

func buildInPlaceholders(n int) string {
	if n <= 1 {
		return "?"
	}
	return strings.Repeat("?,", n-1) + "?"
}

func stringsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func loadUsersByNamesTx(ctx context.Context, tx *sql.Tx, names []string) ([]User, error) {
	ph := buildInPlaceholders(len(names))
	rows, err := tx.QueryContext(ctx,
		`SELECT `+userSelectColumns+` FROM users WHERE username IN (`+ph+`) ORDER BY username ASC`,
		stringsToAny(names)...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load bulk users: %w", err)
	}
	defer rows.Close()

	out := make([]User, 0, len(names))
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan bulk user: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate bulk users: %w", err)
	}
	return out, nil
}
