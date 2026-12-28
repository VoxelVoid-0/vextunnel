package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	defaultUserFilterLimit = 50
	maxUserFilterLimit     = 500
	StatusDepleting        = "depleting"
)

// UserFilter specifies optional search, group, status, protocol, inbound, and
// pagination criteria for seller/admin user listings.
type UserFilter struct {
	Query    string
	Group    string
	Status   string
	Protocol string
	Inbound  string
	Limit    int
	Offset   int
}

// UserListPage holds a paginated slice of users and the unpaginated total match count.
type UserListPage struct {
	Users []User `json:"users"`
	Total int    `json:"total"`
}

// GroupSummary holds a non-empty user group name and its member count.
type GroupSummary struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ListUserGroups returns non-empty user group names and member counts ordered alphabetically.
func (s *Store) ListUserGroups(ctx context.Context) ([]GroupSummary, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT group_name, COUNT(*)
		FROM users
		WHERE group_name != ''
		GROUP BY group_name
		ORDER BY group_name ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user groups: %w", err)
	}
	defer rows.Close()

	groups := make([]GroupSummary, 0)
	for rows.Next() {
		var g GroupSummary
		if err := rows.Scan(&g.Name, &g.Count); err != nil {
			return nil, fmt.Errorf("store: scan user group: %w", err)
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate user groups: %w", err)
	}
	return groups, nil
}

// ListUsersFiltered queries users matching f ordered alphabetically by username.
func (s *Store) ListUsersFiltered(ctx context.Context, f UserFilter) (UserListPage, error) {
	if s == nil {
		return UserListPage{}, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if f.Offset < 0 {
		return UserListPage{}, fmt.Errorf("%w: offset must be non-negative", ErrInvalidInput)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultUserFilterLimit
	} else if limit > maxUserFilterLimit {
		limit = maxUserFilterLimit
	}

	whereSQL, args, err := buildUserFilterWhere(f, time.Now().UTC().Unix())
	if err != nil {
		return UserListPage{}, err
	}

	var total int
	if err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+whereSQL, args...).Scan(&total); err != nil {
		return UserListPage{}, fmt.Errorf("store: count filtered users: %w", err)
	}

	queryArgs := append(append([]any(nil), args...), limit, f.Offset)
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT `+userSelectColumns+` FROM users`+whereSQL+` ORDER BY username ASC LIMIT ? OFFSET ?`,
		queryArgs...,
	)
	if err != nil {
		return UserListPage{}, fmt.Errorf("store: list filtered users: %w", err)
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return UserListPage{}, fmt.Errorf("store: scan filtered user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return UserListPage{}, fmt.Errorf("store: iterate filtered users: %w", err)
	}
	return UserListPage{
		Users: users,
		Total: total,
	}, nil
}

func buildUserFilterWhere(f UserFilter, nowUnix int64) (string, []any, error) {
	var clauses []string
	var args []any

	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := "%" + escapeSQLiteLike(q) + "%"
		clauses = append(clauses,
			`(LOWER(username) LIKE ? ESCAPE '\' OR LOWER(note) LIKE ? ESCAPE '\' OR LOWER(group_name) LIKE ? ESCAPE '\' OR LOWER(uuid) LIKE ? ESCAPE '\' OR LOWER(last_client_ip) LIKE ? ESCAPE '\')`,
		)
		args = append(args, like, like, like, like, like)
	}

	if grp := strings.TrimSpace(f.Group); grp != "" {
		clauses = append(clauses, `group_name = ?`)
		args = append(args, grp)
	}

	if status := strings.ToLower(strings.TrimSpace(f.Status)); status != "" {
		switch status {
		case StatusLocked:
			clauses = append(clauses, `(locked = 1 OR status = ?)`)
			args = append(args, StatusLocked)
		case StatusExpired:
			clauses = append(clauses, `(locked = 0 AND status != ? AND expires_at > 0 AND expires_at <= ?)`)
			args = append(args, StatusLocked, nowUnix)
		case StatusExhausted:
			clauses = append(clauses, `(locked = 0 AND status != ? AND (expires_at = 0 OR expires_at > ?) AND quota_bytes > 0 AND used_bytes >= quota_bytes)`)
			args = append(args, StatusLocked, nowUnix)
		case StatusActive:
			clauses = append(clauses, `(locked = 0 AND status != ? AND (expires_at = 0 OR expires_at > ?) AND (quota_bytes = 0 OR used_bytes < quota_bytes))`)
			args = append(args, StatusLocked, nowUnix)
		case StatusDepleting:
			soonUnix := nowUnix + int64((72 * time.Hour).Seconds())
			clauses = append(clauses, `(locked = 0 AND status != ? AND (expires_at = 0 OR expires_at > ?) AND (quota_bytes = 0 OR used_bytes < quota_bytes) AND ((quota_bytes > 0 AND used_bytes * 100 >= quota_bytes * 80) OR (expires_at > ? AND expires_at <= ?)))`)
			args = append(args, StatusLocked, nowUnix, nowUnix, soonUnix)
		default:
			return "", nil, fmt.Errorf("%w: unsupported status filter %q", ErrInvalidInput, f.Status)
		}
	}

	if proto := strings.ToLower(strings.TrimSpace(f.Protocol)); proto != "" {
		switch proto {
		case ProtoSSH, ProtoVLESSTCP, ProtoVLESSWS:
			clauses = append(clauses, `(',' || protocols || ',') LIKE ?`)
			args = append(args, "%,"+proto+",%")
		case "vless":
			clauses = append(clauses, `((',' || protocols || ',') LIKE ? OR (',' || protocols || ',') LIKE ?)`)
			args = append(args, "%,"+ProtoVLESSTCP+",%", "%,"+ProtoVLESSWS+",%")
		default:
			return "", nil, fmt.Errorf("%w: unsupported protocol filter %q", ErrInvalidInput, f.Protocol)
		}
	}

	if inb := strings.ToLower(strings.TrimSpace(f.Inbound)); inb != "" {
		if inb == "*" {
			clauses = append(clauses, `allowed_inbounds = ''`)
		} else if isValidInboundSlug(inb) {
			clauses = append(clauses, `(allowed_inbounds = '' OR (',' || allowed_inbounds || ',') LIKE ? ESCAPE '\')`)
			args = append(args, "%,"+escapeSQLiteLike(inb)+",%")
		} else {
			return "", nil, fmt.Errorf("%w: unsupported inbound filter %q", ErrInvalidInput, f.Inbound)
		}
	}

	if len(clauses) == 0 {
		return "", nil, nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, nil
}

func escapeSQLiteLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// PruneHistory deletes audit_logs older than auditDays and daily_usage rows older
// than dailyUsageDays (when > 0) inside a single transaction.
func (s *Store) PruneHistory(ctx context.Context, auditDays, dailyUsageDays int) (auditDeleted, dailyDeleted int64, err error) {
	if s == nil {
		return 0, 0, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if auditDays < 0 || dailyUsageDays < 0 {
		return 0, 0, fmt.Errorf("%w: retention days must be non-negative", ErrInvalidInput)
	}
	if auditDays == 0 && dailyUsageDays == 0 {
		return 0, 0, nil
	}

	now := time.Now().UTC()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("store: begin prune history tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if auditDays > 0 {
		cutoffUnix := now.AddDate(0, 0, -auditDays).Unix()
		res, err := tx.ExecContext(ctx, `DELETE FROM audit_logs WHERE ts < ?`, cutoffUnix)
		if err != nil {
			return 0, 0, fmt.Errorf("store: prune audit_logs: %w", err)
		}
		auditDeleted, err = res.RowsAffected()
		if err != nil {
			return 0, 0, fmt.Errorf("store: audit_logs rows affected: %w", err)
		}
	}

	if dailyUsageDays > 0 {
		cutoffDay := now.AddDate(0, 0, -dailyUsageDays).Format("2006-01-02")
		res, err := tx.ExecContext(ctx, `DELETE FROM daily_usage WHERE day_utc < ?`, cutoffDay)
		if err != nil {
			return 0, 0, fmt.Errorf("store: prune daily_usage: %w", err)
		}
		dailyDeleted, err = res.RowsAffected()
		if err != nil {
			return 0, 0, fmt.Errorf("store: daily_usage rows affected: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit prune history: %w", err)
	}
	return auditDeleted, dailyDeleted, nil
}
