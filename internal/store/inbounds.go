package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// MaxInboundIDLen caps the length of a canonical inbound ID slug.
	MaxInboundIDLen = 32
	// MaxAllowedInboundsPerUser caps the number of bound inbounds per user or plan.
	MaxAllowedInboundsPerUser = 16

	// BulkActionChangeInbounds identifies the transactional bulk inbound binding action.
	BulkActionChangeInbounds = "change_inbounds"
)

var inboundIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// OrphanedInboundEntry describes a user or plan referencing missing or all-disabled inbounds.
type OrphanedInboundEntry struct {
	Name            string   `json:"name"`
	AllowedInbounds []string `json:"allowed_inbounds"`
	MissingInbounds []string `json:"missing_inbounds,omitempty"`
	AllDisabled     bool     `json:"all_disabled,omitempty"`
}

// OrphanedInboundReport summarizes users and plans with orphaned or unreachable inbound bindings.
type OrphanedInboundReport struct {
	Users []OrphanedInboundEntry `json:"users"`
	Plans []OrphanedInboundEntry `json:"plans"`
}

// HasIssues reports whether any user or plan has missing or all-disabled inbound bindings.
func (r OrphanedInboundReport) HasIssues() bool {
	return len(r.Users) > 0 || len(r.Plans) > 0
}

func isValidInboundSlug(id string) bool {
	return id != "" && id != "all" && id != "*" && len(id) <= MaxInboundIDLen && inboundIDRe.MatchString(id)
}

// NormalizeInbounds validates, deduplicates, and sorts inbound ID tokens into a
// canonical CSV string. Empty input, "*", or "all" alone normalizes to "" (meaning
// all enabled inbounds). Mixing "*"/"all" with specific IDs returns ErrInvalidInput.
func NormalizeInbounds(tokens []string) (string, error) {
	hasWildcard := false
	seen := make(map[string]struct{})
	ids := make([]string, 0, len(tokens))

	for _, item := range tokens {
		for _, part := range strings.Split(item, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" {
				continue
			}
			if tok == "*" || tok == "all" {
				hasWildcard = true
				continue
			}
			if !isValidInboundSlug(tok) {
				return "", fmt.Errorf("%w: invalid inbound id %q", ErrInvalidInput, part)
			}
			if _, dup := seen[tok]; dup {
				continue
			}
			seen[tok] = struct{}{}
			ids = append(ids, tok)
			if len(ids) > MaxAllowedInboundsPerUser {
				return "", fmt.Errorf("%w: at most %d allowed_inbounds per user or plan", ErrInvalidInput, MaxAllowedInboundsPerUser)
			}
		}
	}

	if hasWildcard && len(ids) > 0 {
		return "", fmt.Errorf("%w: cannot combine wildcard '*'/'all' with specific inbound IDs", ErrInvalidInput)
	}
	if hasWildcard || len(ids) == 0 {
		return "", nil
	}
	sort.Strings(ids)
	return strings.Join(ids, ","), nil
}

// SplitInbounds splits a canonical allowed_inbounds CSV column into lowercase
// trimmed tokens. An empty column returns nil (meaning all enabled inbounds).
func SplitInbounds(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if tok := strings.ToLower(strings.TrimSpace(p)); tok != "" {
			out = append(out, tok)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AllowsInbound reports whether user u is permitted to use inboundID.
// An empty AllowedInbounds permits all inbounds; a non-empty list is strictly
// fail-closed (an empty or unknown inboundID is denied).
func (u User) AllowsInbound(inboundID string) bool {
	if strings.TrimSpace(u.AllowedInbounds) == "" {
		return true
	}
	id := strings.ToLower(strings.TrimSpace(inboundID))
	if id == "" {
		return false
	}
	for _, allowed := range SplitInbounds(u.AllowedInbounds) {
		if allowed == id {
			return true
		}
	}
	return false
}

// BulkChangeInbounds updates allowed_inbounds for all matched users in a single
// write transaction, inserts one summary audit row, and returns the updated
// MatchedUsers so callers can selectively kick sessions on revoked inbounds.
func (s *Store) BulkChangeInbounds(
	ctx context.Context,
	usernames []string,
	allowedCSV string,
	now time.Time,
	auditClientIP string,
) (BulkUserResult, error) {
	norm, err := NormalizeInbounds([]string{allowedCSV})
	if err != nil {
		return BulkUserResult{}, err
	}
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_change_inbounds", BulkActionChangeInbounds, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			ph := buildInPlaceholders(len(names))
			args := append([]any{norm, now.Unix()}, stringsToAny(names)...)
			if _, err := tx.ExecContext(ctx, `
				UPDATE users SET allowed_inbounds = ?, updated_at = ?
				WHERE username IN (`+ph+`)`, args...); err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk change inbounds: %w", err)
			}
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			tag := norm
			if tag == "" {
				tag = "all"
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "inbounds=" + tag, nil
		},
	)
}

// AuditOrphanedInbounds inspects restricted users and user_plans in the read pool
// and reports any entry referencing nonexistent or all-disabled inbound IDs.
func (s *Store) AuditOrphanedInbounds(ctx context.Context, configuredIDs, enabledIDs []string) (OrphanedInboundReport, error) {
	if s == nil {
		return OrphanedInboundReport{}, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	configuredSet := make(map[string]struct{}, len(configuredIDs)+len(enabledIDs))
	enabledSet := make(map[string]struct{}, len(enabledIDs))
	for _, raw := range configuredIDs {
		if id := strings.ToLower(strings.TrimSpace(raw)); id != "" {
			configuredSet[id] = struct{}{}
		}
	}
	for _, raw := range enabledIDs {
		if id := strings.ToLower(strings.TrimSpace(raw)); id != "" {
			configuredSet[id] = struct{}{}
			enabledSet[id] = struct{}{}
		}
	}

	users, err := s.auditOrphanedTable(ctx,
		`SELECT username, allowed_inbounds FROM users WHERE allowed_inbounds != '' ORDER BY username ASC`,
		configuredSet, enabledSet,
	)
	if err != nil {
		return OrphanedInboundReport{}, fmt.Errorf("store: audit user inbounds: %w", err)
	}
	plans, err := s.auditOrphanedTable(ctx,
		`SELECT name, allowed_inbounds FROM user_plans WHERE allowed_inbounds != '' ORDER BY name COLLATE NOCASE ASC, id ASC`,
		configuredSet, enabledSet,
	)
	if err != nil {
		return OrphanedInboundReport{}, fmt.Errorf("store: audit plan inbounds: %w", err)
	}
	return OrphanedInboundReport{Users: users, Plans: plans}, nil
}

func (s *Store) auditOrphanedTable(
	ctx context.Context,
	query string,
	configuredSet, enabledSet map[string]struct{},
) ([]OrphanedInboundEntry, error) {
	rows, err := s.readDB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]OrphanedInboundEntry, 0)
	for rows.Next() {
		var name, csv string
		if err := rows.Scan(&name, &csv); err != nil {
			return nil, err
		}
		allowed := SplitInbounds(csv)
		if len(allowed) == 0 {
			continue
		}
		var missing []string
		hasEnabled := false
		for _, id := range allowed {
			if _, ok := configuredSet[id]; !ok {
				missing = append(missing, id)
			}
			if _, ok := enabledSet[id]; ok {
				hasEnabled = true
			}
		}
		allDisabled := !hasEnabled
		if len(missing) > 0 || allDisabled {
			out = append(out, OrphanedInboundEntry{
				Name:            name,
				AllowedInbounds: allowed,
				MissingInbounds: missing,
				AllDisabled:     allDisabled,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
