package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxBulkUsers caps the number of deduplicated usernames per bulk user request.
	MaxBulkUsers = 200
	// MaxBulkExtendDays caps the extension window for bulk extend_expiry actions.
	MaxBulkExtendDays = 3650
	// MaxGroupNameRunes caps the rune length of group_name in bulk change_group actions.
	MaxGroupNameRunes = 64

	BulkActionEnable       = "enable"
	BulkActionDisable      = "disable"
	BulkActionExtendExpiry = "extend_expiry"
	BulkActionResetTraffic = "reset_traffic"
	BulkActionChangeGroup  = "change_group"
	BulkActionKick         = "kick"
	BulkActionDelete       = "delete"
)

// BulkUserResult reports the committed outcome of a transactional bulk user operation.
type BulkUserResult struct {
	MatchedUsers     []User
	Affected         int
	SkippedUnlimited int
}

// BulkEnableUsers unlocks all matched users in a single write transaction,
// recomputing each user's effective status and recording one summary audit row.
func (s *Store) BulkEnableUsers(ctx context.Context, usernames []string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_enable", BulkActionEnable, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			nowUnix := now.Unix()
			ph := buildInPlaceholders(len(names))
			args := append([]any{nowUnix, StatusExpired, StatusExhausted, StatusActive, nowUnix}, stringsToAny(names)...)
			if _, err := tx.ExecContext(ctx, `
				UPDATE users
				SET locked = 0,
				    status = CASE
				        WHEN expires_at > 0 AND expires_at <= ? THEN ?
				        WHEN quota_bytes > 0 AND used_bytes >= quota_bytes THEN ?
				        ELSE ?
				    END,
				    updated_at = ?
				WHERE username IN (`+ph+`)`, args...); err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk enable users: %w", err)
			}
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "", nil
		},
	)
}

// BulkDisableUsers locks all matched users in a single write transaction and
// records one summary audit row.
func (s *Store) BulkDisableUsers(ctx context.Context, usernames []string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_disable", BulkActionDisable, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			ph := buildInPlaceholders(len(names))
			args := append([]any{StatusLocked, now.Unix()}, stringsToAny(names)...)
			if _, err := tx.ExecContext(ctx, `
				UPDATE users
				SET locked = 1, status = ?, updated_at = ?
				WHERE username IN (`+ph+`)`, args...); err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk disable users: %w", err)
			}
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "", nil
		},
	)
}

// BulkExtendExpiry adds days (1..3650) to each matched user's validity inside one
// write transaction: preserving start_after_first_use, extending active expiry from
// expires_at, extending expired users from now, and skipping unlimited users.
func (s *Store) BulkExtendExpiry(ctx context.Context, usernames []string, days int, now time.Time, auditClientIP string) (BulkUserResult, error) {
	if days < 1 || days > MaxBulkExtendDays {
		return BulkUserResult{}, fmt.Errorf("%w: days must be between 1 and %d", ErrInvalidInput, MaxBulkExtendDays)
	}
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_extend_expiry", BulkActionExtendExpiry, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			nowUnix := now.Unix()
			addSecs := int64(days) * 86400
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}

			updated := make([]User, 0, len(matched))
			skippedUnlimited := 0
			for i := range matched {
				u := matched[i]
				switch {
				case u.StartAfterFirstUse && u.ExpiresAt.IsZero():
					u.ExpiryDays += days
					u.AlertFlags &^= AlertFlagExpired
					u.UpdatedAt = now
					if _, err := tx.ExecContext(ctx,
						`UPDATE users SET expiry_days = ?, alert_flags = alert_flags - (alert_flags & ?), updated_at = ? WHERE id = ?`,
						u.ExpiryDays, AlertFlagExpired, nowUnix, u.ID,
					); err != nil {
						return BulkUserResult{}, "", fmt.Errorf("store: bulk extend first-use expiry for %q: %w", u.Username, err)
					}
					updated = append(updated, u)

				case !u.ExpiresAt.IsZero():
					baseUnix := u.ExpiresAt.UTC().Unix()
					if baseUnix <= nowUnix {
						baseUnix = nowUnix
					}
					newExpUnix := baseUnix + addSecs
					u.ExpiresAt = time.Unix(newExpUnix, 0).UTC()
					u.AlertFlags &^= AlertFlagExpired
					if u.Locked {
						u.Status = StatusLocked
					} else {
						u.Status = computeUnlockedStatus(u.ExpiresAt, u.QuotaBytes, u.UsedBytes, now)
					}
					u.UpdatedAt = now
					if _, err := tx.ExecContext(ctx,
						`UPDATE users SET expires_at = ?, status = ?, alert_flags = alert_flags - (alert_flags & ?), updated_at = ? WHERE id = ?`,
						newExpUnix, u.Status, AlertFlagExpired, nowUnix, u.ID,
					); err != nil {
						return BulkUserResult{}, "", fmt.Errorf("store: bulk extend expiry for %q: %w", u.Username, err)
					}
					updated = append(updated, u)

				default:
					skippedUnlimited++
				}
			}

			extra := fmt.Sprintf("days=%d skipped_unlimited=%d", days, skippedUnlimited)
			return BulkUserResult{
				MatchedUsers:     updated,
				Affected:         len(updated),
				SkippedUnlimited: skippedUnlimited,
			}, extra, nil
		},
	)
}

// BulkResetTraffic zeroes persisted usage counters and alert flags for all matched
// users in a single write transaction, recomputing status and writing one summary audit row.
func (s *Store) BulkResetTraffic(ctx context.Context, usernames []string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_reset_traffic", BulkActionResetTraffic, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			nowUnix := now.Unix()
			ph := buildInPlaceholders(len(names))
			args := append([]any{nowUnix, AlertFlagExpired, StatusLocked, nowUnix, StatusExpired, StatusActive, nowUnix}, stringsToAny(names)...)
			if _, err := tx.ExecContext(ctx, `
				UPDATE users
				SET used_up_bytes   = 0,
				    used_down_bytes = 0,
				    used_bytes      = 0,
				    alert_flags     = CASE
				        WHEN expires_at > 0 AND expires_at <= ? THEN (alert_flags & ?)
				        ELSE 0
				    END,
				    status = CASE
				        WHEN locked = 1 THEN ?
				        WHEN expires_at > 0 AND expires_at <= ? THEN ?
				        ELSE ?
				    END,
				    updated_at      = ?
				WHERE username IN (`+ph+`)`, args...); err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk reset traffic: %w", err)
			}
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "", nil
		},
	)
}

// BulkChangeGroup updates group_name for all matched users in a single write
// transaction and inserts one summary audit row.
func (s *Store) BulkChangeGroup(ctx context.Context, usernames []string, groupName string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	groupName = strings.TrimSpace(groupName)
	if utf8.RuneCountInString(groupName) > MaxGroupNameRunes {
		return BulkUserResult{}, fmt.Errorf("%w: group_name must be <= %d characters", ErrInvalidInput, MaxGroupNameRunes)
	}
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_change_group", BulkActionChangeGroup, auditClientIP,
		func(tx *sql.Tx, names []string, now time.Time) (BulkUserResult, string, error) {
			ph := buildInPlaceholders(len(names))
			args := append([]any{groupName, now.Unix()}, stringsToAny(names)...)
			res, err := tx.ExecContext(ctx, `
				UPDATE users SET group_name = ?, updated_at = ?
				WHERE username IN (`+ph+`)`, args...)
			if err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk change group: %w", err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return BulkUserResult{}, "", fmt.Errorf("store: bulk change group rows affected: %w", err)
			}
			tag := groupName
			if tag == "" {
				tag = "(none)"
			}
			return BulkUserResult{Affected: int(affected)}, "group=" + tag, nil
		},
	)
}

// BulkRecordKick resolves all existing matched users and records one summary
// audit row inside a single short write transaction; callers kick active sessions
// strictly after this method returns.
func (s *Store) BulkRecordKick(ctx context.Context, usernames []string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_kick", BulkActionKick, auditClientIP,
		func(tx *sql.Tx, names []string, _ time.Time) (BulkUserResult, string, error) {
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "", nil
		},
	)
}

// BulkDeleteUsers deletes all matched users (cascading daily_usage via FK) and
// writes one summary audit row inside a single write transaction.
func (s *Store) BulkDeleteUsers(ctx context.Context, usernames []string, now time.Time, auditClientIP string) (BulkUserResult, error) {
	return s.runBulkTx(ctx, usernames, now, "admin_users_bulk_delete", BulkActionDelete, auditClientIP,
		func(tx *sql.Tx, names []string, _ time.Time) (BulkUserResult, string, error) {
			matched, err := loadUsersByNamesTx(ctx, tx, names)
			if err != nil {
				return BulkUserResult{}, "", err
			}
			if len(matched) > 0 {
				ph := buildInPlaceholders(len(names))
				if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE username IN (`+ph+`)`, stringsToAny(names)...); err != nil {
					return BulkUserResult{}, "", fmt.Errorf("store: bulk delete users: %w", err)
				}
			}
			return BulkUserResult{MatchedUsers: matched, Affected: len(matched)}, "", nil
		},
	)
}
