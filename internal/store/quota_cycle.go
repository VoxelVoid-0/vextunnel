package store

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// MaxSpeedMbpsLimit is the maximum allowed per-user or per-plan speed cap in Mbps (0 = unlimited).
	MaxSpeedMbpsLimit = 10000

	QuotaResetNone    = "none"
	QuotaResetWeekly  = "weekly"
	QuotaResetMonthly = "monthly"

	// Fixed-duration recurring quota reset cadences (never calendar time.AddDate).
	WeeklyResetSeconds  int64 = 7 * 86400  // 604,800s (fixed 7d)
	MonthlyResetSeconds int64 = 30 * 86400 // 2,592,000s (fixed 30d)

	defaultQuotaResetSweepLimit = 100
	maxQuotaResetSweepLimit     = 500
)

// QuotaResetOutcome records one committed recurring quota reset applied by ApplyDueQuotaResets.
type QuotaResetOutcome struct {
	Username      string
	Cycle         string
	PrevUsedBytes int64
	NextResetAt   time.Time
}

// ValidateMaxSpeedMbps ensures mbps is within [0, MaxSpeedMbpsLimit] (0 = unlimited).
func ValidateMaxSpeedMbps(mbps int) error {
	if mbps < 0 || mbps > MaxSpeedMbpsLimit {
		return fmt.Errorf("%w: max_speed_mbps must be between 0 and %d", ErrInvalidInput, MaxSpeedMbpsLimit)
	}
	return nil
}

// NormalizeQuotaResetCycle trims and lowercases raw, mapping empty strings to "none"
// and rejecting any value other than none, weekly, or monthly with ErrInvalidInput.
func NormalizeQuotaResetCycle(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", QuotaResetNone:
		return QuotaResetNone, nil
	case QuotaResetWeekly:
		return QuotaResetWeekly, nil
	case QuotaResetMonthly:
		return QuotaResetMonthly, nil
	default:
		return "", fmt.Errorf("%w: unsupported quota_reset_cycle %q", ErrInvalidInput, raw)
	}
}

// QuotaResetCycleSeconds returns the fixed interval in seconds for cycle, or 0 for none/unknown.
func QuotaResetCycleSeconds(cycle string) int64 {
	switch cycle {
	case QuotaResetWeekly:
		return WeeklyResetSeconds
	case QuotaResetMonthly:
		return MonthlyResetSeconds
	default:
		return 0
	}
}

// ComputeInitialNextQuotaReset computes next_quota_reset_at for CreateUser.
// Unactivated start_after_first_use accounts remain disarmed (zero) until first login.
func ComputeInitialNextQuotaReset(cycle string, startAfterFirstUse bool, expiresAt time.Time, now time.Time) time.Time {
	sec := QuotaResetCycleSeconds(cycle)
	if sec <= 0 {
		return time.Time{}
	}
	if startAfterFirstUse && expiresAt.IsZero() {
		return time.Time{}
	}
	if now.IsZero() {
		now = time.Now()
	}
	return time.Unix(now.UTC().Unix()+sec, 0).UTC()
}

// ComputeUpdatedNextQuotaReset computes next_quota_reset_at across UpdateUserAtomic mutations.
// Unrelated edits preserve prevNext; cycle changes or activation from disarmed state arm from now.
func ComputeUpdatedNextQuotaReset(prevCycle, newCycle string, prevNext time.Time, startAfterFirstUse bool, expiresAt time.Time, now time.Time) time.Time {
	newSec := QuotaResetCycleSeconds(newCycle)
	if newSec <= 0 {
		return time.Time{}
	}
	if startAfterFirstUse && expiresAt.IsZero() {
		return time.Time{}
	}
	if prevCycle == newCycle && !prevNext.IsZero() {
		return time.Unix(prevNext.UTC().Unix(), 0).UTC()
	}
	if now.IsZero() {
		now = time.Now()
	}
	return time.Unix(now.UTC().Unix()+newSec, 0).UTC()
}

// AdvanceNextQuotaReset advances nextResetUnix in phase-anchored fixed multiples of cycle
// strictly past nowUnix, returning the new due timestamp and number of elapsed cycles.
func AdvanceNextQuotaReset(nextResetUnix int64, cycle string, nowUnix int64) (newNextUnix int64, cyclesElapsed int64) {
	sec := QuotaResetCycleSeconds(cycle)
	if sec <= 0 {
		return 0, 0
	}
	if nextResetUnix <= 0 {
		if nowUnix > math.MaxInt64-sec {
			return math.MaxInt64, 1
		}
		return nowUnix + sec, 1
	}
	if nextResetUnix > nowUnix {
		return nextResetUnix, 0
	}
	cyclesElapsed = ((nowUnix - nextResetUnix) / sec) + 1
	if cyclesElapsed > (math.MaxInt64-nextResetUnix)/sec {
		return math.MaxInt64, cyclesElapsed
	}
	return nextResetUnix + cyclesElapsed*sec, cyclesElapsed
}

// ListDueQuotaResetCandidates queries the read pool (using idx_users_next_quota_reset)
// for up to limit usernames whose recurring quota reset timestamp is due (<= now).
func (s *Store) ListDueQuotaResetCandidates(ctx context.Context, now time.Time, limit int) ([]string, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()
	if limit <= 0 {
		limit = defaultQuotaResetSweepLimit
	} else if limit > maxQuotaResetSweepLimit {
		limit = maxQuotaResetSweepLimit
	}

	rows, err := s.readDB.QueryContext(ctx, `
		SELECT username
		FROM users
		WHERE next_quota_reset_at > 0 AND next_quota_reset_at <= ?
		  AND quota_reset_cycle IN (?, ?)
		ORDER BY next_quota_reset_at ASC, id ASC
		LIMIT ?`,
		nowUnix, QuotaResetWeekly, QuotaResetMonthly, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list due quota reset candidates: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: scan due quota reset candidate: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate due quota reset candidates: %w", err)
	}
	return names, nil
}

// ApplyDueQuotaResets re-validates candidate usernames inside a single write transaction,
// zeroes used_*_bytes and quota alert flags (preserving AlertFlagExpired), restores
// exhausted -> active only when unlocked and unexpired, advances next_quota_reset_at
// phase-anchored past now without modifying expires_at, and records quota_auto_reset audits.
func (s *Store) ApplyDueQuotaResets(ctx context.Context, usernames []string, now time.Time) ([]QuotaResetOutcome, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	names := dedupeNonEmptyUsernames(usernames)
	if len(names) == 0 {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin due quota reset tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	users, err := loadUsersByNamesTx(ctx, tx, names)
	if err != nil {
		return nil, err
	}

	outcomes := make([]QuotaResetOutcome, 0, len(users))
	for i := range users {
		u := users[i]
		if QuotaResetCycleSeconds(u.QuotaResetCycle) <= 0 || u.NextQuotaResetAt.IsZero() {
			continue
		}
		nextUnix := u.NextQuotaResetAt.UTC().Unix()
		if nextUnix <= 0 || nextUnix > nowUnix {
			continue
		}

		newNextUnix, _ := AdvanceNextQuotaReset(nextUnix, u.QuotaResetCycle, nowUnix)
		newAlertFlags := u.AlertFlags &^ (AlertFlag80 | AlertFlag90 | AlertFlag100)
		newStatus := u.Status
		switch {
		case u.Locked:
			newStatus = StatusLocked
		case !u.ExpiresAt.IsZero() && u.ExpiresAt.UTC().Unix() <= nowUnix:
			newStatus = StatusExpired
		case u.Status == StatusExhausted:
			newStatus = StatusActive
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE users
			SET used_up_bytes       = 0,
			    used_down_bytes     = 0,
			    used_bytes          = 0,
			    alert_flags         = ?,
			    status              = ?,
			    next_quota_reset_at = ?,
			    updated_at          = ?
			WHERE id = ?`,
			newAlertFlags, newStatus, newNextUnix, nowUnix, u.ID,
		); err != nil {
			return nil, fmt.Errorf("store: apply due quota reset for %q: %w", u.Username, err)
		}

		detail := fmt.Sprintf("cycle=%s prev_used=%d next_reset=%d", u.QuotaResetCycle, u.UsedBytes, newNextUnix)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO audit_logs (ts, event, username, client_ip, detail)
			VALUES (?, 'quota_auto_reset', ?, '', ?)`,
			nowUnix, u.Username, detail,
		); err != nil {
			return nil, fmt.Errorf("store: record quota_auto_reset audit for %q: %w", u.Username, err)
		}

		outcomes = append(outcomes, QuotaResetOutcome{
			Username:      u.Username,
			Cycle:         u.QuotaResetCycle,
			PrevUsedBytes: u.UsedBytes,
			NextResetAt:   time.Unix(newNextUnix, 0).UTC(),
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit due quota resets: %w", err)
	}
	return outcomes, nil
}

func dedupeNonEmptyUsernames(usernames []string) []string {
	seen := make(map[string]struct{}, len(usernames))
	out := make([]string, 0, len(usernames))
	for _, raw := range usernames {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		if _, exists := seen[u]; exists {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}
