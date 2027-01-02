package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	// MaxUserPlans caps the total number of saved user plan presets.
	MaxUserPlans = 100
	// MaxPlanNameRunes is the maximum allowed rune length for a plan name.
	MaxPlanNameRunes = 64
	// MaxPlanExpiryDays is the maximum allowed validity duration in days.
	MaxPlanExpiryDays = 3650
	// MaxPlanDevices is the maximum allowed concurrent device cap on a plan.
	MaxPlanDevices = 100
	// MaxPlanGroupRunes is the maximum allowed rune length for a plan group name.
	MaxPlanGroupRunes = 64
	// MaxPlanNoteRunes is the maximum allowed rune length for a plan default note.
	MaxPlanNoteRunes = 200
)

var (
	// ErrPlanNotFound is returned when a requested user plan ID does not exist.
	ErrPlanNotFound = errors.New("store: plan not found")
	// ErrPlanExists is returned when a user plan with the same case-insensitive name already exists.
	ErrPlanExists = errors.New("store: plan already exists")
	// ErrPlanLimitReached is returned when creating a plan would exceed MaxUserPlans.
	ErrPlanLimitReached = errors.New("store: maximum number of plans reached")
)

// UserPlan represents a reusable subscriber creation template stored in user_plans.
type UserPlan struct {
	ID                 int64
	Name               string
	QuotaBytes         int64
	ExpiryDays         int
	StartAfterFirstUse bool
	MaxDevices         int
	Protocols          string
	AllowedInbounds    string
	GroupName          string
	Note               string
	MaxSpeedMbps       int
	QuotaResetCycle    string
	EgressMode         string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

const planSelectColumns = `
	id, name, quota_bytes, expiry_days, start_after_first_use,
	max_devices, protocols, allowed_inbounds, group_name, note,
	max_speed_mbps, quota_reset_cycle, egress_mode, created_at, updated_at`

// ListPlans returns all saved user plans ordered alphabetically (case-insensitive) by name.
func (s *Store) ListPlans(ctx context.Context) ([]UserPlan, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+planSelectColumns+` FROM user_plans ORDER BY name COLLATE NOCASE ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list plans: %w", err)
	}
	defer rows.Close()

	var plans []UserPlan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan plan: %w", err)
		}
		plans = append(plans, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate plans: %w", err)
	}
	return plans, nil
}

// GetPlan fetches a single user plan by numeric ID from the read pool.
func (s *Store) GetPlan(ctx context.Context, id int64) (*UserPlan, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if id <= 0 {
		return nil, fmt.Errorf("%w: plan id must be positive", ErrInvalidInput)
	}
	row := s.readDB.QueryRowContext(ctx, `SELECT `+planSelectColumns+` FROM user_plans WHERE id = ?`, id)
	p, err := scanPlan(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %d", ErrPlanNotFound, id)
		}
		return nil, fmt.Errorf("store: get plan %d: %w", id, err)
	}
	return &p, nil
}

// CreatePlan validates and inserts a new user plan inside a single write transaction,
// enforcing the MaxUserPlans cap and unique case-insensitive name constraint.
func (s *Store) CreatePlan(ctx context.Context, p UserPlan) (*UserPlan, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	norm, err := ValidateAndNormalizePlan(p)
	if err != nil {
		return nil, err
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin create plan tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plans`).Scan(&count); err != nil {
		return nil, fmt.Errorf("store: count plans: %w", err)
	}
	if count >= MaxUserPlans {
		return nil, fmt.Errorf("%w: limit is %d", ErrPlanLimitReached, MaxUserPlans)
	}

	now := time.Now().UTC().Truncate(time.Second)
	norm.CreatedAt = now
	norm.UpdatedAt = now

	res, err := tx.ExecContext(ctx, `
		INSERT INTO user_plans (
			name, quota_bytes, expiry_days, start_after_first_use,
			max_devices, protocols, allowed_inbounds, group_name, note,
			max_speed_mbps, quota_reset_cycle, egress_mode, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		norm.Name, norm.QuotaBytes, norm.ExpiryDays, boolToInt(norm.StartAfterFirstUse),
		norm.MaxDevices, norm.Protocols, norm.AllowedInbounds, norm.GroupName, norm.Note,
		norm.MaxSpeedMbps, norm.QuotaResetCycle, norm.EgressMode, norm.CreatedAt.Unix(), norm.UpdatedAt.Unix(),
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return nil, fmt.Errorf("%w: %s", ErrPlanExists, norm.Name)
		}
		return nil, fmt.Errorf("store: create plan %q: %w", norm.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("store: last insert id for plan %q: %w", norm.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit create plan %q: %w", norm.Name, err)
	}
	norm.ID = id
	return &norm, nil
}

// UpdatePlan replaces the fields of an existing user plan by ID inside one write transaction.
func (s *Store) UpdatePlan(ctx context.Context, id int64, p UserPlan) (*UserPlan, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if id <= 0 {
		return nil, fmt.Errorf("%w: plan id must be positive", ErrInvalidInput)
	}
	norm, err := ValidateAndNormalizePlan(p)
	if err != nil {
		return nil, err
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin update plan %d tx: %w", id, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var createdUnix int64
	if err := tx.QueryRowContext(ctx, `SELECT created_at FROM user_plans WHERE id = ?`, id).Scan(&createdUnix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %d", ErrPlanNotFound, id)
		}
		return nil, fmt.Errorf("store: load plan %d: %w", id, err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	norm.ID = id
	norm.CreatedAt = time.Unix(createdUnix, 0).UTC()
	norm.UpdatedAt = now

	if _, err := tx.ExecContext(ctx, `
		UPDATE user_plans
		SET name = ?, quota_bytes = ?, expiry_days = ?, start_after_first_use = ?,
		    max_devices = ?, protocols = ?, allowed_inbounds = ?, group_name = ?, note = ?,
		    max_speed_mbps = ?, quota_reset_cycle = ?, egress_mode = ?, updated_at = ?
		WHERE id = ?`,
		norm.Name, norm.QuotaBytes, norm.ExpiryDays, boolToInt(norm.StartAfterFirstUse),
		norm.MaxDevices, norm.Protocols, norm.AllowedInbounds, norm.GroupName, norm.Note,
		norm.MaxSpeedMbps, norm.QuotaResetCycle, norm.EgressMode, norm.UpdatedAt.Unix(), id,
	); err != nil {
		if isSQLiteUniqueErr(err) {
			return nil, fmt.Errorf("%w: %s", ErrPlanExists, norm.Name)
		}
		return nil, fmt.Errorf("store: update plan %d: %w", id, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit update plan %d: %w", id, err)
	}
	return &norm, nil
}

// DeletePlan deletes a user plan by ID and returns the removed plan record.
func (s *Store) DeletePlan(ctx context.Context, id int64) (*UserPlan, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if id <= 0 {
		return nil, fmt.Errorf("%w: plan id must be positive", ErrInvalidInput)
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin delete plan %d tx: %w", id, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	existing, err := scanPlan(tx.QueryRowContext(ctx, `SELECT `+planSelectColumns+` FROM user_plans WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %d", ErrPlanNotFound, id)
		}
		return nil, fmt.Errorf("store: lookup plan %d for delete: %w", id, err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_plans WHERE id = ?`, id); err != nil {
		return nil, fmt.Errorf("store: delete plan %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit delete plan %d: %w", id, err)
	}
	return &existing, nil
}
