package store

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// ValidateAndNormalizePlan validates and normalizes all fields of a UserPlan.
func ValidateAndNormalizePlan(p UserPlan) (UserPlan, error) {
	p.Name = strings.TrimSpace(p.Name)
	nameLen := utf8.RuneCountInString(p.Name)
	if nameLen < 1 || nameLen > MaxPlanNameRunes {
		return UserPlan{}, fmt.Errorf("%w: plan name must be 1..%d characters", ErrInvalidInput, MaxPlanNameRunes)
	}
	if p.QuotaBytes < 0 {
		return UserPlan{}, fmt.Errorf("%w: quota_bytes must be >= 0", ErrInvalidInput)
	}
	if p.ExpiryDays < 0 || p.ExpiryDays > MaxPlanExpiryDays {
		return UserPlan{}, fmt.Errorf("%w: expiry_days must be between 0 and %d", ErrInvalidInput, MaxPlanExpiryDays)
	}
	if p.StartAfterFirstUse && p.ExpiryDays <= 0 {
		return UserPlan{}, fmt.Errorf("%w: start_after_first_use requires expiry_days > 0", ErrInvalidInput)
	}
	if p.MaxDevices < 1 || p.MaxDevices > MaxPlanDevices {
		return UserPlan{}, fmt.Errorf("%w: max_devices must be between 1 and %d", ErrInvalidInput, MaxPlanDevices)
	}
	if err := ValidateMaxSpeedMbps(p.MaxSpeedMbps); err != nil {
		return UserPlan{}, err
	}
	normCycle, err := NormalizeQuotaResetCycle(p.QuotaResetCycle)
	if err != nil {
		return UserPlan{}, err
	}
	p.QuotaResetCycle = normCycle
	normEgress, err := NormalizeEgressMode(p.EgressMode)
	if err != nil {
		return UserPlan{}, err
	}
	p.EgressMode = normEgress
	normProtos, err := NormalizeProtocols(SplitProtocols(p.Protocols))
	if err != nil {
		return UserPlan{}, err
	}
	p.Protocols = normProtos

	normInbounds, err := NormalizeInbounds([]string{p.AllowedInbounds})
	if err != nil {
		return UserPlan{}, err
	}
	p.AllowedInbounds = normInbounds

	p.GroupName = strings.TrimSpace(p.GroupName)
	if utf8.RuneCountInString(p.GroupName) > MaxPlanGroupRunes {
		return UserPlan{}, fmt.Errorf("%w: group_name must be <= %d characters", ErrInvalidInput, MaxPlanGroupRunes)
	}
	p.Note = strings.TrimSpace(p.Note)
	if utf8.RuneCountInString(p.Note) > MaxPlanNoteRunes {
		return UserPlan{}, fmt.Errorf("%w: note must be <= %d characters", ErrInvalidInput, MaxPlanNoteRunes)
	}
	return p, nil
}

func scanPlan(sc rowScanner) (UserPlan, error) {
	var (
		p             UserPlan
		startFirstInt int
		createUnix    int64
		updateUnix    int64
	)
	err := sc.Scan(
		&p.ID, &p.Name, &p.QuotaBytes, &p.ExpiryDays, &startFirstInt,
		&p.MaxDevices, &p.Protocols, &p.AllowedInbounds, &p.GroupName, &p.Note,
		&p.MaxSpeedMbps, &p.QuotaResetCycle, &p.EgressMode, &createUnix, &updateUnix,
	)
	if err != nil {
		return UserPlan{}, err
	}
	if p.QuotaResetCycle == "" {
		p.QuotaResetCycle = QuotaResetNone
	}
	if p.EgressMode == "" {
		p.EgressMode = EgressModeInherit
	}
	p.StartAfterFirstUse = startFirstInt != 0
	p.CreatedAt = time.Unix(createUnix, 0).UTC()
	p.UpdatedAt = time.Unix(updateUnix, 0).UTC()
	return p, nil
}
