package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSpeedAndQuotaCycleValidationAndMath(t *testing.T) {
	t.Parallel()

	for _, valid := range []int{0, 1, 50, MaxSpeedMbpsLimit} {
		if err := ValidateMaxSpeedMbps(valid); err != nil {
			t.Errorf("ValidateMaxSpeedMbps(%d) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []int{-1, -100, MaxSpeedMbpsLimit + 1} {
		if err := ValidateMaxSpeedMbps(invalid); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateMaxSpeedMbps(%d) = %v, want ErrInvalidInput", invalid, err)
		}
	}

	cycleCases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", QuotaResetNone, true},
		{"  ", QuotaResetNone, true},
		{"none", QuotaResetNone, true},
		{"NONE", QuotaResetNone, true},
		{"weekly", QuotaResetWeekly, true},
		{" Weekly ", QuotaResetWeekly, true},
		{"monthly", QuotaResetMonthly, true},
		{"MONTHLY", QuotaResetMonthly, true},
		{"daily", "", false},
		{"yearly", "", false},
	}
	for _, tc := range cycleCases {
		got, err := NormalizeQuotaResetCycle(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("NormalizeQuotaResetCycle(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("NormalizeQuotaResetCycle(%q) err = %v, want ErrInvalidInput", tc.in, err)
		}
	}

	if QuotaResetCycleSeconds(QuotaResetNone) != 0 ||
		QuotaResetCycleSeconds(QuotaResetWeekly) != 7*86400 ||
		QuotaResetCycleSeconds(QuotaResetMonthly) != 30*86400 {
		t.Fatal("unexpected QuotaResetCycleSeconds constants")
	}

	// 65-day outage single-reset phase-anchored catch-up math.
	base := time.Date(2026, 1, 1, 6, 30, 0, 0, time.UTC).Unix()
	after65d := base + 65*86400

	newWeekly, weeklyCycles := AdvanceNextQuotaReset(base, QuotaResetWeekly, after65d)
	if weeklyCycles != 10 || newWeekly != base+70*86400 || newWeekly <= after65d {
		t.Fatalf("weekly 65d catch-up = (%d, %d), want (%d, 10)", newWeekly, weeklyCycles, base+70*86400)
	}

	newMonthly, monthlyCycles := AdvanceNextQuotaReset(base, QuotaResetMonthly, after65d)
	if monthlyCycles != 3 || newMonthly != base+90*86400 || newMonthly <= after65d {
		t.Fatalf("monthly 65d catch-up = (%d, %d), want (%d, 3)", newMonthly, monthlyCycles, base+90*86400)
	}

	// Exact boundary (next == now) advances by 1 full cycle.
	atExact, exactCycles := AdvanceNextQuotaReset(base, QuotaResetWeekly, base)
	if exactCycles != 1 || atExact != base+WeeklyResetSeconds {
		t.Fatalf("exact boundary = (%d, %d), want (%d, 1)", atExact, exactCycles, base+WeeklyResetSeconds)
	}

	// Future timestamp does not advance.
	futNext, futCycles := AdvanceNextQuotaReset(base+3600, QuotaResetWeekly, base)
	if futCycles != 0 || futNext != base+3600 {
		t.Fatalf("future = (%d, %d), want (%d, 0)", futNext, futCycles, base+3600)
	}
}

func TestQuotaCycleMutationMatrix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "quota_matrix.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Invalid speed / cycle rejected on CreateUser.
	if _, err := st.CreateUser(ctx, User{Username: "bad1", PasswordHash: "pbkdf2$x", MaxSpeedMbps: -5}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateUser negative speed err = %v", err)
	}
	if _, err := st.CreateUser(ctx, User{Username: "bad2", PasswordHash: "pbkdf2$x", QuotaResetCycle: "biweekly"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateUser bad cycle err = %v", err)
	}

	// 1. CreateUser: cycle=none -> next=0.
	uNone, err := st.CreateUser(ctx, User{Username: "u_none", PasswordHash: "pbkdf2$x", MaxSpeedMbps: 25})
	if err != nil {
		t.Fatalf("CreateUser(u_none): %v", err)
	}
	if uNone.MaxSpeedMbps != 25 || uNone.QuotaResetCycle != QuotaResetNone || !uNone.NextQuotaResetAt.IsZero() {
		t.Fatalf("u_none = %+v", uNone)
	}

	// 2. CreateUser: active weekly -> next = created_at + 7d.
	uWeekly, err := st.CreateUser(ctx, User{
		Username:        "u_weekly",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      10 << 30,
		MaxSpeedMbps:    50,
		QuotaResetCycle: QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser(u_weekly): %v", err)
	}
	wantWeeklyNext := uWeekly.CreatedAt.Add(time.Duration(WeeklyResetSeconds) * time.Second)
	if !uWeekly.NextQuotaResetAt.Equal(wantWeeklyNext) {
		t.Fatalf("u_weekly next = %v, want %v", uWeekly.NextQuotaResetAt, wantWeeklyNext)
	}

	// 3. CreateUser: start_after_first_use + monthly -> disarmed (next=0) until ActivateFirstUseExpiry.
	uFirstUse, err := st.CreateUser(ctx, User{
		Username:           "u_firstuse",
		PasswordHash:       "pbkdf2$x",
		QuotaBytes:         10 << 30,
		StartAfterFirstUse: true,
		ExpiryDays:         90,
		QuotaResetCycle:    QuotaResetMonthly,
	})
	if err != nil {
		t.Fatalf("CreateUser(u_firstuse): %v", err)
	}
	if !uFirstUse.NextQuotaResetAt.IsZero() {
		t.Fatalf("unactivated start_after_first_use next = %v, want zero", uFirstUse.NextQuotaResetAt)
	}

	firstLogin := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	expAt, activated, err := st.ActivateFirstUseExpiry(ctx, "u_firstuse", "198.51.100.10", firstLogin)
	if err != nil || !activated || !expAt.Equal(firstLogin.Add(90*24*time.Hour)) {
		t.Fatalf("ActivateFirstUseExpiry first = (%v, %v, %v)", expAt, activated, err)
	}
	uFirstUse, err = st.GetUser(ctx, "u_firstuse")
	if err != nil {
		t.Fatalf("GetUser(u_firstuse): %v", err)
	}
	wantFirstReset := firstLogin.Add(time.Duration(MonthlyResetSeconds) * time.Second)
	if !uFirstUse.NextQuotaResetAt.Equal(wantFirstReset) {
		t.Fatalf("activated u_firstuse next = %v, want %v", uFirstUse.NextQuotaResetAt, wantFirstReset)
	}

	// Second login must NOT push back next_quota_reset_at.
	_, activated2, err := st.ActivateFirstUseExpiry(ctx, "u_firstuse", "198.51.100.11", firstLogin.Add(48*time.Hour))
	if err != nil || activated2 {
		t.Fatalf("second ActivateFirstUseExpiry = (%v, %v)", activated2, err)
	}
	uFirstUse2, _ := st.GetUser(ctx, "u_firstuse")
	if !uFirstUse2.NextQuotaResetAt.Equal(wantFirstReset) {
		t.Fatalf("second login altered next_quota_reset_at to %v, want %v", uFirstUse2.NextQuotaResetAt, wantFirstReset)
	}

	// 4. UpdateUserAtomic matrix:
	// Pin a custom anchored next_quota_reset_at to confirm unrelated edits preserve it strictly.
	anchored := time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC)
	if _, err := st.writeDB.ExecContext(ctx, `UPDATE users SET next_quota_reset_at = ? WHERE username = 'u_weekly'`, anchored.Unix()); err != nil {
		t.Fatalf("pin anchored next_quota_reset_at: %v", err)
	}
	newNote := "vip customer"
	newSpeed := 100
	upd, err := st.UpdateUserAtomic(ctx, "u_weekly", UserUpdate{Note: &newNote, MaxSpeedMbps: &newSpeed}, "", "", "")
	if err != nil {
		t.Fatalf("UpdateUserAtomic unrelated edit: %v", err)
	}
	if upd.MaxSpeedMbps != 100 || !upd.NextQuotaResetAt.Equal(anchored) {
		t.Fatalf("unrelated edit changed cadence: speed=%d next=%v want 100/%v", upd.MaxSpeedMbps, upd.NextQuotaResetAt, anchored)
	}

	// weekly -> monthly re-arms to now + 30d.
	monthly := QuotaResetMonthly
	upd, err = st.UpdateUserAtomic(ctx, "u_weekly", UserUpdate{QuotaResetCycle: &monthly}, "", "", "")
	if err != nil {
		t.Fatalf("UpdateUserAtomic weekly->monthly: %v", err)
	}
	if upd.QuotaResetCycle != QuotaResetMonthly || !upd.NextQuotaResetAt.Equal(upd.UpdatedAt.Add(time.Duration(MonthlyResetSeconds)*time.Second)) {
		t.Fatalf("weekly->monthly = cycle:%q next:%v updated:%v", upd.QuotaResetCycle, upd.NextQuotaResetAt, upd.UpdatedAt)
	}

	// monthly -> none clears next_quota_reset_at.
	none := QuotaResetNone
	upd, err = st.UpdateUserAtomic(ctx, "u_weekly", UserUpdate{QuotaResetCycle: &none}, "", "", "")
	if err != nil {
		t.Fatalf("UpdateUserAtomic monthly->none: %v", err)
	}
	if upd.QuotaResetCycle != QuotaResetNone || !upd.NextQuotaResetAt.IsZero() {
		t.Fatalf("monthly->none = cycle:%q next:%v, want none/zero", upd.QuotaResetCycle, upd.NextQuotaResetAt)
	}

	// none -> weekly arms from now.
	weekly := QuotaResetWeekly
	upd, err = st.UpdateUserAtomic(ctx, "u_none", UserUpdate{QuotaResetCycle: &weekly}, "", "", "")
	if err != nil {
		t.Fatalf("UpdateUserAtomic none->weekly: %v", err)
	}
	if upd.QuotaResetCycle != QuotaResetWeekly || !upd.NextQuotaResetAt.Equal(upd.UpdatedAt.Add(time.Duration(WeeklyResetSeconds)*time.Second)) {
		t.Fatalf("none->weekly = cycle:%q next:%v", upd.QuotaResetCycle, upd.NextQuotaResetAt)
	}

	// Re-enabling start_after_first_use + ClearExpiry disarms next_quota_reset_at; turning it off re-arms it.
	trueVal, falseVal, days30 := true, false, 30
	upd, err = st.UpdateUserAtomic(ctx, "u_none", UserUpdate{StartAfterFirstUse: &trueVal, ExpiryDays: &days30, ClearExpiry: true}, "", "", "")
	if err != nil || !upd.NextQuotaResetAt.IsZero() {
		t.Fatalf("re-arming start_after_first_use should disarm next_quota_reset_at: upd=%+v err=%v", upd, err)
	}
	upd, err = st.UpdateUserAtomic(ctx, "u_none", UserUpdate{StartAfterFirstUse: &falseVal}, "", "", "")
	if err != nil || upd.NextQuotaResetAt.IsZero() {
		t.Fatalf("disabling start_after_first_use should arm next_quota_reset_at: upd=%+v err=%v", upd, err)
	}

	// 5. Manual ResetUserQuota & BulkResetTraffic preserve quota_reset_cycle and next_quota_reset_at.
	savedNext := upd.NextQuotaResetAt
	if err := st.AddUsageBytes(ctx, "u_none", 500, 600); err != nil {
		t.Fatalf("AddUsageBytes: %v", err)
	}
	if err := st.ResetUserQuota(ctx, "u_none"); err != nil {
		t.Fatalf("ResetUserQuota: %v", err)
	}
	afterManual, _ := st.GetUser(ctx, "u_none")
	if afterManual.UsedBytes != 0 || afterManual.QuotaResetCycle != QuotaResetWeekly || !afterManual.NextQuotaResetAt.Equal(savedNext) {
		t.Fatalf("manual ResetUserQuota mutated cadence: %+v", afterManual)
	}
	if err := st.AddUsageBytes(ctx, "u_none", 100, 200); err != nil {
		t.Fatalf("AddUsageBytes 2: %v", err)
	}
	if _, err := st.BulkResetTraffic(ctx, []string{"u_none"}, time.Now().UTC(), "127.0.0.1"); err != nil {
		t.Fatalf("BulkResetTraffic: %v", err)
	}
	afterBulk, _ := st.GetUser(ctx, "u_none")
	if afterBulk.UsedBytes != 0 || afterBulk.QuotaResetCycle != QuotaResetWeekly || !afterBulk.NextQuotaResetAt.Equal(savedNext) {
		t.Fatalf("BulkResetTraffic mutated cadence: %+v", afterBulk)
	}
}

func TestApplyDueQuotaResetsOrthogonalityAndOutageCatchUp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "due_resets.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	baseDue := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := baseDue.Add(65 * 24 * time.Hour) // 65-day outage!
	futureExp := now.Add(30 * 24 * time.Hour)
	pastExp := now.Add(-10 * 24 * time.Hour)

	// 1. Exhausted, unlocked, unexpired weekly user -> restored to active, alerts cleared, expires_at untouched, 10 cycles jumped.
	_, err = st.CreateUser(ctx, User{
		Username:        "exhausted_ok",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedUpBytes:     400,
		UsedDownBytes:   600,
		UsedBytes:       1000,
		Status:          StatusExhausted,
		AlertFlags:      AlertFlag80 | AlertFlag90 | AlertFlag100,
		ExpiresAt:       futureExp,
		QuotaResetCycle: QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser(exhausted_ok): %v", err)
	}

	// 2. Expired monthly user with AlertFlagExpired + quota alerts -> bytes zeroed, AlertFlagExpired preserved, status stays expired, expires_at untouched.
	_, err = st.CreateUser(ctx, User{
		Username:        "expired_user",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedUpBytes:     500,
		UsedDownBytes:   500,
		UsedBytes:       1000,
		Status:          StatusExpired,
		AlertFlags:      AlertFlag80 | AlertFlag90 | AlertFlag100 | AlertFlagExpired,
		ExpiresAt:       pastExp,
		QuotaResetCycle: QuotaResetMonthly,
	})
	if err != nil {
		t.Fatalf("CreateUser(expired_user): %v", err)
	}

	// 3. Locked weekly user -> bytes zeroed, status stays locked.
	_, err = st.CreateUser(ctx, User{
		Username:        "locked_user",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedUpBytes:     300,
		UsedDownBytes:   700,
		UsedBytes:       1000,
		Locked:          true,
		Status:          StatusLocked,
		AlertFlags:      AlertFlag80 | AlertFlag100,
		ExpiresAt:       futureExp,
		QuotaResetCycle: QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser(locked_user): %v", err)
	}

	// 4. Not-yet-due user -> must NOT be selected or modified.
	_, err = st.CreateUser(ctx, User{
		Username:        "future_user",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedBytes:       500,
		QuotaResetCycle: QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser(future_user): %v", err)
	}

	// Pin due timestamps directly in SQLite.
	if _, err := st.writeDB.ExecContext(ctx,
		`UPDATE users SET next_quota_reset_at = ? WHERE username IN ('exhausted_ok', 'expired_user', 'locked_user')`,
		baseDue.Unix(),
	); err != nil {
		t.Fatalf("pin due timestamps: %v", err)
	}
	if _, err := st.writeDB.ExecContext(ctx,
		`UPDATE users SET next_quota_reset_at = ? WHERE username = 'future_user'`,
		now.Add(24*time.Hour).Unix(),
	); err != nil {
		t.Fatalf("pin future timestamp: %v", err)
	}

	candidates, err := st.ListDueQuotaResetCandidates(ctx, now, 100)
	if err != nil {
		t.Fatalf("ListDueQuotaResetCandidates: %v", err)
	}
	if len(candidates) != 3 {
		t.Fatalf("candidates = %v, want 3 due users", candidates)
	}

	// Pass future_user in usernames as well to verify tx-level re-check ignores non-due rows.
	outcomes, err := st.ApplyDueQuotaResets(ctx, append(candidates, "future_user", "nonexistent"), now)
	if err != nil {
		t.Fatalf("ApplyDueQuotaResets: %v", err)
	}
	if len(outcomes) != 3 {
		t.Fatalf("outcomes len = %d, want 3: %+v", len(outcomes), outcomes)
	}

	// Verify exhausted_ok.
	u1, _ := st.GetUser(ctx, "exhausted_ok")
	if u1.UsedBytes != 0 || u1.UsedUpBytes != 0 || u1.UsedDownBytes != 0 {
		t.Fatalf("exhausted_ok bytes not zeroed: %+v", u1)
	}
	if u1.Status != StatusActive || u1.AlertFlags != 0 {
		t.Fatalf("exhausted_ok status=%q flags=%d, want active/0", u1.Status, u1.AlertFlags)
	}
	if !u1.ExpiresAt.Equal(futureExp) {
		t.Fatalf("exhausted_ok expires_at mutated: %v != %v", u1.ExpiresAt, futureExp)
	}
	wantWeeklyNext := baseDue.Add(70 * 24 * time.Hour)
	if !u1.NextQuotaResetAt.Equal(wantWeeklyNext) {
		t.Fatalf("exhausted_ok next = %v, want %v", u1.NextQuotaResetAt, wantWeeklyNext)
	}

	// Verify expired_user orthogonality.
	u2, _ := st.GetUser(ctx, "expired_user")
	if u2.UsedBytes != 0 || u2.Status != StatusExpired || u2.AlertFlags != AlertFlagExpired {
		t.Fatalf("expired_user = used:%d status:%q flags:%d, want 0/expired/AlertFlagExpired(%d)", u2.UsedBytes, u2.Status, u2.AlertFlags, AlertFlagExpired)
	}
	if !u2.ExpiresAt.Equal(pastExp) {
		t.Fatalf("expired_user expires_at mutated: %v != %v", u2.ExpiresAt, pastExp)
	}
	wantMonthlyNext := baseDue.Add(90 * 24 * time.Hour)
	if !u2.NextQuotaResetAt.Equal(wantMonthlyNext) {
		t.Fatalf("expired_user next = %v, want %v", u2.NextQuotaResetAt, wantMonthlyNext)
	}

	// Verify locked_user stays locked.
	u3, _ := st.GetUser(ctx, "locked_user")
	if u3.UsedBytes != 0 || !u3.Locked || u3.Status != StatusLocked || u3.AlertFlags != 0 {
		t.Fatalf("locked_user = %+v", u3)
	}

	// Verify future_user untouched.
	u4, _ := st.GetUser(ctx, "future_user")
	if u4.UsedBytes != 500 {
		t.Fatalf("future_user bytes = %d, want 500", u4.UsedBytes)
	}

	// Verify exactly 3 quota_auto_reset audit rows (1 per user even after 65-day outage).
	logs, err := st.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	resetAudits := 0
	for _, entry := range logs {
		if entry.Event == "quota_auto_reset" {
			resetAudits++
			if !strings.Contains(entry.Detail, "prev_used=1000") || !strings.Contains(entry.Detail, "next_reset=") {
				t.Errorf("unexpected quota_auto_reset audit detail: %q", entry.Detail)
			}
		}
	}
	if resetAudits != 3 {
		t.Fatalf("quota_auto_reset audit count = %d, want 3", resetAudits)
	}

	// Re-running immediately must find 0 candidates (idempotent).
	candidates2, err := st.ListDueQuotaResetCandidates(ctx, now, 100)
	if err != nil || len(candidates2) != 0 {
		t.Fatalf("second sweep candidates = %v err=%v, want empty", candidates2, err)
	}
}
