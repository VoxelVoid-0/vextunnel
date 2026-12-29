package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestExpirySweepAndAlertFlagExpiredLifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "expiry_sweep.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	past := now.Add(-2 * time.Hour)
	future := now.Add(48 * time.Hour)

	create := func(u User) {
		t.Helper()
		u.PasswordHash = "pbkdf2$stub"
		if _, err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s): %v", u.Username, err)
		}
	}

	create(User{Username: "exp_offline", ExpiresAt: past, Status: StatusActive, GroupName: "reseller-a", QuotaBytes: 1000})
	create(User{Username: "exp_locked", ExpiresAt: past, Locked: true})
	create(User{Username: "active_user", ExpiresAt: future, Status: StatusActive})
	create(User{Username: "unlimited_user", Status: StatusActive})
	create(User{Username: "exp_no_alert", ExpiresAt: past, Status: StatusActive})

	// 1. ListExpiredSweepCandidates returns only unlocked expired users (respecting limit).
	cands, err := st.ListExpiredSweepCandidates(ctx, now, true, 1)
	if err != nil {
		t.Fatalf("ListExpiredSweepCandidates(limit=1): %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("limit=1 returned %d candidates, want 1", len(cands))
	}
	cands, err = st.ListExpiredSweepCandidates(ctx, now, true, 32)
	if err != nil {
		t.Fatalf("ListExpiredSweepCandidates: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("expected 2 unlocked expired candidates, got %d (%+v)", len(cands), cands)
	}

	// 2. ExpireUserNow with markAlertFlag=true transitions status, writes 1 audit row, sets AlertFlagExpired once.
	u, newlyAlerted, err := st.ExpireUserNow(ctx, "exp_offline", now, true)
	if err != nil {
		t.Fatalf("ExpireUserNow #1: %v", err)
	}
	if !newlyAlerted || u.Status != StatusExpired || (u.AlertFlags&AlertFlagExpired) == 0 {
		t.Fatalf("ExpireUserNow #1 unexpected result: newlyAlerted=%v user=%+v", newlyAlerted, u)
	}
	// Repeat call -> newlyAlerted=false, no second audit row.
	u2, newlyAlerted2, err := st.ExpireUserNow(ctx, "exp_offline", now, true)
	if err != nil {
		t.Fatalf("ExpireUserNow #2: %v", err)
	}
	if newlyAlerted2 || u2.Status != StatusExpired {
		t.Fatalf("ExpireUserNow #2 should be idempotent: newlyAlerted=%v user=%+v", newlyAlerted2, u2)
	}
	logs, err := st.ListAuditLogs(ctx, "exp_offline", 10)
	if err != nil || len(logs) != 1 || logs[0].Event != "user_expired" {
		t.Fatalf("expected exactly 1 user_expired audit log, got %+v (err=%v)", logs, err)
	}

	// 3. ExpireUserNow with markAlertFlag=false flips status & audits WITHOUT burning AlertFlagExpired.
	uNo, alertedNo, err := st.ExpireUserNow(ctx, "exp_no_alert", now, false)
	if err != nil {
		t.Fatalf("ExpireUserNow(markAlertFlag=false): %v", err)
	}
	if alertedNo || uNo.Status != StatusExpired || (uNo.AlertFlags&AlertFlagExpired) != 0 {
		t.Fatalf("markAlertFlag=false must transition status without burning flag: alerted=%v user=%+v", alertedNo, uNo)
	}
	// Steady-state query with includeUnalerted=false sees 0 candidates now.
	candsOff, err := st.ListExpiredSweepCandidates(ctx, now, false, 32)
	if err != nil || len(candsOff) != 0 {
		t.Fatalf("includeUnalerted=false expected 0 candidates, got %d (err=%v)", len(candsOff), err)
	}
	// Query with includeUnalerted=true still finds exp_no_alert, and alerting it writes 0 extra audit rows.
	candsOn, err := st.ListExpiredSweepCandidates(ctx, now, true, 32)
	if err != nil || len(candsOn) != 1 || candsOn[0].Username != "exp_no_alert" {
		t.Fatalf("includeUnalerted=true expected [exp_no_alert], got %+v (err=%v)", candsOn, err)
	}
	uNo2, alertedNo2, err := st.ExpireUserNow(ctx, "exp_no_alert", now, true)
	if err != nil || !alertedNo2 || (uNo2.AlertFlags&AlertFlagExpired) == 0 {
		t.Fatalf("delayed alert transition failed: alerted=%v user=%+v err=%v", alertedNo2, uNo2, err)
	}
	noLogs, err := st.ListAuditLogs(ctx, "exp_no_alert", 10)
	if err != nil || len(noLogs) != 1 {
		t.Fatalf("expected 1 audit row even after delayed alert, got %+v (err=%v)", noLogs, err)
	}

	// 4. ClearAlertFlag clears only the targeted bit.
	if _, err := st.MarkAlertFlag(ctx, "exp_offline", AlertFlag80); err != nil {
		t.Fatalf("MarkAlertFlag(80): %v", err)
	}
	if err := st.ClearAlertFlag(ctx, "exp_offline", AlertFlagExpired); err != nil {
		t.Fatalf("ClearAlertFlag: %v", err)
	}
	got, _ := st.GetUser(ctx, "exp_offline")
	if (got.AlertFlags&AlertFlagExpired) != 0 || (got.AlertFlags&AlertFlag80) == 0 {
		t.Fatalf("ClearAlertFlag corrupted bits: %d", got.AlertFlags)
	}
}

func TestAlertFlagExpiredClearedOnExtensionsAndPreservedOnExpiredQuotaReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "expiry_flags.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	past := now.Add(-3 * time.Hour)
	future := now.Add(72 * time.Hour)

	mkExpiredAlerted := func(name string, quota int64) {
		t.Helper()
		if _, err := st.CreateUser(ctx, User{
			Username:     name,
			PasswordHash: "pbkdf2$stub",
			ExpiresAt:    past,
			QuotaBytes:   quota,
		}); err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
		if _, alerted, err := st.ExpireUserNow(ctx, name, now, true); err != nil || !alerted {
			t.Fatalf("ExpireUserNow(%s): alerted=%v err=%v", name, alerted, err)
		}
	}

	// Path 1: UpdateUserAtomic extending expiry clears AlertFlagExpired.
	mkExpiredAlerted("u_atomic_ext", 0)
	upd, err := st.UpdateUserAtomic(ctx, "u_atomic_ext", UserUpdate{ExpiresAt: &future}, "", "", "")
	if err != nil || (upd.AlertFlags&AlertFlagExpired) != 0 || upd.Status != StatusActive {
		t.Fatalf("UpdateUserAtomic extend did not clear AlertFlagExpired: %+v err=%v", upd, err)
	}

	// Path 1b: UpdateUserAtomic ClearExpiry clears AlertFlagExpired.
	mkExpiredAlerted("u_atomic_clear", 0)
	upd, err = st.UpdateUserAtomic(ctx, "u_atomic_clear", UserUpdate{ClearExpiry: true}, "", "", "")
	if err != nil || (upd.AlertFlags&AlertFlagExpired) != 0 {
		t.Fatalf("UpdateUserAtomic ClearExpiry did not clear AlertFlagExpired: %+v err=%v", upd, err)
	}

	// Path 2: UpdateExpiry extending into future clears AlertFlagExpired; past expiry keeps it.
	mkExpiredAlerted("u_update_exp", 0)
	if err := st.UpdateExpiry(ctx, "u_update_exp", past.Add(-time.Hour)); err != nil {
		t.Fatalf("UpdateExpiry past: %v", err)
	}
	got, _ := st.GetUser(ctx, "u_update_exp")
	if (got.AlertFlags & AlertFlagExpired) == 0 {
		t.Fatalf("UpdateExpiry to past must keep AlertFlagExpired, got %d", got.AlertFlags)
	}
	if err := st.UpdateExpiry(ctx, "u_update_exp", future); err != nil {
		t.Fatalf("UpdateExpiry future: %v", err)
	}
	got, _ = st.GetUser(ctx, "u_update_exp")
	if (got.AlertFlags & AlertFlagExpired) != 0 {
		t.Fatalf("UpdateExpiry future must clear AlertFlagExpired, got %d", got.AlertFlags)
	}

	// Path 3: BulkExtendExpiry clears AlertFlagExpired.
	mkExpiredAlerted("u_bulk_ext", 0)
	if _, err := st.BulkExtendExpiry(ctx, []string{"u_bulk_ext"}, 7, now, "127.0.0.1"); err != nil {
		t.Fatalf("BulkExtendExpiry: %v", err)
	}
	got, _ = st.GetUser(ctx, "u_bulk_ext")
	if (got.AlertFlags & AlertFlagExpired) != 0 {
		t.Fatalf("BulkExtendExpiry must clear AlertFlagExpired, got %d", got.AlertFlags)
	}

	// Path 4: ActivateFirstUseExpiry clears AlertFlagExpired.
	if _, err := st.CreateUser(ctx, User{
		Username:           "u_first_use",
		PasswordHash:       "pbkdf2$stub",
		StartAfterFirstUse: true,
		ExpiryDays:         15,
		AlertFlags:         AlertFlagExpired,
	}); err != nil {
		t.Fatalf("CreateUser(u_first_use): %v", err)
	}
	if _, activated, err := st.ActivateFirstUseExpiry(ctx, "u_first_use", "198.51.100.5", now); err != nil || !activated {
		t.Fatalf("ActivateFirstUseExpiry: activated=%v err=%v", activated, err)
	}
	got, _ = st.GetUser(ctx, "u_first_use")
	if (got.AlertFlags & AlertFlagExpired) != 0 {
		t.Fatalf("ActivateFirstUseExpiry must clear AlertFlagExpired, got %d", got.AlertFlags)
	}

	// Quota reset on still-expired users preserves AlertFlagExpired while clearing quota flags.
	mkExpiredAlerted("u_rst_single", 1000)
	mkExpiredAlerted("u_rst_bulk", 1000)
	_, _ = st.MarkAlertFlag(ctx, "u_rst_single", AlertFlag80|AlertFlag100)
	_, _ = st.MarkAlertFlag(ctx, "u_rst_bulk", AlertFlag90|AlertFlag100)

	if err := st.ResetUserQuota(ctx, "u_rst_single"); err != nil {
		t.Fatalf("ResetUserQuota: %v", err)
	}
	got, _ = st.GetUser(ctx, "u_rst_single")
	if got.AlertFlags != AlertFlagExpired {
		t.Fatalf("ResetUserQuota on still-expired user flags = %d, want %d (AlertFlagExpired only)", got.AlertFlags, AlertFlagExpired)
	}

	if _, err := st.BulkResetTraffic(ctx, []string{"u_rst_bulk"}, now, "127.0.0.1"); err != nil {
		t.Fatalf("BulkResetTraffic: %v", err)
	}
	got, _ = st.GetUser(ctx, "u_rst_bulk")
	if got.AlertFlags != AlertFlagExpired {
		t.Fatalf("BulkResetTraffic on still-expired user flags = %d, want %d (AlertFlagExpired only)", got.AlertFlags, AlertFlagExpired)
	}
}
