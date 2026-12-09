package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUpdateUserAtomicAndAudit(t *testing.T) {
	t.Parallel()

	st, _ := openTestStore(t)
	ctx := context.Background()

	hash1, err := HashPassword("init-secret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateUser(ctx, User{
		Username:     "atomic",
		PasswordHash: hash1,
		MaxDevices:   1,
		QuotaBytes:   1000,
		Note:         "old",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	hash2, _ := HashPassword("updated-secret")
	newMax := 4
	newQuota := int64(8192)
	newNote := "vip-tier"
	exp := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)

	updated, err := st.UpdateUserAtomic(ctx, "atomic", UserUpdate{
		PasswordHash: &hash2,
		MaxDevices:   &newMax,
		QuotaBytes:   &newQuota,
		ExpiresAt:    &exp,
		Note:         &newNote,
	}, "admin_user_update", "127.0.0.1", "password,quota=8192,max_devices=4")
	if err != nil {
		t.Fatalf("UpdateUserAtomic: %v", err)
	}
	if updated.MaxDevices != 4 || updated.QuotaBytes != 8192 || updated.Note != "vip-tier" || !updated.ExpiresAt.Equal(exp) {
		t.Fatalf("unexpected updated user: %+v", updated)
	}
	if !VerifyPassword(updated.PasswordHash, []byte("updated-secret")) {
		t.Fatal("updated password hash did not verify")
	}

	logs, err := st.ListAuditLogs(ctx, "atomic", 10)
	if err != nil || len(logs) != 1 || logs[0].Event != "admin_user_update" || logs[0].Detail != "password,quota=8192,max_devices=4" {
		t.Fatalf("unexpected audit logs: %+v, err=%v", logs, err)
	}

	// Non-existent user fails atomically without writing any audit log.
	if _, err := st.UpdateUserAtomic(ctx, "ghost", UserUpdate{Note: &newNote}, "admin_user_update", "", "note"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("UpdateUserAtomic(ghost) err = %v, want ErrUserNotFound", err)
	}
	ghostLogs, err := st.ListAuditLogs(ctx, "ghost", 10)
	if err != nil || len(ghostLogs) != 0 {
		t.Fatalf("expected zero audit logs on failed update, got %+v, err=%v", ghostLogs, err)
	}
}

func TestUnlockRecomputesEffectiveStatus(t *testing.T) {
	t.Parallel()

	st, _ := openTestStore(t)
	ctx := context.Background()
	hash, _ := HashPassword("unlock-secret")
	past := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	future := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)

	// 1. Expired locked user unlocks as StatusExpired.
	if _, err := st.CreateUser(ctx, User{
		Username:     "expuser",
		PasswordHash: hash,
		ExpiresAt:    past,
		Locked:       true,
	}); err != nil {
		t.Fatalf("CreateUser(expuser): %v", err)
	}
	if err := st.SetLocked(ctx, "expuser", false); err != nil {
		t.Fatalf("SetLocked(expuser, false): %v", err)
	}
	got, _ := st.GetUser(ctx, "expuser")
	if got.IsLocked() || got.Status != StatusExpired {
		t.Fatalf("expuser after SetLocked(false) = locked:%v status:%q, want expired", got.IsLocked(), got.Status)
	}

	// Re-lock and unlock via UpdateUserAtomic also yields StatusExpired.
	_ = st.SetLocked(ctx, "expuser", true)
	unlocked := false
	upd, err := st.UpdateUserAtomic(ctx, "expuser", UserUpdate{Locked: &unlocked}, "admin_user_update", "", "locked=false")
	if err != nil {
		t.Fatalf("UpdateUserAtomic(expuser unlock): %v", err)
	}
	if upd.Status != StatusExpired {
		t.Fatalf("expuser after UpdateUserAtomic unlock status = %q, want expired", upd.Status)
	}

	// 2. Exhausted locked user unlocks as StatusExhausted.
	if _, err := st.CreateUser(ctx, User{
		Username:     "exhuser",
		PasswordHash: hash,
		QuotaBytes:   500,
		ExpiresAt:    future,
		Locked:       true,
	}); err != nil {
		t.Fatalf("CreateUser(exhuser): %v", err)
	}
	if err := st.AddUsageBytes(ctx, "exhuser", 200, 300); err != nil {
		t.Fatalf("AddUsageBytes(exhuser): %v", err)
	}
	if err := st.SetLocked(ctx, "exhuser", false); err != nil {
		t.Fatalf("SetLocked(exhuser, false): %v", err)
	}
	got, _ = st.GetUser(ctx, "exhuser")
	if got.IsLocked() || got.Status != StatusExhausted {
		t.Fatalf("exhuser after unlock = locked:%v status:%q, want exhausted", got.IsLocked(), got.Status)
	}

	// 3. Expired + Exhausted locked user unlocks as StatusExpired; ResetUserQuota keeps StatusExpired.
	if _, err := st.CreateUser(ctx, User{
		Username:     "bothuser",
		PasswordHash: hash,
		QuotaBytes:   100,
		ExpiresAt:    past,
		Locked:       true,
	}); err != nil {
		t.Fatalf("CreateUser(bothuser): %v", err)
	}
	_ = st.AddUsageBytes(ctx, "bothuser", 100, 0)
	if err := st.SetLocked(ctx, "bothuser", false); err != nil {
		t.Fatalf("SetLocked(bothuser, false): %v", err)
	}
	got, _ = st.GetUser(ctx, "bothuser")
	if got.Status != StatusExpired {
		t.Fatalf("bothuser status = %q, want expired", got.Status)
	}

	// 4. Healthy locked user unlocks as StatusActive.
	if _, err := st.CreateUser(ctx, User{
		Username:     "okuser",
		PasswordHash: hash,
		QuotaBytes:   1000,
		ExpiresAt:    future,
		Locked:       true,
	}); err != nil {
		t.Fatalf("CreateUser(okuser): %v", err)
	}
	if err := st.SetLocked(ctx, "okuser", false); err != nil {
		t.Fatalf("SetLocked(okuser, false): %v", err)
	}
	got, _ = st.GetUser(ctx, "okuser")
	if got.IsLocked() || got.Status != StatusActive {
		t.Fatalf("okuser after unlock = locked:%v status:%q, want active", got.IsLocked(), got.Status)
	}
}
