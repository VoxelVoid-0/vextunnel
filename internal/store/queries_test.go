package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestStorePhase4Queries(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "queries.db"))
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	defer st.Close()

	hash, err := HashPassword("pass123")
	if err != nil {
		t.Fatalf("HashPassword(): %v", err)
	}

	alice, err := st.CreateUser(ctx, User{
		Username:     "alice",
		PasswordHash: hash,
		QuotaBytes:   1000,
		MaxDevices:   2,
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}
	bob, err := st.CreateUser(ctx, User{
		Username:     "bob",
		PasswordHash: hash,
		QuotaBytes:   2000,
		Locked:       true,
	})
	if err != nil {
		t.Fatalf("CreateUser(bob): %v", err)
	}

	got, err := st.GetUserBySubToken(ctx, alice.SubToken)
	if err != nil || got.Username != "alice" {
		t.Fatalf("GetUserBySubToken() = %+v, err = %v", got, err)
	}
	if _, err := st.GetUserBySubToken(ctx, "00000000000000000000000000000000"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for unknown token, got %v", err)
	}

	if err := st.UpdateMaxDevices(ctx, "alice", 5); err != nil {
		t.Fatalf("UpdateMaxDevices(): %v", err)
	}
	if err := st.UpdateNote(ctx, "alice", "vip user"); err != nil {
		t.Fatalf("UpdateNote(): %v", err)
	}
	got, err = st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser(): %v", err)
	}
	if got.MaxDevices != 5 || got.Note != "vip user" {
		t.Fatalf("unexpected updated fields: max_devices=%d note=%q", got.MaxDevices, got.Note)
	}

	// Alert flag transitions once per bit.
	set, err := st.MarkAlertFlag(ctx, "alice", AlertFlag80)
	if err != nil || !set {
		t.Fatalf("first MarkAlertFlag(80) = (%v, %v), want (true, nil)", set, err)
	}
	set, err = st.MarkAlertFlag(ctx, "alice", AlertFlag80)
	if err != nil || set {
		t.Fatalf("second MarkAlertFlag(80) = (%v, %v), want (false, nil)", set, err)
	}

	// Usage + ResetUserQuota
	if err := st.AddUsageBatch(ctx, []UsageDelta{
		{Username: "alice", UpBytes: 400, DownBytes: 600},
		{Username: "bob", UpBytes: 100, DownBytes: 200},
	}); err != nil {
		t.Fatalf("AddUsageBatch(): %v", err)
	}
	got, _ = st.GetUser(ctx, "alice")
	if got.Status != StatusExhausted || got.UsedBytes != 1000 {
		t.Fatalf("expected alice exhausted at 1000, got status=%q used=%d", got.Status, got.UsedBytes)
	}

	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats(): %v", err)
	}
	if stats.TotalUsers != 2 || stats.LockedUsers != 1 || stats.ExhaustedUsers != 1 || stats.TotalUsedBytes != 1300 {
		t.Fatalf("unexpected Stats(): %+v", stats)
	}

	dailyAlice, err := st.ListDailyUsage(ctx, "alice", 7)
	if err != nil || len(dailyAlice) != 1 || dailyAlice[0].UpBytes != 400 || dailyAlice[0].DownBytes != 600 {
		t.Fatalf("ListDailyUsage(alice) = %+v, err=%v", dailyAlice, err)
	}
	dailyAll, err := st.ListDailyUsage(ctx, "", 7)
	if err != nil || len(dailyAll) != 1 || dailyAll[0].UpBytes != 500 || dailyAll[0].DownBytes != 800 {
		t.Fatalf("ListDailyUsage(all) = %+v, err=%v", dailyAll, err)
	}

	if err := st.ResetUserQuota(ctx, "alice"); err != nil {
		t.Fatalf("ResetUserQuota(): %v", err)
	}
	got, _ = st.GetUser(ctx, "alice")
	if got.Status != StatusActive || got.UsedBytes != 0 || got.AlertFlags != 0 {
		t.Fatalf("expected alice reset, got %+v", got)
	}

	// Audit logs
	_ = st.RecordAudit(ctx, "test_event_1", "alice", "198.51.100.1", "first")
	_ = st.RecordAudit(ctx, "test_event_2", bob.Username, "198.51.100.2", "second")
	logs, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil || len(logs) != 2 || logs[0].Event != "test_event_2" {
		t.Fatalf("ListAuditLogs(all) = %+v, err=%v", logs, err)
	}
	aliceLogs, err := st.ListAuditLogs(ctx, "alice", 10)
	if err != nil || len(aliceLogs) != 1 || aliceLogs[0].Event != "test_event_1" {
		t.Fatalf("ListAuditLogs(alice) = %+v, err=%v", aliceLogs, err)
	}
}
