package accounting

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestQuotaSchedulerStartupCatchUpAndExpiredOrthogonality(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sched_startup.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	baseNow := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	futureExp := baseNow.Add(30 * 24 * time.Hour)
	pastExp := baseNow.Add(-48 * time.Hour)

	// Create an exhausted weekly user and an already-expired monthly user.
	u1, err := st.CreateUser(ctx, store.User{
		Username:        "due_active",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedUpBytes:     400,
		UsedDownBytes:   600,
		UsedBytes:       1000,
		Status:          store.StatusExhausted,
		AlertFlags:      store.AlertFlag80 | store.AlertFlag100,
		ExpiresAt:       futureExp,
		QuotaResetCycle: store.QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser(due_active): %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Username:        "due_expired",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1000,
		UsedBytes:       1000,
		Status:          store.StatusExpired,
		AlertFlags:      store.AlertFlag100 | store.AlertFlagExpired,
		ExpiresAt:       pastExp,
		QuotaResetCycle: store.QuotaResetMonthly,
	})
	if err != nil {
		t.Fatalf("CreateUser(due_expired): %v", err)
	}

	// Simulate clock past both weekly (u1) and monthly (u2) next_quota_reset_at.
	clockNow := u2.NextQuotaResetAt.Add(2 * time.Hour)
	if clockNow.Before(u1.NextQuotaResetAt.Add(2 * time.Hour)) {
		clockNow = u1.NextQuotaResetAt.Add(2 * time.Hour)
	}
	// Keep due_active unexpired at clockNow by extending its ExpiresAt beyond clockNow.
	keepExp := clockNow.Add(15 * 24 * time.Hour)
	if err := st.UpdateExpiry(ctx, "due_active", keepExp); err != nil {
		t.Fatalf("UpdateExpiry: %v", err)
	}

	mgr := NewManager(Options{
		Store:              st,
		FlushInterval:      time.Hour,
		QuotaResetInterval: time.Hour, // relies on immediate startup catch-up sweep!
		Now:                func() time.Time { return clockNow },
	})

	// Seed cached RAM state for due_active with stale bytes & CutTriggered = true.
	mgr.mu.Lock()
	uState := &UserState{Username: "due_active"}
	uState.QuotaBytes.Store(1000)
	uState.PersistedBytes.Store(1000)
	uState.PendingUp.Store(250)
	uState.PendingDown.Store(250)
	uState.ExpiresAtUnix.Store(keepExp.Unix())
	uState.CutTriggered.Store(true)
	mgr.users["due_active"] = uState
	mgr.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	mgr.Start(runCtx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, err := st.GetUser(ctx, "due_active")
		if err == nil && got.UsedBytes == 0 && got.Status == store.StatusActive {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if err := mgr.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	got1, err := st.GetUser(ctx, "due_active")
	if err != nil {
		t.Fatalf("GetUser(due_active): %v", err)
	}
	if got1.UsedBytes != 0 || got1.Status != store.StatusActive || got1.AlertFlags != 0 || !got1.ExpiresAt.Equal(keepExp) {
		t.Fatalf("due_active post-catchup = %+v", got1)
	}
	if uState.TotalBytes() != 0 || uState.CutTriggered.Load() {
		t.Fatalf("RAM UserState not cleared: total=%d cut=%v", uState.TotalBytes(), uState.CutTriggered.Load())
	}

	got2, err := st.GetUser(ctx, "due_expired")
	if err != nil {
		t.Fatalf("GetUser(due_expired): %v", err)
	}
	if got2.UsedBytes != 0 || got2.Status != store.StatusExpired || got2.AlertFlags != store.AlertFlagExpired || !got2.ExpiresAt.Equal(pastExp) {
		t.Fatalf("due_expired post-catchup = %+v", got2)
	}
}

func TestQuotaSchedulerConcurrentAddFlushResetRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sched_race.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	u, err := st.CreateUser(ctx, store.User{
		Username:        "race_user",
		PasswordHash:    "pbkdf2$x",
		QuotaBytes:      1 << 40, // large quota so session stays active
		MaxDevices:      4,
		QuotaResetCycle: store.QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	origDue := u.NextQuotaResetAt

	var clockMu sync.Mutex
	curTime := origDue.Add(-10 * time.Second)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curTime = ts
		clockMu.Unlock()
	}

	mgr := NewManager(Options{
		Store:               st,
		FlushInterval:       15 * time.Millisecond,
		ExpiryCheckInterval: 50 * time.Millisecond,
		QuotaResetInterval:  20 * time.Millisecond,
		Now:                 clock,
	})

	sess, err := mgr.RegisterSession(u, netip.MustParseAddr("198.51.100.20"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(sess)

	runCtx, cancel := context.WithCancel(ctx)
	mgr.Start(runCtx)

	// Hammer AddBytes and Flush concurrently before, during, and after the reset boundary.
	var stopTraffic atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopTraffic.Load() {
				_ = sess.AddBytes(1024, 2048)
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stopTraffic.Load() {
			_ = mgr.Flush(ctx)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	time.Sleep(40 * time.Millisecond)

	// Advance clock past due timestamp; scheduler will trigger reset under flushMu.
	setClock(origDue.Add(5 * time.Second))

	// Wait until DB next_quota_reset_at advances past origDue.
	deadline := time.Now().Add(3 * time.Second)
	advanced := false
	for time.Now().Before(deadline) {
		got, err := st.GetUser(ctx, "race_user")
		if err == nil && got.NextQuotaResetAt.After(origDue) {
			advanced = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stopTraffic.Store(true)
	wg.Wait()
	cancel()

	if !advanced {
		t.Fatal("timed out waiting for scheduler to advance next_quota_reset_at")
	}

	// Capture post-reset RAM usage and verify final Flush + DB consistency.
	if err := mgr.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	finalUser, err := st.GetUser(ctx, "race_user")
	if err != nil {
		t.Fatalf("GetUser final: %v", err)
	}
	wantNext := origDue.Add(time.Duration(store.WeeklyResetSeconds) * time.Second)
	if !finalUser.NextQuotaResetAt.Equal(wantNext) {
		t.Fatalf("final NextQuotaResetAt = %v, want %v", finalUser.NextQuotaResetAt, wantNext)
	}

	// Verify exactly 1 quota_auto_reset audit log entry.
	logs, err := st.ListAuditLogs(ctx, "race_user", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	resetCount := 0
	for _, entry := range logs {
		if entry.Event == "quota_auto_reset" {
			resetCount++
		}
	}
	if resetCount != 1 {
		t.Fatalf("quota_auto_reset audit count = %d, want 1", resetCount)
	}

	// Now explicitly verify zero stale delta re-credit on an isolated deterministic cycle:
	// Add 100 KB before reset, do NOT flush, advance clock + sweepDueQuotaResets directly,
	// then call Flush -> DB must stay at 0 (pre-reset RAM deltas were atomically zeroed under flushMu).
	setClock(wantNext.Add(-1 * time.Second))
	mgr2 := NewManager(Options{Store: st, Now: clock})
	sess2, err := mgr2.RegisterSession(finalUser, netip.MustParseAddr("198.51.100.21"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession 2: %v", err)
	}
	defer mgr2.UnregisterSession(sess2)
	if err := sess2.AddBytes(50_000, 60_000); err != nil {
		t.Fatalf("AddBytes pre-reset: %v", err)
	}
	setClock(wantNext.Add(1 * time.Second))
	mgr2.sweepDueQuotaResets(ctx)
	if err := mgr2.Flush(ctx); err != nil {
		t.Fatalf("Flush post-reset: %v", err)
	}
	afterReset, err := st.GetUser(ctx, "race_user")
	if err != nil {
		t.Fatalf("GetUser after deterministic reset: %v", err)
	}
	if afterReset.UsedBytes != 0 || afterReset.UsedUpBytes != 0 || afterReset.UsedDownBytes != 0 {
		t.Fatalf("stale pre-reset delta re-credited! used=%d (up=%d down=%d)", afterReset.UsedBytes, afterReset.UsedUpBytes, afterReset.UsedDownBytes)
	}
	if mgr2.PendingBytes("race_user") != 0 || sess2.UpBytes.Load() != 0 || sess2.DownBytes.Load() != 0 {
		t.Fatalf("RAM/session counters not zeroed after reset")
	}
}
