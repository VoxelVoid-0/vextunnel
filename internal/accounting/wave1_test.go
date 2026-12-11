package accounting

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestPersistedBytesMonotonicUnderConcurrentFlushAndSync(t *testing.T) {
	t.Parallel()

	bStore := &blockingUsageStore{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	mgr := NewManager(Options{Store: bStore, MultiLoginPolicy: PolicyKickOldest})
	user := &store.User{
		Username:   "alice",
		Status:     store.StatusActive,
		MaxDevices: 2,
		QuotaBytes: 10000,
		UsedBytes:  100,
	}

	s1, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.1"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession s1: %v", err)
	}
	_ = s1.AddBytes(200, 300) // total pending = 500

	flushDone := make(chan error, 1)
	go func() {
		flushDone <- mgr.Flush(context.Background())
	}()

	select {
	case <-bStore.entered:
	case <-time.After(2 * time.Second):
		close(bStore.release)
		t.Fatal("Flush did not enter AddUsageBatch")
	}

	// SyncUser with stale UsedBytes=100 while Flush is blocked on flushMu;
	// release Flush so PersistedBytes advances to 600 before SyncUser runs.
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		mgr.SyncUser(&store.User{
			Username:   "alice",
			Status:     store.StatusActive,
			MaxDevices: 2,
			QuotaBytes: 10000,
			UsedBytes:  100,
		})
	}()

	// RegisterSession with stale UsedBytes=100 concurrently while Flush completes.
	close(bStore.release)
	if err := <-flushDone; err != nil {
		t.Fatalf("Flush: %v", err)
	}
	<-syncDone

	s2, err := mgr.RegisterSession(&store.User{
		Username:   "alice",
		Status:     store.StatusActive,
		MaxDevices: 2,
		QuotaBytes: 10000,
		UsedBytes:  100,
	}, netip.MustParseAddr("198.51.100.2"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession s2: %v", err)
	}

	mgr.mu.Lock()
	persisted := mgr.users["alice"].PersistedBytes.Load()
	mgr.mu.Unlock()
	if persisted != 600 {
		t.Fatalf("PersistedBytes regressed or mismatched: got %d, want 600", persisted)
	}

	// Higher DB snapshot advances PersistedBytes monotonically.
	mgr.SyncUser(&store.User{
		Username:   "alice",
		Status:     store.StatusActive,
		MaxDevices: 2,
		QuotaBytes: 10000,
		UsedBytes:  900,
	})
	mgr.mu.Lock()
	persisted = mgr.users["alice"].PersistedBytes.Load()
	mgr.mu.Unlock()
	if persisted != 900 {
		t.Fatalf("PersistedBytes did not advance to 900: got %d", persisted)
	}

	// ResetUserQuota must still zero PersistedBytes.
	if err := mgr.ResetUserQuota(context.Background(), "alice", nil); err != nil {
		t.Fatalf("ResetUserQuota: %v", err)
	}
	mgr.mu.Lock()
	persisted = mgr.users["alice"].PersistedBytes.Load()
	mgr.mu.Unlock()
	if persisted != 0 {
		t.Fatalf("PersistedBytes after ResetUserQuota = %d, want 0", persisted)
	}

	mgr.UnregisterSession(s1)
	mgr.UnregisterSession(s2)
}

func TestKickUserFlushesUsageImmediately(t *testing.T) {
	t.Parallel()

	memStore := newMemoryUsageStore()
	mgr := NewManager(Options{Store: memStore})
	user := &store.User{Username: "kicked", Status: store.StatusActive, MaxDevices: 1}

	s, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.3"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	_ = s.AddBytes(120, 340)

	if kicked := mgr.KickUser("kicked"); kicked != 1 {
		t.Fatalf("KickUser = %d, want 1", kicked)
	}
	up, down := memStore.totalFor("kicked")
	if up != 120 || down != 340 {
		t.Fatalf("store totals immediately after KickUser = (%d, %d), want (120, 340)", up, down)
	}
}

type batchCountingStore struct {
	memoryUsageStore
	batchCalls atomic.Int32
	lastBatch  atomic.Int32
}

func (s *batchCountingStore) AddUsageBatch(ctx context.Context, deltas []store.UsageDelta) error {
	s.batchCalls.Add(1)
	s.lastBatch.Store(int32(len(deltas)))
	return s.memoryUsageStore.AddUsageBatch(ctx, deltas)
}

func TestShutdownBatchesUnregisterFlushes(t *testing.T) {
	t.Parallel()

	bs := &batchCountingStore{
		memoryUsageStore: memoryUsageStore{totals: make(map[string]store.UsageDelta)},
	}
	mgr := NewManager(Options{Store: bs, FlushInterval: time.Hour})

	s1, err := mgr.RegisterSession(&store.User{Username: "u1", Status: store.StatusActive, MaxDevices: 1}, netip.MustParseAddr("198.51.100.11"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession u1: %v", err)
	}
	s2, err := mgr.RegisterSession(&store.User{Username: "u2", Status: store.StatusActive, MaxDevices: 1}, netip.MustParseAddr("198.51.100.12"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession u2: %v", err)
	}
	_ = s1.AddBytes(10, 20)
	_ = s2.AddBytes(30, 40)

	// BeginShutdown causes UnregisterSession to skip per-session AddUsageBatch calls.
	mgr.BeginShutdown()
	mgr.UnregisterSession(s1)
	mgr.UnregisterSession(s2)
	if got := bs.batchCalls.Load(); got != 0 {
		t.Fatalf("AddUsageBatch calls during BeginShutdown UnregisterSession = %d, want 0", got)
	}

	if err := mgr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := bs.batchCalls.Load(); got != 1 {
		t.Fatalf("AddUsageBatch calls on Shutdown = %d, want 1", got)
	}
	if got := bs.lastBatch.Load(); got != 2 {
		t.Fatalf("Shutdown batch delta count = %d, want 2", got)
	}
	if up, down := bs.totalFor("u1"); up != 10 || down != 20 {
		t.Fatalf("u1 usage = (%d, %d), want (10, 20)", up, down)
	}
	if up, down := bs.totalFor("u2"); up != 30 || down != 40 {
		t.Fatalf("u2 usage = (%d, %d), want (30, 40)", up, down)
	}
}
