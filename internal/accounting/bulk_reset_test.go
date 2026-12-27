package accounting

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestResetUsersQuotaBatchRaceWithConcurrentFlusher(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "bulk-reset-race.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	usernames := []string{"alice", "bob", "carol"}
	users := make([]*store.User, 0, len(usernames))
	for _, name := range usernames {
		u, err := st.CreateUser(ctx, store.User{
			Username:     name,
			PasswordHash: "pbkdf2$dummy",
			MaxDevices:   4,
			QuotaBytes:   1 << 30,
		})
		if err != nil {
			t.Fatalf("CreateUser %s: %v", name, err)
		}
		users = append(users, u)
	}

	mgr := NewManager(Options{
		Store:               st,
		FlushInterval:       5 * time.Millisecond,
		ExpiryCheckInterval: 50 * time.Millisecond,
	})
	mgr.Start(ctx)
	defer func() {
		_ = mgr.Shutdown(context.Background())
	}()

	sessions := make([]*Session, 0, len(users))
	for _, u := range users {
		s, err := mgr.RegisterSession(u, netip.MustParseAddr("198.51.100.10"), func() {}, func() {})
		if err != nil {
			t.Fatalf("RegisterSession %s: %v", u.Username, err)
		}
		sessions = append(sessions, s)
	}

	// Phase 1: Stress concurrent traffic recording, periodic flushing, and batch resets under -race.
	stopTraffic := make(chan struct{})
	var wg sync.WaitGroup
	for _, s := range sessions {
		sess := s
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopTraffic:
					return
				default:
					_ = sess.AddBytes(512, 1024)
					time.Sleep(time.Millisecond)
				}
			}
		}()
	}

	for i := 0; i < 6; i++ {
		if err := mgr.ResetUsersQuotaBatch(ctx, usernames, func(c context.Context) error {
			_, txErr := st.BulkResetTraffic(c, usernames, time.Now().UTC(), "127.0.0.1")
			return txErr
		}); err != nil {
			t.Fatalf("ResetUsersQuotaBatch iteration %d: %v", i, err)
		}
		time.Sleep(4 * time.Millisecond)
	}

	// Phase 2: Stop new traffic, accumulate unflushed pending bytes, then run one final
	// ResetUsersQuotaBatch while the 5ms background flusher is still active. Neither SQLite
	// nor RAM/session counters may be re-credited with pre-reset bytes.
	close(stopTraffic)
	wg.Wait()

	for _, s := range sessions {
		_ = s.AddBytes(4096, 8192)
	}

	if err := mgr.ResetUsersQuotaBatch(ctx, usernames, func(c context.Context) error {
		_, txErr := st.BulkResetTraffic(c, usernames, time.Now().UTC(), "127.0.0.1")
		return txErr
	}); err != nil {
		t.Fatalf("final ResetUsersQuotaBatch: %v", err)
	}

	// Let several periodic flush ticks fire after the reset.
	time.Sleep(30 * time.Millisecond)

	for i, name := range usernames {
		u, err := st.GetUser(ctx, name)
		if err != nil {
			t.Fatalf("GetUser %s: %v", name, err)
		}
		if u.UsedBytes != 0 || u.UsedUpBytes != 0 || u.UsedDownBytes != 0 {
			t.Fatalf("DB usage for %s re-credited after reset: used=%d up=%d down=%d",
				name, u.UsedBytes, u.UsedUpBytes, u.UsedDownBytes)
		}
		if pend := mgr.PendingBytes(name); pend != 0 {
			t.Fatalf("RAM pending bytes for %s = %d, want 0", name, pend)
		}
		if sessions[i].UpBytes.Load() != 0 || sessions[i].DownBytes.Load() != 0 {
			t.Fatalf("session bytes for %s not zeroed: up=%d down=%d",
				name, sessions[i].UpBytes.Load(), sessions[i].DownBytes.Load())
		}
	}
}
