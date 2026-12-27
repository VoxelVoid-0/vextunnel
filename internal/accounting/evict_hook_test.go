package accounting

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestKickOldestInvokesOnSessionEvictedPostUnlock(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		gotUser string
		gotOld  string
		gotNew  string
		gotCnt  int
		mgr     *Manager
	)

	mgr = NewManager(Options{
		MultiLoginPolicy: PolicyKickOldest,
		OnSessionEvicted: func(username, oldIP, newIP string, count int) {
			// Calling ActiveSessions() acquires m.mu; proves callback runs strictly AFTER m.mu.Unlock().
			_ = mgr.ActiveSessions()
			mu.Lock()
			gotUser = username
			gotOld = oldIP
			gotNew = newIP
			gotCnt = count
			mu.Unlock()
		},
	})

	u := &store.User{Username: "bob", MaxDevices: 1}
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	if _, err := mgr.RegisterSession(u, netip.MustParseAddr("198.51.100.10"), cancel1, func() {}); err != nil {
		t.Fatalf("RegisterSession #1: %v", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if _, err := mgr.RegisterSession(u, netip.MustParseAddr("198.51.100.20"), cancel2, func() {}); err != nil {
		t.Fatalf("RegisterSession #2: %v", err)
	}
	if ctx1.Err() == nil {
		t.Fatal("expected first session context to be cancelled on eviction")
	}
	if ctx2.Err() != nil {
		t.Fatal("expected second session context to remain active")
	}

	mu.Lock()
	defer mu.Unlock()
	if gotUser != "bob" || gotOld != "198.51.100.10" || gotNew != "198.51.100.20" || gotCnt != 1 {
		t.Fatalf("OnSessionEvicted = (%q, %q, %q, %d), want (bob, 198.51.100.10, 198.51.100.20, 1)", gotUser, gotOld, gotNew, gotCnt)
	}
}
