package accounting

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestLiveUserEgressModeWithoutSessionKick(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(Options{
		Now: func() time.Time { return now },
	})

	var kicked bool
	user := &store.User{
		Username:   "alice",
		MaxDevices: 2,
		EgressMode: store.EgressModeDirect,
		UpdatedAt:  now,
	}
	sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.10"), nil, func() {
		kicked = true
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	if got := sess.EgressMode(); got != store.EgressModeDirect {
		t.Fatalf("initial Session.EgressMode() = %q, want direct", got)
	}
	if got := mgr.UserEgressMode("alice"); got != store.EgressModeDirect {
		t.Fatalf("initial Manager.UserEgressMode() = %q, want direct", got)
	}

	// Live update via SetUserEgressMode must take effect immediately with zero session kick.
	now = now.Add(2 * time.Second)
	mgr.SetUserEgressMode("alice", store.EgressModeWARP)
	if kicked {
		t.Fatal("SetUserEgressMode must not disconnect active session")
	}
	if mgr.ActiveSessionCount("alice") != 1 {
		t.Fatalf("ActiveSessionCount = %d, want 1", mgr.ActiveSessionCount("alice"))
	}
	if got := sess.EgressMode(); got != store.EgressModeWARP {
		t.Fatalf("after SetUserEgressMode(warp): Session.EgressMode() = %q, want warp", got)
	}

	// Stale snapshot (older UpdatedAt) must NOT overwrite newer live egress_mode.
	staleUser := *user
	staleUser.EgressMode = store.EgressModeInherit
	staleUser.UpdatedAt = now.Add(-5 * time.Second)
	mgr.SyncUser(&staleUser)
	if got := sess.EgressMode(); got != store.EgressModeWARP {
		t.Fatalf("stale SyncUser overwrote live egress_mode: got %q, want warp", got)
	}

	// Newer SyncUser updates live egress_mode cleanly.
	freshUser := *user
	freshUser.EgressMode = store.EgressModeAIStreaming
	freshUser.UpdatedAt = now.Add(5 * time.Second)
	mgr.SyncUser(&freshUser)
	if got := sess.EgressMode(); got != store.EgressModeAIStreaming {
		t.Fatalf("fresh SyncUser Session.EgressMode() = %q, want ai_streaming", got)
	}

	// Concurrent -race stress between SetUserEgressMode and Session.EgressMode.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		modes := []string{store.EgressModeInherit, store.EgressModeDirect, store.EgressModeWARP, store.EgressModeAIStreaming}
		for i := range 200 {
			mgr.SetUserEgressMode("alice", modes[i%len(modes)])
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			m := sess.EgressMode()
			switch m {
			case store.EgressModeInherit, store.EgressModeDirect, store.EgressModeWARP, store.EgressModeAIStreaming:
			default:
				t.Errorf("unexpected egress mode %q", m)
			}
		}
	}()
	wg.Wait()

	// Nil safety checks.
	var nilSess *Session
	if got := nilSess.EgressMode(); got != store.EgressModeInherit {
		t.Fatalf("nil Session.EgressMode() = %q, want inherit", got)
	}
	if got := mgr.UserEgressMode("unknown"); got != store.EgressModeInherit {
		t.Fatalf("unknown UserEgressMode() = %q, want inherit", got)
	}
}
