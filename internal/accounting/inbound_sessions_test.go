package accounting

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type spyUsageStore struct {
	mu      sync.Mutex
	flushes int
	deltas  []store.UsageDelta
}

func (s *spyUsageStore) AddUsageBatch(_ context.Context, deltas []store.UsageDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushes++
	s.deltas = append(s.deltas, deltas...)
	return nil
}

func (s *spyUsageStore) stats() (int, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	for _, d := range s.deltas {
		total += d.UpBytes + d.DownBytes
	}
	return s.flushes, total
}

func TestKickDisallowedInboundsSelectiveRevocationAndFlush(t *testing.T) {
	t.Parallel()

	spy := &spyUsageStore{}
	mgr := NewManager(ManagerConfig{
		Store:             spy,
		MultiLoginPolicy:  PolicyStrictReject,
		MaxStreamsPerUser: 64,
	})

	alice := &store.User{
		Username:   "alice",
		Status:     store.StatusActive,
		MaxDevices: 4,
		Protocols:  "ssh,vless_tcp,vless_ws",
	}

	var c1, c2, c3, c4 atomic.Bool
	if _, err := mgr.RegisterSessionWithInbound(alice, netip.MustParseAddr("198.51.100.1"), "wss-443", nil, func() { c1.Store(true) }); err != nil {
		t.Fatalf("reg s1: %v", err)
	}
	if _, err := mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.1", ProtoVLESSWS, "wss-443", nil, func() { c2.Store(true) }); err != nil {
		t.Fatalf("reg s2: %v", err)
	}
	s3, err := mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.2", ProtoVLESSWS, "game-8443", nil, func() { c3.Store(true) })
	if err != nil {
		t.Fatalf("reg s3: %v", err)
	}
	if _, err := mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.2", ProtoVLESSTCP, "game-8443", nil, func() { c4.Store(true) }); err != nil {
		t.Fatalf("reg s4: %v", err)
	}

	if mgr.ActiveSessionCount("alice") != 4 || mgr.ActiveTCPConns() != 4 {
		t.Fatalf("before kick: count=%d tcp=%d", mgr.ActiveSessionCount("alice"), mgr.ActiveTCPConns())
	}

	// Restrict alice to game-8443 + vless_ws only -> kicks s1 (wss-443), s2 (wss-443), s4 (vless_tcp), keeps s3!
	narrowed := &store.User{
		Username:        "alice",
		Status:          store.StatusActive,
		MaxDevices:      4,
		Protocols:       "ssh,vless_ws",
		AllowedInbounds: "game-8443",
	}
	if kicked := mgr.KickDisallowedInbounds("alice", narrowed); kicked != 3 {
		t.Fatalf("KickDisallowedInbounds = %d, want 3", kicked)
	}
	if !c1.Load() || !c2.Load() || !c4.Load() {
		t.Fatalf("expected s1, s2, s4 closed: c1=%v c2=%v c4=%v", c1.Load(), c2.Load(), c4.Load())
	}
	if c3.Load() {
		t.Fatalf("allowed session s3 must remain open")
	}
	if mgr.ActiveSessionCount("alice") != 1 || mgr.ActiveTCPConns() != 1 {
		t.Fatalf("after selective kick: count=%d tcp=%d, want 1/1", mgr.ActiveSessionCount("alice"), mgr.ActiveTCPConns())
	}
	if flushes, _ := spy.stats(); flushes != 0 {
		t.Fatalf("unexpected flush while allowed session remains active: flushes=%d", flushes)
	}

	active := mgr.ActiveSessions()
	if len(active) != 1 || active[0].ID != s3.ID || active[0].InboundID != "game-8443" {
		t.Fatalf("remaining active sessions = %+v, want s3 on game-8443", active)
	}

	// Now revoke game-8443 too -> drops remaining sessions to 0 and flushes usage to store.
	if err := s3.AddBytes(1200, 3400); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	revokedAll := &store.User{
		Username:        "alice",
		Status:          store.StatusActive,
		MaxDevices:      4,
		Protocols:       "ssh,vless_ws",
		AllowedInbounds: "cf-2053",
	}
	if kicked := mgr.KickDisallowedInbounds("alice", revokedAll); kicked != 1 {
		t.Fatalf("second KickDisallowedInbounds = %d, want 1", kicked)
	}
	if !c3.Load() || mgr.ActiveSessionCount("alice") != 0 || mgr.ActiveTCPConns() != 0 {
		t.Fatalf("expected all sessions closed: c3=%v count=%d tcp=%d", c3.Load(), mgr.ActiveSessionCount("alice"), mgr.ActiveTCPConns())
	}
	flushes, totalBytes := spy.stats()
	if flushes != 1 || totalBytes != 4600 {
		t.Fatalf("flush stats = (%d, %d), want (1, 4600)", flushes, totalBytes)
	}
}

func TestActiveInboundStatsAccuracy(t *testing.T) {
	t.Parallel()

	mgr := NewManager(ManagerConfig{
		MultiLoginPolicy:  PolicyStrictReject,
		MaxStreamsPerUser: 64,
	})
	alice := &store.User{Username: "alice", Status: store.StatusActive, MaxDevices: 4}
	bob := &store.User{Username: "bob", Status: store.StatusActive, MaxDevices: 4}

	// Alice: 3 streams on wss-443 (1 unique user) + 2 streams on game-8443.
	sA1, _ := mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.1", ProtoVLESSWS, "wss-443", nil, nil)
	_, _ = mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.1", ProtoVLESSWS, "wss-443", nil, nil)
	_, _ = mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.1", ProtoVLESSTCP, "WSS-443", nil, nil)
	_, _ = mgr.RegisterSessionWithProtoAndInbound(alice, "198.51.100.2", ProtoVLESSWS, "game-8443", nil, nil)
	_, _ = mgr.RegisterSessionWithInbound(alice, netip.MustParseAddr("198.51.100.2"), "game-8443", nil, nil)

	// Bob: 1 SSH session on wss-443 + 1 legacy session without inbound ID.
	_, _ = mgr.RegisterSessionWithInbound(bob, netip.MustParseAddr("198.51.100.3"), "wss-443", nil, nil)
	_, _ = mgr.RegisterSession(bob, netip.MustParseAddr("198.51.100.4"), nil, nil)

	stats := mgr.ActiveInboundStats()
	if got := stats["wss-443"]; got != (InboundLiveStats{ActiveSessions: 4, OnlineUsers: 2}) {
		t.Fatalf("wss-443 stats = %+v, want {ActiveSessions:4 OnlineUsers:2}", got)
	}
	if got := stats["game-8443"]; got != (InboundLiveStats{ActiveSessions: 2, OnlineUsers: 1}) {
		t.Fatalf("game-8443 stats = %+v, want {ActiveSessions:2 OnlineUsers:1}", got)
	}
	if _, hasEmpty := stats[""]; hasEmpty {
		t.Fatalf("unexpected empty inbound key in ActiveInboundStats: %+v", stats)
	}

	mgr.UnregisterSession(sA1)
	statsAfter := mgr.ActiveInboundStats()
	if got := statsAfter["wss-443"]; got != (InboundLiveStats{ActiveSessions: 3, OnlineUsers: 2}) {
		t.Fatalf("wss-443 stats after unregister = %+v, want {ActiveSessions:3 OnlineUsers:2}", got)
	}
}
