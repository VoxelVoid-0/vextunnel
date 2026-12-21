package accounting

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestVLESSThirtyStreamsSameIPAndMaxDevicesEviction(t *testing.T) {
	t.Parallel()

	user := &store.User{
		Username:   "vless_user",
		Status:     store.StatusActive,
		MaxDevices: 2,
	}
	const (
		ip1 = "198.51.100.10"
		ip2 = "198.51.100.20"
		ip3 = "198.51.100.30"
	)

	// 1) 30 concurrent VLESS streams from IP_1 must count as 1 logical device.
	var logBuf bytes.Buffer
	kickMgr := NewManager(ManagerConfig{
		MultiLoginPolicy:  PolicyKickOldest,
		MaxStreamsPerUser: 128,
		Logger:            slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	var ip1Closed atomic.Int32
	ip1Sessions := make([]*Session, 0, 30)
	for i := 0; i < 30; i++ {
		proto := ProtoVLESSWS
		if i%2 == 1 {
			proto = ProtoVLESSTCP
		}
		sess, err := kickMgr.RegisterSessionWithProto(user, ip1, proto, nil, func() {
			ip1Closed.Add(1)
		})
		if err != nil {
			t.Fatalf("IP_1 stream %d failed: %v", i, err)
		}
		ip1Sessions = append(ip1Sessions, sess)
	}

	m1 := kickMgr.UserLiveMetrics(user.Username)
	if m1.ActiveDevices != 1 || m1.ActiveVLESS != 30 || kickMgr.ActiveTCPConns() != 30 {
		t.Fatalf("after 30 IP_1 streams: metrics=%+v tcpConns=%d", m1, kickMgr.ActiveTCPConns())
	}

	// Unregistering stream 0 must NOT corrupt chronological oldest-slot ordering.
	kickMgr.UnregisterSession(ip1Sessions[0])

	// 2) Add 5 streams from IP_2 -> 2 logical devices total (at max_devices=2).
	var ip2Closed atomic.Int32
	for i := 0; i < 5; i++ {
		if _, err := kickMgr.RegisterSessionWithProto(user, ip2, ProtoVLESSWS, nil, func() {
			ip2Closed.Add(1)
		}); err != nil {
			t.Fatalf("IP_2 stream %d failed: %v", i, err)
		}
	}
	if m2 := kickMgr.UserLiveMetrics(user.Username); m2.ActiveDevices != 2 || m2.ActiveVLESS != 34 {
		t.Fatalf("after IP_2 streams: metrics=%+v, want devices=2 vless=34", m2)
	}

	// 3) New stream from IP_3 under PolicyKickOldest must evict ALL remaining 29 IP_1 streams.
	if _, err := kickMgr.RegisterSessionWithProto(user, ip3, ProtoVLESSWS, nil, nil); err != nil {
		t.Fatalf("IP_3 stream under kick_oldest failed: %v", err)
	}
	if ip1Closed.Load() != 29 {
		t.Fatalf("evicted IP_1 stream count = %d, want 29", ip1Closed.Load())
	}
	if ip2Closed.Load() != 0 {
		t.Fatalf("IP_2 streams should not be evicted, closed=%d", ip2Closed.Load())
	}
	if m3 := kickMgr.UserLiveMetrics(user.Username); m3.ActiveDevices != 2 || m3.ActiveVLESS != 6 || kickMgr.ActiveTCPConns() != 6 {
		t.Fatalf("post-eviction metrics=%+v tcpConns=%d, want devices=2 vless=6", m3, kickMgr.ActiveTCPConns())
	}
	evictLog := logBuf.String()
	for _, want := range []string{
		"level=WARN",
		"event=session_evicted",
		"policy=kick_oldest",
		"username=vless_user",
		"old_ip=" + ip1,
		"new_ip=" + ip3,
		"evicted_count=29",
	} {
		if !strings.Contains(evictLog, want) {
			t.Fatalf("missing %q in kick_oldest eviction log:\n%s", want, evictLog)
		}
	}

	// 4) PolicyStrictReject must reject IP_3 with ErrMaxDevicesReached without evicting IP_1/IP_2.
	strictMgr := NewManager(ManagerConfig{
		MultiLoginPolicy:  PolicyStrictReject,
		MaxStreamsPerUser: 128,
	})
	for i := 0; i < 10; i++ {
		if _, err := strictMgr.RegisterSessionWithProto(user, ip1, ProtoVLESSWS, nil, nil); err != nil {
			t.Fatalf("strict IP_1 stream %d: %v", i, err)
		}
	}
	if _, err := strictMgr.RegisterSessionWithProto(user, ip2, ProtoVLESSTCP, nil, nil); err != nil {
		t.Fatalf("strict IP_2 stream: %v", err)
	}
	if _, err := strictMgr.RegisterSessionWithProto(user, ip3, ProtoVLESSWS, nil, nil); !errors.Is(err, ErrMaxDevicesReached) {
		t.Fatalf("strict IP_3 err = %v, want ErrMaxDevicesReached", err)
	}
	if strictMgr.ActiveSessionCount(user.Username) != 11 {
		t.Fatalf("strict active sessions = %d, want 11", strictMgr.ActiveSessionCount(user.Username))
	}
}

func TestComboSSHAndVLESSSameIPAndStreamCap(t *testing.T) {
	t.Parallel()

	user := &store.User{
		Username:   "combo",
		Status:     store.StatusActive,
		MaxDevices: 1,
	}
	mgr := NewManager(ManagerConfig{
		MultiLoginPolicy:  PolicyStrictReject,
		MaxStreamsPerUser: 8,
	})
	ip1 := netip.MustParseAddr("198.51.100.50")

	// SSH first, then 8 VLESS streams from same IP -> shares 1 logical device slot.
	sshSess, err := mgr.RegisterSession(user, ip1, nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession(SSH): %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := mgr.RegisterSessionWithProto(user, ip1.String(), ProtoVLESSWS, nil, nil); err != nil {
			t.Fatalf("combo VLESS stream %d: %v", i, err)
		}
	}
	if m := mgr.UserLiveMetrics(user.Username); m.ActiveDevices != 1 || m.ActiveSessions != 9 || m.ActiveVLESS != 8 {
		t.Fatalf("combo metrics = %+v, want devices=1 sessions=9 vless=8", m)
	}

	// 9th VLESS stream exceeds MaxStreamsPerUser=8 -> ErrMaxStreamsReached.
	if _, err := mgr.RegisterSessionWithProto(user, ip1.String(), ProtoVLESSWS, nil, nil); !errors.Is(err, ErrMaxStreamsReached) {
		t.Fatalf("9th VLESS stream err = %v, want ErrMaxStreamsReached", err)
	}

	// A 2nd SSH session even from the same IP still counts as a 2nd SSH device slot -> ErrMaxDevicesReached.
	if _, err := mgr.RegisterSession(user, ip1, nil, nil); !errors.Is(err, ErrMaxDevicesReached) {
		t.Fatalf("2nd SSH session err = %v, want ErrMaxDevicesReached", err)
	}

	// Unregistering SSH and re-registering SSH while VLESS streams remain on IP_1 still shares the 1 slot.
	mgr.UnregisterSession(sshSess)
	if _, err := mgr.RegisterSession(user, ip1, nil, nil); err != nil {
		t.Fatalf("SSH after VLESS on same IP failed: %v", err)
	}
}

func TestKickSessionKickUserUDPStreamsAndRollingSpeed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(ManagerConfig{
		MultiLoginPolicy:  PolicyKickOldest,
		MaxStreamsPerUser: 16,
		Now:               func() time.Time { return now },
	})
	user := &store.User{
		Username:   "speedy",
		Status:     store.StatusActive,
		MaxDevices: 2,
	}

	var closed1, closed2, closed3 atomic.Bool
	s1, err := mgr.RegisterSessionWithProto(user, "198.51.100.1", ProtoVLESSWS, nil, func() { closed1.Store(true) })
	if err != nil {
		t.Fatalf("s1: %v", err)
	}
	s2, err := mgr.RegisterSessionWithProto(user, "198.51.100.1", ProtoVLESSTCP, nil, func() { closed2.Store(true) })
	if err != nil {
		t.Fatalf("s2: %v", err)
	}
	s3, err := mgr.RegisterSessionWithProto(user, "198.51.100.2", ProtoVLESSWS, nil, func() { closed3.Store(true) })
	if err != nil {
		t.Fatalf("s3: %v", err)
	}

	// AcquireUDPStream cap (maxPerUser = 2) and idempotent release.
	rel1, ok1 := mgr.AcquireUDPStream(s1, 2)
	rel2, ok2 := mgr.AcquireUDPStream(s2, 2)
	_, ok3 := mgr.AcquireUDPStream(s3, 2)
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("AcquireUDPStream flags = (%v, %v, %v), want (true, true, false)", ok1, ok2, ok3)
	}
	if mgr.ActiveUDPStreams() != 2 || mgr.UserLiveMetrics(user.Username).ActiveUDP != 2 {
		t.Fatalf("ActiveUDPStreams = %d, want 2", mgr.ActiveUDPStreams())
	}
	rel1()
	rel1() // idempotent second call must not double-decrement
	if mgr.ActiveUDPStreams() != 1 {
		t.Fatalf("ActiveUDPStreams after idempotent release = %d, want 1", mgr.ActiveUDPStreams())
	}
	rel3, ok3Retry := mgr.AcquireUDPStream(s3, 2)
	if !ok3Retry {
		t.Fatal("AcquireUDPStream after release failed")
	}
	rel2()
	rel3()
	if mgr.ActiveUDPStreams() != 0 {
		t.Fatalf("ActiveUDPStreams after all released = %d, want 0", mgr.ActiveUDPStreams())
	}

	// Rolling 3s speed calculation and decay to 0.
	for tick := 1; tick <= 3; tick++ {
		if err := s1.AddBytes(3000, 6000); err != nil {
			t.Fatalf("AddBytes tick %d: %v", tick, err)
		}
		mgr.sampleSpeeds()
		wantUp := int64(tick * 1000)
		wantDown := int64(tick * 2000)
		um := mgr.UserLiveMetrics(user.Username)
		if um.LiveUpBPS != wantUp || um.LiveDownBPS != wantDown || mgr.GlobalUpBPS() != wantUp || mgr.GlobalDownBPS() != wantDown {
			t.Fatalf("tick %d speeds: user=(%d,%d) global=(%d,%d), want (%d,%d)",
				tick, um.LiveUpBPS, um.LiveDownBPS, mgr.GlobalUpBPS(), mgr.GlobalDownBPS(), wantUp, wantDown)
		}
	}

	// 3 idle ticks must decay speeds smoothly (2000 -> 1000 -> 0).
	for i, wantUp := range []int64{2000, 1000, 0} {
		mgr.sampleSpeeds()
		um := mgr.UserLiveMetrics(user.Username)
		if um.LiveUpBPS != wantUp || um.LiveDownBPS != wantUp*2 || mgr.GlobalUpBPS() != wantUp || mgr.GlobalDownBPS() != wantUp*2 {
			t.Fatalf("decay tick %d: user=(%d,%d) global=(%d,%d), want (%d,%d)",
				i+1, um.LiveUpBPS, um.LiveDownBPS, mgr.GlobalUpBPS(), mgr.GlobalDownBPS(), wantUp, wantUp*2)
		}
	}

	// KickSession closes only s1; KickUser closes remaining s2 and s3.
	if mgr.KickSession("999999") {
		t.Fatal("KickSession(nonexistent) = true, want false")
	}
	if !mgr.KickSession(strconv.FormatUint(s1.ID, 10)) || !closed1.Load() || closed2.Load() {
		t.Fatal("KickSession(s1) failed to close only s1")
	}
	if mgr.ActiveTCPConns() != 2 {
		t.Fatalf("ActiveTCPConns after KickSession = %d, want 2", mgr.ActiveTCPConns())
	}
	if kicked := mgr.KickUser(user.Username); kicked != 2 || !closed2.Load() || !closed3.Load() || mgr.ActiveTCPConns() != 0 {
		t.Fatalf("KickUser = %d, tcpConns = %d", kicked, mgr.ActiveTCPConns())
	}
}
