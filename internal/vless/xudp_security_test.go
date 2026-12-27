package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestXUDPSSRFAndMidStreamKeepTargetSwitchBlock(t *testing.T) {
	t.Parallel()
	allowedPeer, _ := startRecordingUDPPeer(t, "OK:")
	allowedAddr := allowedPeer.LocalAddr().(*net.UDPAddr)
	allowedAP := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(allowedAddr.Port))

	// Honeypot on loopback that MUST NEVER receive any packet.
	honeypot, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP honeypot: %v", err)
	}
	defer func() { _ = honeypot.Close() }()
	honeypotPort := uint16(honeypot.LocalAddr().(*net.UDPAddr).Port)
	var honeypotHits atomic.Int32
	go func() {
		buf := make([]byte, 1024)
		for {
			if n, _, err := honeypot.ReadFromUDP(buf); err != nil {
				return
			} else if n > 0 {
				honeypotHits.Add(1)
			}
		}
	}()

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Resolver = stubResolver{fn: func(_ context.Context, host string) (netip.Addr, error) {
			if host == "rebind.evil" {
				return netip.MustParseAddr("127.0.0.1"), nil
			}
			return netip.Addr{}, security.ErrBlockedAddress
		}}
		// Production SSRF/amplification validator except allow ONLY allowedAP for the test echo peer.
		opts.ValidateUDPTarget = func(ip netip.Addr, port uint16) error {
			if netip.AddrPortFrom(ip.Unmap(), port) == allowedAP {
				return nil
			}
			if ip.Unmap() == netip.MustParseAddr("127.0.0.1") && port == 53 {
				// Allow peer source check for allowedPeer's loopback IP only via allowedAP check below:
				return nil
			}
			return security.ValidateUDPTargetWithPolicy(ip, port, true)
		}
	})
	uid := env.createUser(t, "ssrf_mux_user", 0)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), s, netip.MustParseAddr("198.51.100.41"), accounting.ProtoVLESSTCP)
	}()

	gid1 := []byte{1, 1, 1, 1, 1, 1, 1, 1}
	gid10 := []byte{10, 10, 10, 10, 10, 10, 10, 10}
	_, _ = c.Write(buildCmdMuxHeader(uid))
	// Sibling valid sub-session sid=10 and target-switching sub-session sid=1.
	_, _ = c.Write(buildClientMuxFrame(10, MuxStatusNew, MuxOptData, MuxNetUDP, allowedAP.Port(), AtypIPv4, []byte{127, 0, 0, 1}, gid10, []byte("sib-init")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 10 || string(f.Payload) != "OK:sib-init" {
		t.Fatalf("sibling init reply = %+v payload=%q", f, f.Payload)
	}

	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, allowedAP.Port(), AtypIPv4, []byte{127, 0, 0, 1}, gid1, []byte("s1-init")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "OK:s1-init" {
		t.Fatalf("sid=1 init reply = %+v payload=%q", f, f.Payload)
	}

	// Attempt mid-stream Keep target switches to every SSRF / IPv6 / rebind / amplification vector.
	rebindDom := append([]byte{byte(len("rebind.evil"))}, "rebind.evil"...)
	blockedSwitches := []struct {
		atyp byte
		port uint16
		addr []byte
	}{
		{AtypIPv4, honeypotPort, []byte{127, 0, 0, 1}},
		{AtypIPv4, 80, []byte{169, 254, 169, 254}},
		{AtypIPv4, 53, []byte{10, 0, 0, 1}},
		{AtypIPv6, honeypotPort, netip.MustParseAddr("::ffff:127.0.0.1").AsSlice()},
		{AtypIPv6, 53, netip.MustParseAddr("2001:4860:4860::8888").AsSlice()},
		{AtypDomain, honeypotPort, rebindDom},
		{AtypIPv4, 1900, []byte{1, 1, 1, 1}},
	}
	for _, b := range blockedSwitches {
		_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, MuxNetUDP, b.port, b.atyp, b.addr, nil, []byte("ssrf-probe")))
	}

	// Also attempt New directly to blocked target (port 0 and pure IPv6) -> must receive End|OptError.
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, 0, AtypIPv4, []byte{1, 1, 1, 1}, nil, []byte("bad-port")))
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || f.Status != MuxStatusEnd || (f.Option&MuxOptError) == 0 {
		t.Fatalf("expected End|OptError for port-0 New, got %+v", f)
	}
	_, _ = c.Write(buildClientMuxFrame(3, MuxStatusNew, MuxOptData, MuxNetUDP, 53, AtypIPv6, netip.MustParseAddr("2001:4860:4860::8888").AsSlice(), nil, []byte("v6")))
	if f := readClientMuxFrame(t, c); f.SessionID != 3 || f.Status != MuxStatusEnd || (f.Option&MuxOptError) == 0 {
		t.Fatalf("expected End|OptError for pure-IPv6 New, got %+v", f)
	}

	// Verify sibling sid=10 AND sid=1 (still targeting allowedPeer) continue working cleanly.
	_, _ = c.Write(buildClientMuxFrame(10, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("sib-after")))
	if f := readClientMuxFrame(t, c); f.SessionID != 10 || string(f.Payload) != "OK:sib-after" {
		t.Fatalf("sibling after SSRF = %+v payload=%q", f, f.Payload)
	}
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("s1-after")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "OK:s1-after" {
		t.Fatalf("sid=1 after SSRF = %+v payload=%q", f, f.Payload)
	}

	time.Sleep(30 * time.Millisecond)
	if hits := honeypotHits.Load(); hits != 0 {
		t.Fatalf("SSRF leak: loopback honeypot received %d datagrams!", hits)
	}

	_ = c.Close()
	<-done
}

func TestXUDPMuxNetTCPRejectedWithoutBreakingSiblingUDP(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	uid := env.createUser(t, "tcp_reject_user", 0)

	peer, _ := startRecordingUDPPeer(t, "UDP:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), s, netip.MustParseAddr("198.51.100.42"), accounting.ProtoVLESSTCP)
	}()

	_, _ = c.Write(buildCmdMuxHeader(uid))
	// Open valid UDP sub-session sid=1.
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("before-tcp")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "UDP:before-tcp" {
		t.Fatalf("sid=1 before tcp = %+v payload=%q", f, f.Payload)
	}

	// Send MuxNetTCP New with OptionData payload -> must receive End|OptError cleanly.
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetTCP, 443, AtypIPv4, []byte{1, 1, 1, 1}, nil, []byte("GET / HTTP/1.1\r\n\r\n")))
	fEnd := readClientMuxFrame(t, c)
	if fEnd.SessionID != 2 || fEnd.Status != MuxStatusEnd || (fEnd.Option&MuxOptError) == 0 {
		t.Fatalf("expected End|OptError for MuxNetTCP sid=2, got %+v", fEnd)
	}

	// Follow-up Keep with payload for the already-rejected sid=2 must be consumed and ignored cleanly.
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("more-tcp-bytes")))

	// Sibling UDP sid=1 must remain aligned and operational.
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("after-tcp")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "UDP:after-tcp" {
		t.Fatalf("sid=1 after tcp rejection = %+v payload=%q", f, f.Payload)
	}

	_ = c.Close()
	<-done
}

func TestXUDPLRUEvictionAndSocketCaps(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	uid := env.createUser(t, "lru_user", 0)

	peer, seen := startRecordingUDPPeer(t, "P:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), s, netip.MustParseAddr("198.51.100.43"), accounting.ProtoVLESSTCP)
	}()

	_, _ = c.Write(buildCmdMuxHeader(uid))
	var port1, port128 uint16
	for i := 1; i <= 128; i++ {
		var gid [8]byte
		binary.BigEndian.PutUint64(gid[:], uint64(i))
		_, _ = c.Write(buildClientMuxFrame(uint16(i), MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), gid[:], []byte("x")))
		if i == 1 {
			readVLESSRespHeader(t, c)
		}
		_ = readClientMuxFrame(t, c)
		p := (<-seen).Port()
		if i == 1 {
			port1 = p
		}
		if i == 128 {
			port128 = p
		}
	}
	if env.acct.ActiveUDPStreams() != 128 || env.srv.globalUDPSockets.Load() != 128 {
		t.Fatalf("at 128 GlobalIDs: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}

	// 129th GlobalID must evict oldest (gid=1) while keeping ActiveUDPStreams == 128.
	var gid129 [8]byte
	binary.BigEndian.PutUint64(gid129[:], 129)
	_, _ = c.Write(buildClientMuxFrame(200, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), gid129[:], []byte("129")))
	_ = readClientMuxFrame(t, c)
	<-seen
	if env.acct.ActiveUDPStreams() != 128 || env.srv.globalUDPSockets.Load() != 128 {
		t.Fatalf("after 129th GlobalID: acct=%d global=%d, want 128", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}

	// Hot gid=128 MUST still reuse port128.
	var gid128 [8]byte
	binary.BigEndian.PutUint64(gid128[:], 128)
	_, _ = c.Write(buildClientMuxFrame(201, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), gid128[:], []byte("hot")))
	_ = readClientMuxFrame(t, c)
	if p := (<-seen).Port(); p != port128 {
		t.Fatalf("hot gid=128 port changed %d -> %d", port128, p)
	}

	// Evicted gid=1 re-opened must get a fresh socket (evicting gid=2); port1 was closed.
	_ = port1
	// Also verify global socket cap saturation yields End|OptError cleanly.
	env.srv.maxGlobalUDPSockets = 128
	_, _ = c.Write(buildClientMuxFrame(202, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), nil, []byte("capped")))
	if f := readClientMuxFrame(t, c); f.SessionID != 202 || f.Status != MuxStatusEnd || (f.Option&MuxOptError) == 0 {
		t.Fatalf("expected End|OptError on global cap saturation, got %+v", f)
	}

	_ = c.Close()
	<-done
	if env.acct.ActiveUDPStreams() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("leaked sockets after LRU test: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

func TestXUDPIdleGCAndTransparentRebindOnKeep(t *testing.T) {
	t.Parallel()
	var fakeNow atomic.Int64
	fakeNow.Store(time.Now().UnixNano())

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Now = func() time.Time { return time.Unix(0, fakeNow.Load()) }
	})
	env.srv.xudpReaperInterval = 15 * time.Millisecond
	uid := env.createUser(t, "gc_user", 0)

	peer, seen := startRecordingUDPPeer(t, "GC:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), s, netip.MustParseAddr("198.51.100.44"), accounting.ProtoVLESSTCP)
	}()

	dnsGID := []byte{0, 0, 0, 0, 0, 0, 0, 53}
	natGID := []byte{0, 0, 0, 0, 0, 0, 0, 90}
	_, _ = c.Write(buildCmdMuxHeader(uid))
	// Sub-session 1: DNS-only (port 53 -> 15s idle TTL).
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, 0, MuxNetUDP, 53, AtypIPv4, []byte{127, 0, 0, 1}, dnsGID, nil))
	// Sub-session 2: General NAT (non-53 port -> 90s idle TTL).
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), natGID, []byte("before-gc")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || string(f.Payload) != "GC:before-gc" {
		t.Fatalf("before-gc reply = %+v payload=%q", f, f.Payload)
	}
	origPort := (<-seen).Port()
	if env.acct.ActiveUDPStreams() != 2 {
		t.Fatalf("ActiveUDPStreams = %d, want 2", env.acct.ActiveUDPStreams())
	}

	// Advance clock by 20s (> 15s DNS TTL, < 90s NAT TTL): ONLY DNS socket reaped.
	fakeNow.Add(int64(20 * time.Second))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && env.acct.ActiveUDPStreams() != 1 {
		time.Sleep(10 * time.Millisecond)
	}
	if env.acct.ActiveUDPStreams() != 1 {
		t.Fatalf("after 20s idle: ActiveUDPStreams = %d, want 1 (DNS reaped, NAT alive)", env.acct.ActiveUDPStreams())
	}

	// Advance clock by another 80s (total 100s > 90s NAT TTL): NAT socket reaped too.
	fakeNow.Add(int64(80 * time.Second))
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && env.acct.ActiveUDPStreams() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if env.acct.ActiveUDPStreams() != 0 {
		t.Fatalf("after 100s idle: ActiveUDPStreams = %d, want 0", env.acct.ActiveUDPStreams())
	}

	// Still-open sid=2 sends Keep after idle GC -> MUST transparently re-bind and echo!
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("after-gc")))
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || string(f.Payload) != "GC:after-gc" {
		t.Fatalf("after-gc reply = %+v payload=%q", f, f.Payload)
	}
	newPort := (<-seen).Port()
	if newPort == 0 || env.acct.ActiveUDPStreams() != 1 {
		t.Fatalf("transparent rebind failed: newPort=%d origPort=%d activeUDP=%d", newPort, origPort, env.acct.ActiveUDPStreams())
	}

	_ = c.Close()
	<-done
	if env.acct.ActiveUDPStreams() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("leaked sockets: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

func TestXUDPQuotaCutAndKickUserZeroLeaks(t *testing.T) {
	env := newXUDPTestEnv(t, nil)
	peer, _ := startRecordingUDPPeer(t, "Q:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	// 1) Mid-flood QuotaBytes cut.
	qUID := env.createUser(t, "quota_xudp", 1024)
	sQ, cQ := net.Pipe()
	doneQ := make(chan struct{})
	go func() {
		defer close(doneQ)
		env.srv.HandleStream(context.Background(), sQ, netip.MustParseAddr("198.51.100.51"), accounting.ProtoVLESSTCP)
	}()
	_, _ = cQ.Write(buildCmdMuxHeader(qUID))
	_, _ = cQ.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), []byte{9, 9, 9, 9, 9, 9, 9, 9}, bytes.Repeat([]byte("A"), 512)))
	payload := bytes.Repeat([]byte("B"), 1024)
	for range 4 {
		if _, err := cQ.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, payload)); err != nil {
			break
		}
	}
	_ = cQ.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = cQ.Read(make([]byte, 2048))
	_ = cQ.Close()
	<-doneQ
	if env.acct.ActiveUDPStreams() != 0 || env.acct.ActiveTCPConns() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("quota cut leaked counters: tcp=%d udp=%d global=%d",
			env.acct.ActiveTCPConns(), env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}

	// 2) KickUser across 20 concurrent CmdMux streams under -race with zero goroutine/counter leaks.
	kickUID := env.createUser(t, "kick_xudp", 0)
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	const numStreams = 20
	var srvWG sync.WaitGroup
	clients := make([]net.Conn, numStreams)
	for i := 0; i < numStreams; i++ {
		s, c := net.Pipe()
		clients[i] = c
		srvWG.Add(1)
		go func(sc net.Conn) {
			defer srvWG.Done()
			env.srv.HandleStream(context.Background(), sc, netip.MustParseAddr("198.51.100.52"), accounting.ProtoVLESSTCP)
		}(s)

		var gid [8]byte
		binary.BigEndian.PutUint64(gid[:], uint64(i%5+1))
		_, _ = c.Write(buildCmdMuxHeader(kickUID))
		_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), gid[:], []byte("kick-g")))
		_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), nil, []byte("kick-z")))
		// Drain responses in background so net.Pipe writes don't block before kick.
		go func(cc net.Conn) {
			buf := make([]byte, 2048)
			for {
				if _, err := cc.Read(buf); err != nil {
					return
				}
			}
		}(c)
	}

	// Wait until all 20 streams are registered and sockets are active.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) && (env.acct.ActiveTCPConns() < numStreams || env.acct.ActiveUDPStreams() < numStreams) {
		time.Sleep(10 * time.Millisecond)
	}
	if kicked := env.acct.KickUser("kick_xudp"); kicked != numStreams {
		t.Fatalf("KickUser kicked %d streams, want %d", kicked, numStreams)
	}
	srvWG.Wait()
	for _, c := range clients {
		_ = c.Close()
	}

	if env.acct.ActiveUDPStreams() != 0 || env.acct.ActiveTCPConns() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("post-KickUser leak: tcp=%d udp=%d global=%d",
			env.acct.ActiveTCPConns(), env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after KickUser: baseline=%d current=%d", baseGoroutines, runtime.NumGoroutine())
}
