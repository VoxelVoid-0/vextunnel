package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type xudpTestEnv struct {
	st   *store.Store
	acct *accounting.Manager
	srv  *Server
}

func newXUDPTestEnv(t *testing.T, optsFn func(*Options)) *xudpTestEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "xudp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.ManagerConfig{
		Store:               st,
		MultiLoginPolicy:    accounting.PolicyStrictReject,
		MaxStreamsPerUser:   512,
		ExpiryCheckInterval: 50 * time.Millisecond,
	})
	acct.Start(ctx)
	t.Cleanup(func() { _ = acct.Shutdown(context.Background()) })

	opts := Options{
		Store:             st,
		Accounting:        acct,
		Router:            router.New(router.Options{}),
		UDPEnabled:        true,
		MaxStreamsPerUser: 512,
		ValidateUDPTarget: func(netip.Addr, uint16) error { return nil },
	}
	if optsFn != nil {
		optsFn(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}
	return &xudpTestEnv{st: st, acct: acct, srv: srv}
}

func (e *xudpTestEnv) createUser(t *testing.T, username string, quota int64) [16]byte {
	t.Helper()
	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := e.st.CreateUser(context.Background(), store.User{
		Username:     username,
		PasswordHash: hash,
		Protocols:    "vless_tcp,vless_ws",
		MaxDevices:   4,
		QuotaBytes:   quota,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	uid, err := store.ParseUUID(u.UUID)
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	return uid
}

func buildCmdMuxHeader(uuid [16]byte) []byte {
	out := make([]byte, 0, 19)
	out = append(out, Version0)
	out = append(out, uuid[:]...)
	out = append(out, 0x00, CmdMux)
	return out
}

func buildClientMuxFrame(sid uint16, status, opt, netType byte, port uint16, atyp byte, addr []byte, gid []byte, payload []byte) []byte {
	meta := make([]byte, 4, 64)
	binary.BigEndian.PutUint16(meta[0:2], sid)
	meta[2] = status
	meta[3] = opt
	if netType != 0 {
		meta = append(meta, netType)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], port)
		meta = append(meta, p[:]...)
		meta = append(meta, atyp)
		meta = append(meta, addr...)
		meta = append(meta, gid...)
	}

	out := make([]byte, 2+len(meta))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(meta)))
	copy(out[2:], meta)

	if (opt & MuxOptData) != 0 {
		var dlen [2]byte
		binary.BigEndian.PutUint16(dlen[:], uint16(len(payload)))
		out = append(out, dlen[:]...)
		out = append(out, payload...)
	}
	return out
}

func readVLESSRespHeader(t *testing.T, r io.Reader) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read VLESS response header: %v", err)
	}
	if hdr != [2]byte{Version0, 0x00} {
		t.Fatalf("VLESS response header = %x, want 0000", hdr)
	}
}

func writeMaskedWSBinaryFrame(t *testing.T, w io.Writer, payload []byte) {
	t.Helper()
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	var hdr []byte
	switch {
	case len(payload) <= 125:
		hdr = []byte{0x82, 0x80 | byte(len(payload))}
	case len(payload) <= 65535:
		hdr = make([]byte, 4)
		hdr[0] = 0x82
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	default:
		t.Fatalf("payload too large for test helper: %d", len(payload))
	}
	frame := make([]byte, 0, len(hdr)+4+len(payload))
	frame = append(frame, hdr...)
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i&3])
	}
	if _, err := w.Write(frame); err != nil {
		t.Fatalf("writeMaskedWSBinaryFrame: %v", err)
	}
}

func readClientMuxFrame(t *testing.T, conn net.Conn) MuxFrame {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	f, err := ReadMuxFrame(conn, nil)
	if err != nil {
		t.Fatalf("ReadMuxFrame: %v", err)
	}
	return f
}

func startRecordingUDPPeer(t *testing.T, replyPrefix string) (*net.UDPConn, chan netip.AddrPort) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	seen := make(chan netip.AddrPort, 32)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			ap := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
			select {
			case seen <- ap:
			default:
			}
			if replyPrefix != "" {
				reply := append([]byte(replyPrefix), buf[:n]...)
				_, _ = pc.WriteToUDPAddrPort(reply, ap)
			}
		}
	}()
	return pc, seen
}

func TestXUDPTrueFullConeNAT1(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	uid := env.createUser(t, "nat1_user", 0)

	peerA, seenA := startRecordingUDPPeer(t, "A:")
	peerB, seenB := startRecordingUDPPeer(t, "B:")
	peerC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peerC: %v", err)
	}
	defer func() { _ = peerC.Close() }()

	addrA := peerA.LocalAddr().(*net.UDPAddr)
	addrB := peerB.LocalAddr().(*net.UDPAddr)
	addrC := peerC.LocalAddr().(*net.UDPAddr)

	sConn, cConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), sConn, netip.MustParseAddr("198.51.100.11"), accounting.ProtoVLESSTCP)
	}()

	gid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	// Send VLESS CmdMux header + New(sid=1, G1 -> Peer A, no data) + KeepAlive with 11B padding + Keep(sid=1, data).
	_, _ = cConn.Write(buildCmdMuxHeader(uid))
	_, _ = cConn.Write(buildClientMuxFrame(1, MuxStatusNew, 0, MuxNetUDP, uint16(addrA.Port), AtypIPv4, addrA.IP.To4(), gid, nil))
	_, _ = cConn.Write(buildClientMuxFrame(0, MuxStatusKeepAlive, MuxOptData, 0, 0, 0, nil, nil, []byte("0123456789a")))
	_, _ = cConn.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("hello-A")))

	readVLESSRespHeader(t, cConn)
	fA := readClientMuxFrame(t, cConn)
	if fA.SessionID != 1 || fA.Status != MuxStatusKeep || string(fA.Payload) != "A:hello-A" || fA.Target.Port != uint16(addrA.Port) {
		t.Fatalf("unexpected reply from Peer A: %+v payload=%q", fA, fA.Payload)
	}
	srcAtA := <-seenA

	// Switch target on SAME sub-session via Keep -> Peer B.
	_, _ = cConn.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, MuxNetUDP, uint16(addrB.Port), AtypIPv4, addrB.IP.To4(), nil, []byte("hello-B")))
	fB := readClientMuxFrame(t, cConn)
	if fB.SessionID != 1 || string(fB.Payload) != "B:hello-B" || fB.Target.Port != uint16(addrB.Port) {
		t.Fatalf("unexpected reply from Peer B: %+v payload=%q", fB, fB.Payload)
	}
	srcAtB := <-seenB
	if srcAtA.Port() != srcAtB.Port() {
		t.Fatalf("EIM violation: Peer A saw port %d, Peer B saw port %d", srcAtA.Port(), srcAtB.Port())
	}

	// True Full-Cone NAT1 (Endpoint-Independent Filtering): Peer C (NEVER contacted!) sends unsolicited packet.
	if _, err := peerC.WriteToUDPAddrPort([]byte("unsolicited-from-C"), srcAtA); err != nil {
		t.Fatalf("peerC WriteToUDPAddrPort: %v", err)
	}
	fC := readClientMuxFrame(t, cConn)
	if fC.SessionID != 1 || fC.Status != MuxStatusKeep || string(fC.Payload) != "unsolicited-from-C" {
		t.Fatalf("unexpected unsolicited frame from Peer C: %+v payload=%q", fC, fC.Payload)
	}
	if fC.Target.IP != netip.MustParseAddr("127.0.0.1") || fC.Target.Port != uint16(addrC.Port) {
		t.Fatalf("Peer C source = %s:%d, want 127.0.0.1:%d", fC.Target.IP, fC.Target.Port, addrC.Port)
	}

	_ = cConn.Close()
	<-done
	if env.acct.ActiveUDPStreams() != 0 || env.acct.ActiveTCPConns() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("counters leaked: tcp=%d udp=%d global=%d",
			env.acct.ActiveTCPConns(), env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

func TestXUDPGlobalIDPersistenceAcrossSubsessionsAndWS(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	uid := env.createUser(t, "persist_user", 0)

	peerA, seenA := startRecordingUDPPeer(t, "A:")
	peerB, seenB := startRecordingUDPPeer(t, "B:")
	peerC, seenC := startRecordingUDPPeer(t, "C:")
	addrA := peerA.LocalAddr().(*net.UDPAddr)
	addrB := peerB.LocalAddr().(*net.UDPAddr)
	addrC := peerC.LocalAddr().(*net.UDPAddr)
	gid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04}

	// Stream 1: VLESS-TCP
	s1, c1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		env.srv.HandleStream(context.Background(), s1, netip.MustParseAddr("198.51.100.12"), accounting.ProtoVLESSTCP)
	}()

	_, _ = c1.Write(buildCmdMuxHeader(uid))
	_, _ = c1.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(addrA.Port), AtypIPv4, addrA.IP.To4(), gid, []byte("sub1")))
	readVLESSRespHeader(t, c1)
	if f := readClientMuxFrame(t, c1); string(f.Payload) != "A:sub1" {
		t.Fatalf("sub1 reply = %q", f.Payload)
	}
	port1 := (<-seenA).Port()

	// End sid=1, open sid=2 with same GlobalID on Stream 1 -> MUST reuse port1.
	_, _ = c1.Write(buildClientMuxFrame(1, MuxStatusEnd, 0, 0, 0, 0, nil, nil, nil))
	_, _ = c1.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(addrB.Port), AtypIPv4, addrB.IP.To4(), gid, []byte("sub2")))
	if f := readClientMuxFrame(t, c1); f.SessionID != 2 || string(f.Payload) != "B:sub2" {
		t.Fatalf("sub2 reply = %+v payload=%q", f, f.Payload)
	}
	if port2 := (<-seenB).Port(); port2 != port1 {
		t.Fatalf("cross-subsession port mismatch: got %d, want %d", port2, port1)
	}

	// Sibling Stream 2: VLESS-WS with ?ed=2048 early data (sing-box SessionID=0 + New|OptData).
	early := append(buildCmdMuxHeader(uid), buildClientMuxFrame(0, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(addrC.Port), AtypIPv4, addrC.IP.To4(), gid, []byte("ws-ed"))...)
	s2Raw, c2Raw := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		env.srv.HandleStream(context.Background(), ingress.NewStrictWSConn(s2Raw, early), netip.MustParseAddr("198.51.100.12"), accounting.ProtoVLESSWS)
	}()
	wsCli := ingress.NewWSConn(c2Raw)
	readVLESSRespHeader(t, wsCli)
	if f := readClientMuxFrame(t, wsCli); f.SessionID != 0 || string(f.Payload) != "C:ws-ed" {
		t.Fatalf("ws sibling reply = %+v payload=%q", f, f.Payload)
	}
	if port3 := (<-seenC).Port(); port3 != port1 {
		t.Fatalf("sibling WS stream port mismatch: got %d, want %d", port3, port1)
	}

	// Closing Stream 1 must NOT tear down GlobalID while Stream 2 is alive.
	_ = c1.Close()
	<-done1
	if env.acct.ActiveUDPStreams() != 1 {
		t.Fatalf("ActiveUDPStreams after stream 1 close = %d, want 1", env.acct.ActiveUDPStreams())
	}
	writeMaskedWSBinaryFrame(t, c2Raw, buildClientMuxFrame(0, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("still-alive")))
	if f := readClientMuxFrame(t, wsCli); string(f.Payload) != "C:still-alive" {
		t.Fatalf("ws reply after stream1 exit = %q", f.Payload)
	}

	_ = wsCli.Close()
	<-done2
	if env.acct.ActiveUDPStreams() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("leaked sockets after last stream close: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

func TestXUDPCrossUserGlobalIDIsolation(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	aliceUID := env.createUser(t, "alice", 0)
	bobUID := env.createUser(t, "bob", 0)

	peer, seen := startRecordingUDPPeer(t, "")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	sharedGID := []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}

	startStream := func(uid [16]byte, ip string) (net.Conn, <-chan struct{}) {
		s, c := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			env.srv.HandleStream(context.Background(), s, netip.MustParseAddr(ip), accounting.ProtoVLESSTCP)
		}()
		_, _ = c.Write(buildCmdMuxHeader(uid))
		_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), sharedGID, []byte("hi")))
		return c, done
	}

	aliceConn, aliceDone := startStream(aliceUID, "198.51.100.21")
	aliceSrc := <-seen
	bobConn, bobDone := startStream(bobUID, "198.51.100.22")
	bobSrc := <-seen

	if aliceSrc.Port() == bobSrc.Port() {
		t.Fatalf("cross-user GlobalID collision! both alice and bob mapped to port %d", aliceSrc.Port())
	}

	// Send distinct packets directly to alice's and bob's mapped UDP ports.
	_, _ = peer.WriteToUDPAddrPort([]byte("secret-for-alice"), aliceSrc)
	_, _ = peer.WriteToUDPAddrPort([]byte("secret-for-bob"), bobSrc)

	readVLESSRespHeader(t, aliceConn)
	readVLESSRespHeader(t, bobConn)
	if f := readClientMuxFrame(t, aliceConn); string(f.Payload) != "secret-for-alice" {
		t.Fatalf("alice received %q, want secret-for-alice", f.Payload)
	}
	if f := readClientMuxFrame(t, bobConn); string(f.Payload) != "secret-for-bob" {
		t.Fatalf("bob received %q, want secret-for-bob", f.Payload)
	}

	// Closing alice must not affect bob.
	_ = aliceConn.Close()
	<-aliceDone
	_, _ = peer.WriteToUDPAddrPort([]byte("bob-still-ok"), bobSrc)
	if f := readClientMuxFrame(t, bobConn); string(f.Payload) != "bob-still-ok" {
		t.Fatalf("bob after alice close received %q", f.Payload)
	}

	_ = bobConn.Close()
	<-bobDone
	if env.acct.ActiveUDPStreams() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("leaked sockets: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

func TestXUDPZeroAndAbsentGlobalIDFallback(t *testing.T) {
	t.Parallel()
	env := newXUDPTestEnv(t, nil)
	uid := env.createUser(t, "zero_gid_user", 0)

	peer, seen := startRecordingUDPPeer(t, "echo:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStream(context.Background(), s, netip.MustParseAddr("198.51.100.31"), accounting.ProtoVLESSTCP)
	}()

	zeroGID := make([]byte, 8)
	_, _ = c.Write(buildCmdMuxHeader(uid))
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), zeroGID, []byte("one")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "echo:one" {
		t.Fatalf("sid=1 reply = %+v payload=%q", f, f.Payload)
	}
	port1 := (<-seen).Port()

	// Absent GlobalID (0-byte tail) must allocate a distinct isolated UDP socket.
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), nil, []byte("two")))
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || string(f.Payload) != "echo:two" {
		t.Fatalf("sid=2 reply = %+v payload=%q", f, f.Payload)
	}
	port2 := (<-seen).Port()
	if port1 == port2 {
		t.Fatalf("zero/absent GlobalID shared UDP port %d", port1)
	}
	if env.acct.ActiveUDPStreams() != 2 {
		t.Fatalf("ActiveUDPStreams = %d, want 2", env.acct.ActiveUDPStreams())
	}

	// Ending sid=1 must immediately close its isolated socket.
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusEnd, 0, 0, 0, 0, nil, nil, nil))
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("two-again")))
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || string(f.Payload) != "echo:two-again" {
		t.Fatalf("sid=2 keep reply = %+v payload=%q", f, f.Payload)
	}
	if env.acct.ActiveUDPStreams() != 1 {
		t.Fatalf("ActiveUDPStreams after sid=1 End = %d, want 1", env.acct.ActiveUDPStreams())
	}

	_ = c.Close()
	<-done
	if env.acct.ActiveUDPStreams() != 0 || env.srv.globalUDPSockets.Load() != 0 {
		t.Fatalf("leaked sockets: acct=%d global=%d", env.acct.ActiveUDPStreams(), env.srv.globalUDPSockets.Load())
	}
}

type stubResolver struct {
	fn func(ctx context.Context, host string) (netip.Addr, error)
}

func (r stubResolver) LookupIPv4(ctx context.Context, host string) (netip.Addr, error) {
	return r.fn(ctx, host)
}

func TestUDPDNSCacheTTLCoalescingEvictionAndCancel(t *testing.T) {
	t.Parallel()
	var nowNano atomic.Int64
	nowNano.Store(time.Unix(1_700_000_000, 0).UnixNano())
	nowFn := func() time.Time { return time.Unix(0, nowNano.Load()) }

	var calls atomic.Int32
	gate := make(chan struct{})
	res := stubResolver{fn: func(ctx context.Context, host string) (netip.Addr, error) {
		calls.Add(1)
		switch host {
		case "slow.example":
			select {
			case <-gate:
				return netip.MustParseAddr("1.1.1.1"), nil
			case <-ctx.Done():
				return netip.Addr{}, ctx.Err()
			}
		case "nx.example":
			return netip.Addr{}, errors.New("nxdomain")
		case "cancel-once.example":
			if err := ctx.Err(); err != nil {
				return netip.Addr{}, err
			}
			return netip.MustParseAddr("8.8.8.8"), nil
		default:
			return netip.MustParseAddr("9.9.9.9"), nil
		}
	}}

	cache := newUDPDNSCache(res, 2*time.Second, nowFn)

	// 1) Coalescing: 8 concurrent lookups share 1 resolver call.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, err := cache.LookupIPv4(context.Background(), "slow.example")
			if err != nil || ip != netip.MustParseAddr("1.1.1.1") {
				errs <- fmt.Errorf("got (%v, %v)", ip, err)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("coalesced calls = %d, want 1", calls.Load())
	}

	// 2) Positive 60s TTL hit & expiration.
	if ip, err := cache.LookupIPv4(context.Background(), "SLOW.EXAMPLE"); err != nil || ip != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("cached lookup = (%v, %v)", ip, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cache hit, calls = %d", calls.Load())
	}
	nowNano.Add(int64(61 * time.Second))
	if _, err := cache.LookupIPv4(context.Background(), "slow.example"); err != nil {
		t.Fatalf("post-TTL lookup: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected refresh after 60s TTL, calls = %d", calls.Load())
	}

	// 3) Negative 5s TTL caching.
	if _, err := cache.LookupIPv4(context.Background(), "nx.example"); err == nil {
		t.Fatal("expected error for nx.example")
	}
	beforeNeg := calls.Load()
	if _, err := cache.LookupIPv4(context.Background(), "nx.example"); err == nil {
		t.Fatal("expected cached negative error")
	}
	if calls.Load() != beforeNeg {
		t.Fatalf("negative entry was not cached: calls went %d -> %d", beforeNeg, calls.Load())
	}
	nowNano.Add(int64(6 * time.Second))
	_, _ = cache.LookupIPv4(context.Background(), "nx.example")
	if calls.Load() != beforeNeg+1 {
		t.Fatalf("negative entry did not expire after 5s")
	}

	// 4) context.Canceled must NEVER be cached.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cache.LookupIPv4(canceledCtx, "cancel-once.example"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup err = %v, want context.Canceled", err)
	}
	if ip, err := cache.LookupIPv4(context.Background(), "cancel-once.example"); err != nil || ip != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("healthy retry after cancel = (%v, %v), want 8.8.8.8", ip, err)
	}

	// 5) Bounded 1024-entry eviction (oldest evicted when full).
	for i := 0; i < 1100; i++ {
		if _, err := cache.LookupIPv4(context.Background(), fmt.Sprintf("h%d.example", i)); err != nil {
			t.Fatalf("lookup h%d: %v", i, err)
		}
	}
	cache.mu.Lock()
	nEntries := len(cache.entries)
	cache.mu.Unlock()
	if nEntries > defaultUDPDNSCacheMaxEntries {
		t.Fatalf("cache size = %d, exceeds cap %d", nEntries, defaultUDPDNSCacheMaxEntries)
	}
}
