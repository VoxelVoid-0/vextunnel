package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type syncLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type recordingOutbound struct {
	name      string
	tcpCalls  atomic.Int32
	udpCalls  atomic.Int32
	listenErr atomic.Value
}

func (o *recordingOutbound) Name() string { return o.name }

func (o *recordingOutbound) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	o.tcpCalls.Add(1)
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", address)
}

func (o *recordingOutbound) ListenUDP(_ context.Context) (router.UDPConn, error) {
	o.udpCalls.Add(1)
	if v := o.listenErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return nil, err
		}
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func TestVLESSUDPBlocksBitTorrentPayloadAndLogs(t *testing.T) {
	t.Parallel()

	var logBuf syncLogBuf
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rtr := router.New(router.Options{BlockTorrent: true})

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
		opts.Logger = logger
	})
	uid := env.createUser(t, "udp_bt_user", 0)
	udpAddr := startEchoUDP(t)

	hdr := buildVLESSRequest(uid, nil, CmdUDP, uint16(udpAddr.Port), AtypIPv4, udpAddr.IP.To4())
	bep15 := make([]byte, 16)
	binary.BigEndian.PutUint64(bep15[0:8], 0x0000041727101980)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStreamWithInboundAndEgress(context.Background(), s, netip.MustParseAddr("198.51.100.70"), accounting.ProtoVLESSTCP, "wss-443", router.EgressDirect)
	}()

	_, _ = c.Write(hdr)
	_, _ = c.Write(frameUDP(bep15))
	out, _ := io.ReadAll(c)
	_ = c.Close()
	<-done

	if len(out) != 0 {
		t.Fatalf("expected 0 bytes echoed on blocked BEP-15 UDP stream, got %x", out)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "event=torrent_blocked") || !strings.Contains(logs, "proto=vless_udp") {
		t.Fatalf("expected torrent_blocked warn for vless_udp, got:\n%s", logs)
	}
}

func TestXUDPDropsBitTorrentPayloadsThrottledAndKeepsCoHostedFlowAlive(t *testing.T) {
	t.Parallel()

	var fakeNow atomic.Int64
	fakeNow.Store(time.Now().UnixNano())
	var logBuf syncLogBuf
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	rtr := router.New(router.Options{BlockTorrent: true})
	peer, _ := startRecordingUDPPeer(t, "OK:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
		opts.Logger = logger
		opts.Now = func() time.Time { return time.Unix(0, fakeNow.Load()) }
	})
	uid := env.createUser(t, "xudp_bt_user", 0)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStreamWithInboundAndEgress(context.Background(), s, netip.MustParseAddr("198.51.100.71"), accounting.ProtoVLESSTCP, "wss-443", router.EgressDirect)
	}()

	_, _ = c.Write(buildCmdMuxHeader(uid))
	// Co-hosted valid UDP flow on sid=1.
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), []byte{1, 1, 1, 1, 1, 1, 1, 1}, []byte("dns-1")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "OK:dns-1" {
		t.Fatalf("sid=1 initial reply = %+v payload=%q", f, f.Payload)
	}

	// Send burst of DHT and BEP-15 payloads on sid=2 within same second -> all dropped, 1 throttled log.
	bep15 := make([]byte, 16)
	binary.BigEndian.PutUint64(bep15[0:8], 0x0000041727101980)
	dht := []byte("d1:ad2:id20:0123456789abcdefghije1:q9:get_peers1:t2:aa1:y1:qe")
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), nil, bep15))
	for range 4 {
		_, _ = c.Write(buildClientMuxFrame(2, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, dht))
	}

	// Co-hosted sid=1 MUST still echo cleanly.
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("dns-2")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "OK:dns-2" {
		t.Fatalf("sid=1 reply after torrent drop = %+v payload=%q", f, f.Payload)
	}
	if count := strings.Count(logBuf.String(), "event=torrent_blocked"); count != 1 {
		t.Fatalf("expected 1 throttled warning during burst, got %d\nlogs:\n%s", count, logBuf.String())
	}

	// Advance clock by 11s -> next offending datagram logs a 2nd warning.
	fakeNow.Add(int64(11 * time.Second))
	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, bep15))
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("dns-3")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "OK:dns-3" {
		t.Fatalf("sid=1 reply after 11s = %+v payload=%q", f, f.Payload)
	}
	if count := strings.Count(logBuf.String(), "event=torrent_blocked"); count != 2 {
		t.Fatalf("expected 2 warnings after 11s throttle window, got %d\nlogs:\n%s", count, logBuf.String())
	}

	_ = c.Close()
	<-done
}

func TestVLESSEgressDispatchAndXUDPPoolIsolation(t *testing.T) {
	t.Parallel()

	directOB := &recordingOutbound{name: router.EgressDirect}
	customOB := &recordingOutbound{name: "warp"}
	rtr := router.New(router.Options{
		BlockTorrent: true,
		Outbounds: map[string]router.Outbound{
			router.EgressDirect: directOB,
			"warp":              customOB,
		},
	})

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
	})
	uid := env.createUser(t, "egress_iso_user", 0)

	// 1) TCP echo over custom "warp" egress.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()
	go func() {
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
	}()
	tcpAddr := tcpLn.Addr().(*net.TCPAddr)
	sTCP, cTCP := net.Pipe()
	doneTCP := make(chan struct{})
	go func() {
		defer close(doneTCP)
		env.srv.HandleStreamWithInboundAndEgress(context.Background(), sTCP, netip.MustParseAddr("198.51.100.72"), accounting.ProtoVLESSTCP, "warp-in", "warp")
	}()
	_, _ = cTCP.Write(buildVLESSRequest(uid, nil, CmdTCP, uint16(tcpAddr.Port), AtypIPv4, tcpAddr.IP.To4()))
	_, _ = cTCP.Write([]byte("ping-warp"))
	readVLESSRespHeader(t, cTCP)
	gotTCP := make([]byte, len("ping-warp"))
	if _, err := io.ReadFull(cTCP, gotTCP); err != nil || string(gotTCP) != "ping-warp" {
		t.Fatalf("TCP over warp egress got (%q, %v)", gotTCP, err)
	}
	_ = cTCP.Close()
	<-doneTCP
	if customOB.tcpCalls.Load() != 1 || directOB.tcpCalls.Load() != 0 {
		t.Fatalf("TCP egress dispatch mismatch: custom=%d direct=%d", customOB.tcpCalls.Load(), directOB.tcpCalls.Load())
	}

	// 2) XUDP NAT pool isolation: SAME username + SAME GlobalID on "direct" vs "warp"
	// MUST allocate distinct NAT sockets on distinct outbounds (zero cross-contamination).
	peer, seen := startRecordingUDPPeer(t, "ISO:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	sharedGID := []byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4}

	s1, c1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		env.srv.HandleStreamWithInboundAndEgress(context.Background(), s1, netip.MustParseAddr("198.51.100.73"), accounting.ProtoVLESSTCP, "in-direct", router.EgressDirect)
	}()

	s2, c2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		env.srv.HandleStreamWithInboundAndEgress(context.Background(), s2, netip.MustParseAddr("198.51.100.73"), accounting.ProtoVLESSTCP, "in-warp", "warp")
	}()

	_, _ = c1.Write(buildCmdMuxHeader(uid))
	_, _ = c1.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), sharedGID, []byte("from-direct")))
	readVLESSRespHeader(t, c1)
	if f := readClientMuxFrame(t, c1); string(f.Payload) != "ISO:from-direct" {
		t.Fatalf("direct mux reply = %+v payload=%q", f, f.Payload)
	}
	portDirect := (<-seen).Port()

	_, _ = c2.Write(buildCmdMuxHeader(uid))
	_, _ = c2.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypIPv4, peerAddr.IP.To4(), sharedGID, []byte("from-warp")))
	readVLESSRespHeader(t, c2)
	if f := readClientMuxFrame(t, c2); string(f.Payload) != "ISO:from-warp" {
		t.Fatalf("warp mux reply = %+v payload=%q", f, f.Payload)
	}
	portWarp := (<-seen).Port()

	if portDirect == portWarp {
		t.Fatalf("xudpRegistry leaked GlobalID socket across egress pools: both used port %d", portDirect)
	}
	if directOB.udpCalls.Load() != 1 || customOB.udpCalls.Load() != 1 {
		t.Fatalf("UDP egress dispatch mismatch: direct=%d custom=%d, want (1, 1)", directOB.udpCalls.Load(), customOB.udpCalls.Load())
	}

	_ = c1.Close()
	_ = c2.Close()
	<-done1
	<-done2
}

type staticUDPResolver struct {
	ip netip.Addr
}

func (r staticUDPResolver) LookupIPv4(_ context.Context, _ string) (netip.Addr, error) {
	return r.ip, nil
}

func TestVLESSUDPDomainResolvesAIStreamingEgress(t *testing.T) {
	t.Parallel()

	directOB := &recordingOutbound{name: router.EgressDirect}
	warpOB := &recordingOutbound{name: router.EgressWARP}
	rtr := router.New(router.Options{
		BlockTorrent: true,
		Outbounds: map[string]router.Outbound{
			router.EgressDirect: directOB,
			router.EgressWARP:   warpOB,
		},
	})
	rtr.SetHostRouter(func(egress, host string) string {
		req := router.NormalizeEgress(egress)
		if req == router.EgressWARP {
			return router.EgressWARP
		}
		if req == router.EgressDirect && warp.MatchesAIStreamingDomain(host) {
			return router.EgressWARP
		}
		return req
	})

	udpAddr := startEchoUDP(t)
	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
		opts.Resolver = staticUDPResolver{ip: netip.MustParseAddr("127.0.0.1")}
	})
	uid := env.createUser(t, "udp_domain_warp", 0)

	runDomainUDP := func(domain, payload string, expectEcho bool) {
		t.Helper()
		domainWire := append([]byte{byte(len(domain))}, []byte(domain)...)
		hdr := buildVLESSRequest(uid, nil, CmdUDP, uint16(udpAddr.Port), AtypDomain, domainWire)
		s, c := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			env.srv.HandleStreamWithInboundAndEgress(
				context.Background(), s, netip.MustParseAddr("198.51.100.74"),
				accounting.ProtoVLESSTCP, "wss-443", router.EgressDirect,
			)
		}()
		_, _ = c.Write(hdr)
		_, _ = c.Write(frameUDP([]byte(payload)))

		if !expectEcho {
			out, _ := io.ReadAll(c)
			_ = c.Close()
			<-done
			if len(out) != 0 {
				t.Fatalf("domain=%s expected fail-closed 0 bytes, got %x", domain, out)
			}
			return
		}

		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var respHdr [4]byte
		if _, err := io.ReadFull(c, respHdr[:]); err != nil {
			_ = c.Close()
			<-done
			t.Fatalf("domain=%s read resp hdr: %v", domain, err)
		}
		gotLen := int(binary.BigEndian.Uint16(respHdr[2:4]))
		got := make([]byte, gotLen)
		if _, err := io.ReadFull(c, got); err != nil {
			_ = c.Close()
			<-done
			t.Fatalf("domain=%s read payload: %v", domain, err)
		}
		if string(got) != payload {
			t.Fatalf("domain=%s echoed %q, want %q", domain, got, payload)
		}
		_ = c.Close()
		<-done
	}

	// Matching AI/streaming domain upgrades direct -> warp.
	runDomainUDP("chatgpt.com", "quic-ai", true)
	if warpOB.udpCalls.Load() != 1 || directOB.udpCalls.Load() != 0 {
		t.Fatalf("after chatgpt.com UDP: warp=%d direct=%d, want (1, 0)", warpOB.udpCalls.Load(), directOB.udpCalls.Load())
	}

	// Non-matching domain stays on direct.
	runDomainUDP("example.com", "quic-direct", true)
	if directOB.udpCalls.Load() != 1 || warpOB.udpCalls.Load() != 1 {
		t.Fatalf("after example.com UDP: direct=%d warp=%d, want (1, 1)", directOB.udpCalls.Load(), warpOB.udpCalls.Load())
	}

	// When WARP outbound is unavailable, matching domain fails closed without falling back to direct.
	warpOB.listenErr.Store(warp.ErrUnavailable)
	runDomainUDP("netflix.com", "quic-fail-closed", false)
	if warpOB.udpCalls.Load() != 2 || directOB.udpCalls.Load() != 1 {
		t.Fatalf("after fail-closed netflix.com UDP: warp=%d direct=%d, want (2, 1)", warpOB.udpCalls.Load(), directOB.udpCalls.Load())
	}
}
