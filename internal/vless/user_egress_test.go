package vless

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type hermeticOutbound struct {
	name       string
	tcpTarget  string
	tcpCalls   atomic.Int32
	udpCalls   atomic.Int32
	failClosed atomic.Bool
}

func (o *hermeticOutbound) Name() string { return o.name }

func (o *hermeticOutbound) DialTCP(ctx context.Context, _ string) (net.Conn, error) {
	o.tcpCalls.Add(1)
	if o.failClosed.Load() {
		return nil, warp.ErrUnavailable
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", o.tcpTarget)
}

func (o *hermeticOutbound) ListenUDP(_ context.Context) (router.UDPConn, error) {
	o.udpCalls.Add(1)
	if o.failClosed.Load() {
		return nil, warp.ErrUnavailable
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

func startLoopbackTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func encodeDomainWire(domain string) []byte {
	return append([]byte{byte(len(domain))}, []byte(domain)...)
}

func TestVLESSMultiUserSharedInboundAndFailClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	echoAddr := startLoopbackTCPEcho(t)
	udpEcho := startEchoUDP(t)

	directOB := &hermeticOutbound{name: router.EgressDirect, tcpTarget: echoAddr}
	warpOB := &hermeticOutbound{name: router.EgressWARP, tcpTarget: echoAddr}

	warpMgr := warp.NewManager(nil, nil)
	defer warpMgr.Close()
	priv, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	applyWARP := func(enabled bool, mode warp.RoutingMode) {
		t.Helper()
		cfg := warp.Config{
			Enabled:        enabled,
			RoutingMode:    mode,
			Source:         warp.SourceManual,
			PrivateKey:     priv,
			Endpoint:       "162.159.192.1:2408",
			IPv4:           "172.16.0.2",
			CustomDomains:  []string{"custom.unlock.example"},
			ExcludeDomains: []string{"drive.google.com"},
		}
		if err := warpMgr.ApplyConfig(ctx, cfg); err != nil {
			t.Fatalf("ApplyConfig(enabled=%v mode=%s): %v", enabled, mode, err)
		}
		warpOB.failClosed.Store(!enabled)
	}
	applyWARP(true, warp.RoutingModeAll)

	rtr := router.New(router.Options{
		BlockTorrent: true,
		Outbounds: map[string]router.Outbound{
			router.EgressDirect: directOB,
			router.EgressWARP:   warpOB,
		},
	})
	rtr.SetUserHostRouter(warpMgr.ResolveUserEgress)

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
		opts.Resolver = staticUDPResolver{ip: netip.MustParseAddr("127.0.0.1")}
	})

	createUserWithEgress := func(name, mode string) [16]byte {
		t.Helper()
		hash, _ := security.HashPasswordArgon2id("pw")
		u, err := env.st.CreateUser(ctx, store.User{
			Username:     name,
			PasswordHash: hash,
			Protocols:    "vless_tcp,vless_ws",
			MaxDevices:   4,
			EgressMode:   mode,
		})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
		uid, err := store.ParseUUID(u.UUID)
		if err != nil {
			t.Fatalf("ParseUUID: %v", err)
		}
		return uid
	}

	uidDirect := createUserWithEgress("u_direct", store.EgressModeDirect)
	uidWARP := createUserWithEgress("u_warp", store.EgressModeWARP)
	uidAI := createUserWithEgress("u_ai", store.EgressModeAIStreaming)

	runTCP := func(uid [16]byte, inboundEgress, domain string, expectOK bool) {
		t.Helper()
		s, c := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			env.srv.HandleStreamWithInboundAndEgress(ctx, s, netip.MustParseAddr("198.51.100.80"), accounting.ProtoVLESSTCP, "shared-443", inboundEgress)
		}()
		_, _ = c.Write(buildVLESSRequest(uid, nil, CmdTCP, 443, AtypDomain, encodeDomainWire(domain)))
		_, _ = c.Write([]byte("ping"))
		if !expectOK {
			out, _ := io.ReadAll(c)
			_ = c.Close()
			<-done
			if len(out) != 0 {
				t.Fatalf("TCP domain=%s expected fail-closed 0 bytes, got %q", domain, out)
			}
			return
		}
		readVLESSRespHeader(t, c)
		got := make([]byte, 4)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
			t.Fatalf("TCP domain=%s got (%q, %v), want ping", domain, got, err)
		}
		_ = c.Close()
		<-done
	}

	runUDP := func(uid [16]byte, inboundEgress, domain string, expectOK bool) {
		t.Helper()
		s, c := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			env.srv.HandleStreamWithInboundAndEgress(ctx, s, netip.MustParseAddr("198.51.100.81"), accounting.ProtoVLESSTCP, "shared-443", inboundEgress)
		}()
		_, _ = c.Write(buildVLESSRequest(uid, nil, CmdUDP, uint16(udpEcho.Port), AtypDomain, encodeDomainWire(domain)))
		_, _ = c.Write(frameUDP([]byte("uok")))
		if !expectOK {
			out, _ := io.ReadAll(c)
			_ = c.Close()
			<-done
			if len(out) != 0 {
				t.Fatalf("UDP domain=%s expected fail-closed 0 bytes, got %x", domain, out)
			}
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var respHdr [4]byte
		if _, err := io.ReadFull(c, respHdr[:]); err != nil {
			_ = c.Close()
			<-done
			t.Fatalf("UDP domain=%s read hdr: %v", domain, err)
		}
		n := int(binary.BigEndian.Uint16(respHdr[2:4]))
		got := make([]byte, n)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "uok" {
			t.Fatalf("UDP domain=%s got (%q, %v), want uok", domain, got, err)
		}
		_ = c.Close()
		<-done
	}

	// 1. Global routing_mode="all" on shared "direct" inbound:
	//    u_direct bypasses global "all" for both TCP and UDP (no double-resolution!).
	runTCP(uidDirect, router.EgressDirect, "chatgpt.com", true)
	runUDP(uidDirect, router.EgressDirect, "chatgpt.com", true)
	if directOB.tcpCalls.Load() != 1 || warpOB.tcpCalls.Load() != 0 || directOB.udpCalls.Load() != 1 || warpOB.udpCalls.Load() != 0 {
		t.Fatalf("u_direct bypassed all check failed: direct(tcp=%d,udp=%d) warp(tcp=%d,udp=%d)",
			directOB.tcpCalls.Load(), directOB.udpCalls.Load(), warpOB.tcpCalls.Load(), warpOB.udpCalls.Load())
	}

	// 2. Inbound "warp" hard override immunity: u_direct + excluded domain STILL uses warp.
	runTCP(uidDirect, router.EgressWARP, "drive.google.com", true)
	runUDP(uidDirect, router.EgressWARP, "drive.google.com", true)
	if warpOB.tcpCalls.Load() != 1 || warpOB.udpCalls.Load() != 1 || directOB.tcpCalls.Load() != 1 || directOB.udpCalls.Load() != 1 {
		t.Fatalf("inbound warp immunity failed: direct(tcp=%d,udp=%d) warp(tcp=%d,udp=%d)",
			directOB.tcpCalls.Load(), directOB.udpCalls.Load(), warpOB.tcpCalls.Load(), warpOB.udpCalls.Load())
	}

	// 3. Disable WARP (routing_mode="inbounds"):
	//    - u_warp fails closed on TCP & UDP (zero fallback to directOB).
	//    - u_ai fails closed on matched built-in & custom domains, while excluded & unmatched stay direct!
	applyWARP(false, warp.RoutingModeInbounds)
	dTCP, dUDP := directOB.tcpCalls.Load(), directOB.udpCalls.Load()

	runTCP(uidWARP, router.EgressDirect, "example.com", false)
	runUDP(uidWARP, router.EgressDirect, "drive.google.com", false)
	runTCP(uidAI, router.EgressDirect, "chatgpt.com", false)
	runTCP(uidAI, router.EgressDirect, "app.custom.unlock.example", false)
	runUDP(uidAI, router.EgressDirect, "netflix.com", false)
	if directOB.tcpCalls.Load() != dTCP || directOB.udpCalls.Load() != dUDP {
		t.Fatalf("fail-closed traffic leaked to directOB! direct before=(%d,%d) after=(%d,%d)",
			dTCP, dUDP, directOB.tcpCalls.Load(), directOB.udpCalls.Load())
	}

	// Excluded & unmatched domains for u_ai continue working over direct while WARP is off.
	runTCP(uidAI, router.EgressDirect, "drive.google.com", true)
	runTCP(uidAI, router.EgressDirect, "example.com", true)
	runUDP(uidAI, router.EgressDirect, "drive.google.com", true)
	if directOB.tcpCalls.Load() != dTCP+2 || directOB.udpCalls.Load() != dUDP+1 {
		t.Fatalf("u_ai excluded/unmatched direct failed: direct=(%d,%d) want (%d,%d)",
			directOB.tcpCalls.Load(), directOB.udpCalls.Load(), dTCP+2, dUDP+1)
	}
}

func TestXUDPPerEgressPoolPartitioningAndLiveEgressSwitch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	peer, seen := startRecordingUDPPeer(t, "MUX:")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	directOB := &hermeticOutbound{name: router.EgressDirect}
	warpOB := &hermeticOutbound{name: router.EgressWARP}

	warpMgr := warp.NewManager(nil, nil)
	defer warpMgr.Close()
	priv, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if err := warpMgr.ApplyConfig(ctx, warp.Config{
		Enabled:        true,
		RoutingMode:    warp.RoutingModeInbounds,
		Source:         warp.SourceManual,
		PrivateKey:     priv,
		Endpoint:       "162.159.192.1:2408",
		IPv4:           "172.16.0.2",
		CustomDomains:  []string{"custom.quic.example"},
		ExcludeDomains: []string{"drive.google.com"},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	rtr := router.New(router.Options{
		BlockTorrent: true,
		Outbounds: map[string]router.Outbound{
			router.EgressDirect: directOB,
			router.EgressWARP:   warpOB,
		},
	})
	rtr.SetUserHostRouter(warpMgr.ResolveUserEgress)

	env := newXUDPTestEnv(t, func(opts *Options) {
		opts.Router = rtr
		opts.Resolver = staticUDPResolver{ip: netip.MustParseAddr("127.0.0.1")}
	})

	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := env.st.CreateUser(ctx, store.User{
		Username:     "xudp_live",
		PasswordHash: hash,
		Protocols:    "vless_tcp,vless_ws",
		MaxDevices:   4,
		EgressMode:   store.EgressModeAIStreaming,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uid, _ := store.ParseUUID(u.UUID)

	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.srv.HandleStreamWithInboundAndEgress(ctx, s, netip.MustParseAddr("198.51.100.82"), accounting.ProtoVLESSTCP, "shared-443", router.EgressDirect)
	}()

	_, _ = c.Write(buildCmdMuxHeader(uid))

	// Same GlobalID on sid=1 (chatgpt.com -> warp) vs sid=2 (drive.google.com -> direct) on ONE mux stream:
	// MUST allocate distinct NAT sockets in separate (username, egress) pools!
	gid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypDomain, encodeDomainWire("chatgpt.com"), gid, []byte("ai-1")))
	readVLESSRespHeader(t, c)
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "MUX:ai-1" {
		t.Fatalf("sid=1 reply = %+v payload=%q", f, f.Payload)
	}
	portWARP := (<-seen).Port()

	_, _ = c.Write(buildClientMuxFrame(2, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypDomain, encodeDomainWire("drive.google.com"), gid, []byte("drv-1")))
	if f := readClientMuxFrame(t, c); f.SessionID != 2 || string(f.Payload) != "MUX:drv-1" {
		t.Fatalf("sid=2 reply = %+v payload=%q", f, f.Payload)
	}
	portDirect := (<-seen).Port()

	if portWARP == portDirect {
		t.Fatalf("XUDP mux reused NAT socket %d across warp and direct pools", portWARP)
	}
	if warpOB.udpCalls.Load() != 1 || directOB.udpCalls.Load() != 1 {
		t.Fatalf("pool allocation counts: warp=%d direct=%d, want (1, 1)", warpOB.udpCalls.Load(), directOB.udpCalls.Load())
	}

	// Live switch user egress_mode -> "direct" WITHOUT kicking the active XUDP stream!
	env.acct.SetUserEgressMode("xudp_live", store.EgressModeDirect)
	if env.acct.ActiveSessionCount("xudp_live") != 1 {
		t.Fatalf("active XUDP session was unexpectedly kicked on live SetUserEgressMode")
	}

	// New sub-session sid=3 targeting chatgpt.com with same GlobalID now binds in the "direct" pool (reusing portDirect, NOT portWARP!).
	_, _ = c.Write(buildClientMuxFrame(3, MuxStatusNew, MuxOptData, MuxNetUDP, uint16(peerAddr.Port), AtypDomain, encodeDomainWire("chatgpt.com"), gid, []byte("ai-now-direct")))
	if f := readClientMuxFrame(t, c); f.SessionID != 3 || string(f.Payload) != "MUX:ai-now-direct" {
		t.Fatalf("sid=3 reply = %+v payload=%q", f, f.Payload)
	}
	portAfterSwitch := (<-seen).Port()
	if portAfterSwitch != portDirect {
		t.Fatalf("after live switch to direct, sid=3 used port %d, want direct pool port %d (warp was %d)", portAfterSwitch, portDirect, portWARP)
	}

	// Existing sid=1 keep frame also rebinds away from stale warp socket onto direct pool!
	_, _ = c.Write(buildClientMuxFrame(1, MuxStatusKeep, MuxOptData, 0, 0, 0, nil, nil, []byte("sid1-rebound")))
	if f := readClientMuxFrame(t, c); f.SessionID != 1 || string(f.Payload) != "MUX:sid1-rebound" {
		t.Fatalf("sid=1 keep reply = %+v payload=%q", f, f.Payload)
	}
	portKeepRebound := (<-seen).Port()
	if portKeepRebound != portDirect {
		t.Fatalf("sid=1 keep after live switch used stale port %d, want direct pool port %d", portKeepRebound, portDirect)
	}

	_ = c.Close()
	<-done
}
