package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type stubDialer struct {
	called bool
}

func (d *stubDialer) DialContext(_ context.Context, _ string, _ string) (net.Conn, error) {
	d.called = true
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestTorrentPortPolicyTCPAndUDP(t *testing.T) {
	t.Parallel()

	stub := &stubDialer{}
	blocking := New(Options{Dialer: stub, BlockTorrent: true})
	permissive := New(Options{Dialer: stub, BlockTorrent: false})
	pubIP := netip.MustParseAddr("1.1.1.1")

	for _, port := range []string{"6881", "6885", "6889", "6969"} {
		conn, err := blocking.DialContext(context.Background(), "tcp4", net.JoinHostPort("1.1.1.1", port))
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, security.ErrBlockedPort) || !errors.Is(err, security.ErrBlockedTorrent) {
			t.Fatalf("blocking DialContext(%s) = %v, want ErrBlockedPort+ErrBlockedTorrent", port, err)
		}
	}
	if stub.called {
		t.Fatal("Dialer should not be invoked for blocked BitTorrent ports")
	}

	if err := blocking.ValidateUDPTarget(pubIP, 6881); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("blocking ValidateUDPTarget(6881) = %v, want ErrBlockedPort", err)
	}
	if err := blocking.ValidateUDPTarget(pubIP, 6969); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("blocking ValidateUDPTarget(6969) = %v, want ErrBlockedPort", err)
	}

	// When block_torrent is false, torrent ports are permitted while SMTP/metadata remain blocked.
	conn, err := permissive.DialContext(context.Background(), "tcp4", "1.1.1.1:6881")
	if err != nil {
		t.Fatalf("permissive DialContext(6881) = %v, want nil", err)
	}
	_ = conn.Close()
	if err := permissive.ValidateUDPTarget(pubIP, 6881); err != nil {
		t.Fatalf("permissive ValidateUDPTarget(6881) = %v, want nil", err)
	}
	if _, err := permissive.DialContext(context.Background(), "tcp4", "1.1.1.1:25"); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("permissive DialContext(25) = %v, want ErrBlockedPort", err)
	}
}

func TestRelayDropsBitTorrentHandshakeSingleAndSplit(t *testing.T) {
	t.Parallel()

	r := New(Options{BlockTorrent: true, IdleTimeout: 5 * time.Second})

	cases := []struct {
		name   string
		chunks [][]byte
	}{
		{"single write handshake", [][]byte{append([]byte(BitTorrentProtocolHeader), []byte("1234567890")...)}},
		{"split writes handshake", [][]byte{[]byte("\x13"), []byte("BitT"), []byte("orrent "), []byte("protocolPEERID")}},
		{"http announce tracker", [][]byte{[]byte("GET /announce?info_hash=%aa%bb&peer_id=1 HTTP/1.1\r\nHost: tracker.example\r\n\r\n")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clientApp, clientSide := net.Pipe()
			targetSide, targetApp := net.Pipe()
			defer clientApp.Close()
			defer targetApp.Close()

			targetReceived := make(chan []byte, 1)
			go func() { b, _ := io.ReadAll(targetApp); targetReceived <- b }()
			relayErrCh := make(chan error, 1)
			go func() { relayErrCh <- r.Relay(context.Background(), clientSide, targetSide) }()

			for _, c := range tc.chunks {
				if _, err := clientApp.Write(c); err != nil {
					break
				}
			}

			err := <-relayErrCh
			if !errors.Is(err, security.ErrBlockedTorrent) {
				t.Fatalf("Relay() error = %v, want ErrBlockedTorrent", err)
			}
			got := <-targetReceived
			if len(got) != 0 {
				t.Fatalf("target received %d bytes (%q), want 0", len(got), string(got))
			}
		})
	}
}

func TestRelayPassesThroughHTTPAndTLSAndPrefixMismatch(t *testing.T) {
	t.Parallel()

	r := New(Options{BlockTorrent: true, IdleTimeout: 5 * time.Second})

	cases := []struct {
		name   string
		chunks [][]byte
	}{
		{"normal HTTP GET", [][]byte{[]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")}},
		{"TLS ClientHello", [][]byte{[]byte{0x16, 0x03, 0x01, 0x00, 0x2f, 'h', 'e', 'l', 'l', 'o'}}},
		{"0x13 prefix non-bittorrent", [][]byte{[]byte("\x13Bit"), []byte("Coin-Protocol-Hello")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clientApp, clientSide := net.Pipe()
			targetSide, targetApp := net.Pipe()

			var want bytes.Buffer
			for _, c := range tc.chunks {
				want.Write(c)
			}

			targetErrCh := make(chan error, 1)
			go func() {
				defer targetApp.Close()
				got := make([]byte, want.Len())
				if _, err := io.ReadFull(targetApp, got); err != nil {
					targetErrCh <- err
					return
				}
				if !bytes.Equal(got, want.Bytes()) {
					targetErrCh <- errors.New("payload mismatch: got " + string(got))
					return
				}
				_, err := io.WriteString(targetApp, "SERVER-ACK")
				targetErrCh <- err
			}()

			relayErrCh := make(chan error, 1)
			go func() {
				relayErrCh <- r.Relay(context.Background(), clientSide, targetSide)
			}()

			for _, c := range tc.chunks {
				if _, err := clientApp.Write(c); err != nil {
					t.Fatalf("clientApp.Write: %v", err)
				}
			}

			resp := make([]byte, len("SERVER-ACK"))
			_, err := io.ReadFull(clientApp, resp)
			_ = clientApp.Close()
			if err != nil {
				t.Fatalf("clientApp.ReadFull: %v", err)
			}
			if string(resp) != "SERVER-ACK" {
				t.Fatalf("client got %q, want SERVER-ACK", string(resp))
			}

			if err := <-relayErrCh; err != nil {
				t.Fatalf("Relay() error = %v", err)
			}
			if err := <-targetErrCh; err != nil {
				t.Fatalf("target check error = %v", err)
			}
		})
	}
}

func TestRelayFlushesShort0x13PrefixOnEOF(t *testing.T) {
	t.Parallel()

	r := New(Options{BlockTorrent: true, IdleTimeout: 5 * time.Second})
	clientApp, clientSide := net.Pipe()
	targetSide, targetApp := net.Pipe()

	targetErrCh := make(chan error, 1)
	go func() {
		defer targetApp.Close()
		got := make([]byte, 4)
		if _, err := io.ReadFull(targetApp, got); err != nil {
			targetErrCh <- err
			return
		}
		if string(got) != "\x13Bit" {
			targetErrCh <- errors.New("unexpected flushed prefix: " + string(got))
			return
		}
		targetErrCh <- nil
	}()

	relayErrCh := make(chan error, 1)
	go func() {
		relayErrCh <- r.Relay(context.Background(), clientSide, targetSide)
	}()

	if _, err := io.WriteString(clientApp, "\x13Bit"); err != nil {
		t.Fatalf("clientApp.Write: %v", err)
	}
	_ = clientApp.Close()

	if err := <-targetErrCh; err != nil {
		t.Fatalf("target check error = %v", err)
	}
	if err := <-relayErrCh; err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
}

func TestRelayUnblocksOnDownlinkIdleTimeoutWhileUplinkIdle(t *testing.T) {
	t.Parallel()

	r := New(Options{BlockTorrent: true, IdleTimeout: 80 * time.Millisecond})
	clientApp, clientSide := net.Pipe()
	targetSide, targetApp := net.Pipe()
	defer clientApp.Close()
	defer targetApp.Close()

	relayErrCh := make(chan error, 1)
	go func() {
		relayErrCh <- r.Relay(context.Background(), clientSide, targetSide)
	}()

	select {
	case err := <-relayErrCh:
		if err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Relay() deadlocked when downlink timed out while uplink remained idle")
	}
}

func tcpLoopbackPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp4: %v", err)
	}
	srv := <-accepted
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	return cli.(*net.TCPConn), srv.(*net.TCPConn)
}

func TestRelayClientHalfCloseDrainsUnderDownlinkOnlyTimeout(t *testing.T) {
	t.Parallel()
	r := New(Options{IdleTimeout: 5 * time.Second, DownlinkOnlyTimeout: 100 * time.Millisecond})
	clientApp, clientSide := tcpLoopbackPair(t)
	targetSide, targetApp := tcpLoopbackPair(t)

	relayDone := make(chan error, 1)
	start := time.Now()
	go func() { relayDone <- r.Relay(context.Background(), clientSide, targetSide) }()

	if _, err := clientApp.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("clientApp.Write: %v", err)
	}
	_ = clientApp.CloseWrite()
	if got, err := io.ReadAll(targetApp); err != nil || string(got) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("targetApp read = (%q, %v)", got, err)
	}
	// targetApp stays open in silent CLOSE_WAIT; Relay must reap under DownlinkOnlyTimeout.
	if err := <-relayDone; err != nil {
		t.Fatalf("Relay() error = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed >= 300*time.Millisecond {
		t.Fatalf("Relay() took %v, want < 300ms", elapsed)
	}
}

type abruptErrConn struct{ net.Conn }

func (c *abruptErrConn) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestRelayAbruptClientErrorTearsDownTargetImmediately(t *testing.T) {
	t.Parallel()
	r := New(Options{IdleTimeout: 5 * time.Second, DownlinkOnlyTimeout: 5 * time.Second})
	clientApp, clientSide := net.Pipe()
	targetSide, targetApp := net.Pipe()
	defer clientApp.Close()
	defer targetApp.Close()

	start := time.Now()
	if err := r.Relay(context.Background(), &abruptErrConn{Conn: clientSide}, targetSide); err != nil {
		t.Fatalf("Relay() error = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed >= 50*time.Millisecond {
		t.Fatalf("Relay() took %v on abrupt client error, want < 50ms", elapsed)
	}
}

func TestRelayBlackholedClientWriteTimeoutReapsStream(t *testing.T) {
	before := runtime.NumGoroutine()
	r := New(Options{IdleTimeout: 5 * time.Second, WriteTimeout: 60 * time.Millisecond})
	clientApp, clientSide := net.Pipe()
	targetSide, targetApp := net.Pipe()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		_, _ = targetApp.Write([]byte("downlink-blocked-payload"))
	}()

	start := time.Now()
	if err := r.Relay(context.Background(), clientSide, targetSide); err != nil {
		t.Fatalf("Relay() error = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed >= 300*time.Millisecond {
		t.Fatalf("Relay() took %v on blackholed client write, want < 300ms", elapsed)
	}
	_ = clientApp.Close()
	_ = targetApp.Close()
	<-writerDone
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if runtime.NumGoroutine() <= before {
			return
		}
	}
	if got := runtime.NumGoroutine(); got > before {
		t.Fatalf("goroutine leak after write timeout: before=%d after=%d", before, got)
	}
}

func TestRouterDefaultTimeouts(t *testing.T) {
	t.Parallel()

	r := New(Options{})
	if r.dialTimeout != 10*time.Second {
		t.Fatalf("dialTimeout = %v, want 10s", r.dialTimeout)
	}
	if r.idleTimeout != 300*time.Second {
		t.Fatalf("idleTimeout = %v, want 300s", r.idleTimeout)
	}
	if r.writeTimeout != 30*time.Second {
		t.Fatalf("writeTimeout = %v, want 30s", r.writeTimeout)
	}
	if r.uplinkOnlyTimeout != 5*time.Second {
		t.Fatalf("uplinkOnlyTimeout = %v, want 5s", r.uplinkOnlyTimeout)
	}
	if r.downlinkOnlyTimeout != 10*time.Second {
		t.Fatalf("downlinkOnlyTimeout = %v, want 10s", r.downlinkOnlyTimeout)
	}
}

type noDeadlineRWC struct {
	io.ReadWriteCloser
}

func TestRelayDownlinkEOFRespectsActiveUplinkAndReapsWhenIdle(t *testing.T) {
	t.Parallel()

	t.Run("active upload survives beyond single uplinkOnlyTimeout window", func(t *testing.T) {
		t.Parallel()

		r := New(Options{
			IdleTimeout:       2 * time.Second,
			UplinkOnlyTimeout: 80 * time.Millisecond,
		})
		clientApp, clientSide := tcpLoopbackPair(t)
		targetSide, targetApp := tcpLoopbackPair(t)

		relayDone := make(chan error, 1)
		go func() {
			relayDone <- r.Relay(context.Background(), clientSide, targetSide)
		}()

		// Target half-closes downlink immediately while client continues uploading.
		if err := targetApp.CloseWrite(); err != nil {
			t.Fatalf("targetApp.CloseWrite: %v", err)
		}

		readDone := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(targetApp)
			readDone <- b
		}()

		var want bytes.Buffer
		for i := 0; i < 5; i++ {
			time.Sleep(40 * time.Millisecond)
			chunk := []byte{'A' + byte(i)}
			want.Write(chunk)
			if _, err := clientApp.Write(chunk); err != nil {
				t.Fatalf("clientApp.Write chunk %d: %v", i, err)
			}
		}
		_ = clientApp.CloseWrite()

		if err := <-relayDone; err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
		if got := <-readDone; !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("targetApp received %q, want %q", got, want.Bytes())
		}
	})

	t.Run("idle non-deadliner uplink still tears down under uplinkOnlyTimeout", func(t *testing.T) {
		t.Parallel()

		r := New(Options{
			IdleTimeout:       2 * time.Second,
			UplinkOnlyTimeout: 80 * time.Millisecond,
		})
		clientApp, clientSide := net.Pipe()
		targetSide, targetApp := tcpLoopbackPair(t)
		defer clientApp.Close()

		relayDone := make(chan error, 1)
		start := time.Now()
		go func() {
			relayDone <- r.Relay(context.Background(), noDeadlineRWC{ReadWriteCloser: clientSide}, targetSide)
		}()

		_ = targetApp.CloseWrite()

		select {
		case err := <-relayDone:
			if err != nil {
				t.Fatalf("Relay() error = %v, want nil", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Relay() hung when non-deadliner uplink stayed idle after downlink EOF")
		}
		if elapsed := time.Since(start); elapsed >= 400*time.Millisecond {
			t.Fatalf("Relay() took %v, want < 400ms", elapsed)
		}
	})
}

type recordingOutbound struct {
	name      string
	tcpCalls  []string
	udpCalls  int
	dialErr   error
	listenErr error
}

func (o *recordingOutbound) Name() string { return o.name }

func (o *recordingOutbound) DialTCP(_ context.Context, addr string) (net.Conn, error) {
	o.tcpCalls = append(o.tcpCalls, addr)
	if o.dialErr != nil {
		return nil, o.dialErr
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (o *recordingOutbound) ListenUDP(_ context.Context) (UDPConn, error) {
	o.udpCalls++
	if o.listenErr != nil {
		return nil, o.listenErr
	}
	return nil, nil
}

func TestRouterUserEgressAndNoDoubleResolution(t *testing.T) {
	t.Parallel()

	directOB := &recordingOutbound{name: EgressDirect}
	warpOB := &recordingOutbound{name: EgressWARP}
	r := New(Options{
		Outbounds: map[string]Outbound{
			EgressDirect: directOB,
			EgressWARP:   warpOB,
		},
	})

	// Simulate global routing_mode="all" with per-user override:
	// userMode=="direct" stays direct; userMode==""/"inherit" upgrades to warp.
	resolveCalls := 0
	r.SetUserHostRouter(func(inboundEgress, userEgressMode, host string) string {
		resolveCalls++
		if inboundEgress == EgressWARP {
			return EgressWARP
		}
		if userEgressMode == "direct" {
			return EgressDirect
		}
		if host == "drive.google.com" {
			return EgressDirect
		}
		return EgressWARP
	})

	// DialTCPForUser resolves ONCE and routes userMode=="direct" to directOB even under global "all".
	c, err := r.DialTCPForUser(context.Background(), EgressDirect, "direct", "example.com:443")
	if err != nil {
		t.Fatalf("DialTCPForUser(direct): %v", err)
	}
	_ = c.Close()
	if resolveCalls != 1 || len(directOB.tcpCalls) != 1 || len(warpOB.tcpCalls) != 0 {
		t.Fatalf("DialTCPForUser(direct): resolveCalls=%d direct=%v warp=%v", resolveCalls, directOB.tcpCalls, warpOB.tcpCalls)
	}

	// ListenUDPForUser resolves ONCE and routes excluded host to directOB (not double-resolved to warp).
	resolveCalls = 0
	if _, err := r.ListenUDPForUser(context.Background(), EgressDirect, "inherit", "drive.google.com"); err != nil {
		t.Fatalf("ListenUDPForUser(excluded): %v", err)
	}
	if resolveCalls != 1 || directOB.udpCalls != 1 || warpOB.udpCalls != 0 {
		t.Fatalf("ListenUDPForUser(excluded): resolveCalls=%d directUDP=%d warpUDP=%d", resolveCalls, directOB.udpCalls, warpOB.udpCalls)
	}

	// ListenUDPResolved MUST NOT invoke userHostRouter at all (prevents re-upgrading "direct" -> "warp").
	resolveCalls = 0
	if _, err := r.ListenUDPResolved(context.Background(), EgressDirect); err != nil {
		t.Fatalf("ListenUDPResolved(direct): %v", err)
	}
	if resolveCalls != 0 || directOB.udpCalls != 2 || warpOB.udpCalls != 0 {
		t.Fatalf("ListenUDPResolved(direct): resolveCalls=%d directUDP=%d warpUDP=%d", resolveCalls, directOB.udpCalls, warpOB.udpCalls)
	}

	// Legacy ListenUDP still delegates through resolver -> upgrades to warp under global "all".
	if _, err := r.ListenUDP(context.Background(), EgressDirect); err != nil {
		t.Fatalf("ListenUDP(direct): %v", err)
	}
	if resolveCalls != 1 || warpOB.udpCalls != 1 {
		t.Fatalf("ListenUDP(direct): resolveCalls=%d warpUDP=%d", resolveCalls, warpOB.udpCalls)
	}

	// Backward-compatible SetHostRouter works for both ResolveEgress and ResolveUserEgress.
	r.SetHostRouter(func(egress, host string) string {
		if host == "chatgpt.com" {
			return EgressWARP
		}
		return egress
	})
	if got := r.ResolveEgress(EgressDirect, "chatgpt.com"); got != EgressWARP {
		t.Fatalf("SetHostRouter ResolveEgress = %q, want warp", got)
	}
	if got := r.ResolveUserEgress(EgressDirect, "direct", "example.com"); got != EgressDirect {
		t.Fatalf("SetHostRouter ResolveUserEgress = %q, want direct", got)
	}
}
