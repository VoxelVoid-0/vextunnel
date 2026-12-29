package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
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

type dripDeadlineConn struct {
	net.Conn
	deadlineArmed    atomic.Bool
	step             atomic.Uint64
	timeoutsInjected atomic.Int64
}

func (c *dripDeadlineConn) SetReadDeadline(t time.Time) error {
	c.deadlineArmed.Store(!t.IsZero())
	return c.Conn.SetReadDeadline(t)
}

func (c *dripDeadlineConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	seq := c.step.Add(1)
	if c.deadlineArmed.Load() && seq%2 == 0 {
		c.timeoutsInjected.Add(1)
		return 0, os.ErrDeadlineExceeded
	}
	limit := int((seq % 7) + 1)
	if len(p) > limit {
		p = p[:limit]
	}
	return c.Conn.Read(p)
}

func encodeTestMaskedWS(opcode byte, payload []byte, mask [4]byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	switch n := len(payload); {
	case n <= 125:
		buf.WriteByte(0x80 | byte(n))
	case n <= 65535:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(0x80 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	buf.Write(mask[:])
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	buf.Write(masked)
	return buf.Bytes()
}

func readServerWSStream(r io.Reader) (data []byte, pongs [][]byte, err error) {
	var out bytes.Buffer
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return out.Bytes(), pongs, nil
			}
			return out.Bytes(), pongs, err
		}
		opcode := hdr[0] & 0x0F
		length := uint64(hdr[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return out.Bytes(), pongs, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return out.Bytes(), pongs, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		body := make([]byte, int(length))
		if len(body) > 0 {
			if _, err := io.ReadFull(r, body); err != nil {
				return out.Bytes(), pongs, err
			}
		}
		switch opcode {
		case 0x02:
			out.Write(body)
		case 0x0A:
			pongs = append(pongs, body)
		case 0x08:
			return out.Bytes(), pongs, nil
		}
	}
}

func TestRelayStrictWSConnMidFrameStaleReadDeadline(t *testing.T) {
	t.Parallel()

	t.Run("concurrent downlink with deterministic mid-frame deadline retries", func(t *testing.T) {
		t.Parallel()

		r := New(Options{BlockTorrent: true, IdleTimeout: 2 * time.Second})
		clientApp, clientSide := tcpLoopbackPair(t)
		targetSide, targetApp := tcpLoopbackPair(t)

		drip := &dripDeadlineConn{Conn: clientSide}
		early := []byte("EARLY-DATA:")
		wsServer := ingress.NewStrictWSConn(drip, early)

		relayErrCh := make(chan error, 1)
		go func() {
			relayErrCh <- r.Relay(context.Background(), wsServer, targetSide)
		}()

		f1 := bytes.Repeat([]byte("short-ws-payload-"), 5) // 85B (<=125)
		f2 := make([]byte, 4096)                          // 16-bit (126)
		for i := range f2 {
			f2[i] = byte(i*29 + 7)
		}
		f3 := make([]byte, 65537) // 64-bit (127)
		for i := range f3 {
			f3[i] = byte(i*53 + 11)
		}
		var wantUp bytes.Buffer
		wantUp.Write(early)
		wantUp.Write(f1)
		wantUp.Write(f2)
		wantUp.Write(f3)

		var wantDown bytes.Buffer
		targetReadCh := make(chan []byte, 1)
		targetWriteErrCh := make(chan error, 1)
		go func() {
			got := make([]byte, wantUp.Len())
			_, _ = io.ReadFull(targetApp, got)
			targetReadCh <- got
		}()

		type clientRx struct {
			data  []byte
			pongs [][]byte
			err   error
		}
		clientRxCh := make(chan clientRx, 1)
		go func() {
			d, pongs, err := readServerWSStream(clientApp)
			clientRxCh <- clientRx{data: d, pongs: pongs, err: err}
		}()

		// Keep downlink active concurrently while uplink drips frames across timeouts.
		uplinkWritten := make(chan struct{})
		go func() {
			chunk := bytes.Repeat([]byte("DOWNLINK"), 16) // 128B
			for {
				select {
				case <-uplinkWritten:
					_ = targetApp.CloseWrite()
					targetWriteErrCh <- nil
					return
				default:
					wantDown.Write(chunk)
					if _, err := targetApp.Write(chunk); err != nil {
						targetWriteErrCh <- err
						return
					}
					time.Sleep(time.Millisecond)
				}
			}
		}()

		mask1 := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
		mask2 := [4]byte{0xCA, 0xFE, 0xBA, 0xBE}
		var wire bytes.Buffer
		wire.Write(encodeTestMaskedWS(0x02, f1, mask1))
		wire.Write(encodeTestMaskedWS(0x09, []byte("ping-one"), mask2))
		wire.Write(encodeTestMaskedWS(0x02, f2, mask1))
		wire.Write(encodeTestMaskedWS(0x09, []byte("ping-two"), mask2))
		wire.Write(encodeTestMaskedWS(0x02, f3, mask1))

		if _, err := clientApp.Write(wire.Bytes()); err != nil {
			t.Fatalf("clientApp.Write: %v", err)
		}
		gotUp := <-targetReadCh
		close(uplinkWritten)
		if err := <-targetWriteErrCh; err != nil {
			t.Fatalf("targetApp downlink write: %v", err)
		}
		rx := <-clientRxCh
		if _, err := clientApp.Write(encodeTestMaskedWS(0x08, []byte{0x03, 0xE8}, mask2)); err != nil {
			t.Fatalf("clientApp.Write close: %v", err)
		}
		_ = clientApp.CloseWrite()

		if err := <-relayErrCh; err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
		if !bytes.Equal(gotUp, wantUp.Bytes()) {
			t.Fatalf("uplink stream corrupted (got %dB, want %dB)", len(gotUp), wantUp.Len())
		}
		if rx.err != nil {
			t.Fatalf("client WS read error: %v", rx.err)
		}
		if !bytes.Equal(rx.data, wantDown.Bytes()) {
			t.Fatalf("downlink stream mismatch (got %dB, want %dB)", len(rx.data), wantDown.Len())
		}
		if len(rx.pongs) != 2 || string(rx.pongs[0]) != "ping-one" || string(rx.pongs[1]) != "ping-two" {
			t.Fatalf("unexpected pongs: %q", rx.pongs)
		}
		if injected := drip.timeoutsInjected.Load(); injected < 100 {
			t.Fatalf("injected %d mid-frame deadlines, want >= 100", injected)
		}
	})

	t.Run("real tcp4 socket stale ReadDeadline mid-frame expiry", func(t *testing.T) {
		t.Parallel()

		r := New(Options{BlockTorrent: true, IdleTimeout: 90 * time.Millisecond})
		clientApp, clientSide := tcpLoopbackPair(t)
		targetSide, targetApp := tcpLoopbackPair(t)

		wsServer := ingress.NewStrictWSConn(clientSide, nil)
		relayErrCh := make(chan error, 1)
		go func() {
			relayErrCh <- r.Relay(context.Background(), wsServer, targetSide)
		}()

		p1 := make([]byte, 64)
		for i := range p1 {
			p1[i] = byte('A' + (i % 26))
		}
		p2 := make([]byte, 512)
		for i := range p2 {
			p2[i] = byte(i*17 + 3)
		}
		wantUp := append(append([]byte(nil), p1...), p2...)

		targetReadCh := make(chan []byte, 1)
		go func() {
			got := make([]byte, len(wantUp))
			_, _ = io.ReadFull(targetApp, got)
			targetReadCh <- got
		}()

		type clientRx struct {
			data  []byte
			pongs [][]byte
			err   error
		}
		clientRxCh := make(chan clientRx, 1)
		go func() {
			d, pongs, err := readServerWSStream(clientApp)
			clientRxCh <- clientRx{data: d, pongs: pongs, err: err}
		}()

		stopHeartbeat := make(chan struct{})
		heartbeatDone := make(chan error, 1)
		var wantDown bytes.Buffer
		go func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			beat := []byte("HEARTBEAT-16BYTE")
			for {
				select {
				case <-stopHeartbeat:
					_ = targetApp.CloseWrite()
					heartbeatDone <- nil
					return
				case <-ticker.C:
					wantDown.Write(beat)
					if _, err := targetApp.Write(beat); err != nil {
						heartbeatDone <- err
						return
					}
				}
			}
		}()

		mask := [4]byte{0x71, 0x82, 0x93, 0xA4}
		w1 := encodeTestMaskedWS(0x02, p1, mask)                // 70B: 2 hdr + 4 mask + 64 body
		wPing := encodeTestMaskedWS(0x09, []byte("live"), mask) // 10B: 2 hdr + 4 mask + 4 body
		w2 := encodeTestMaskedWS(0x02, p2, mask)                // 520B: 2 hdr + 2 ext + 4 mask + 512 body
		wClose := encodeTestMaskedWS(0x08, []byte{0x03, 0xE8}, mask)

		// Split across mid-header (1B), mid-mask (4B), mid-payload, mid-Ping, and mid-ext-len (3B)
		// with 40ms pauses so real kernel TCP ReadDeadlines (90ms) expire mid-frame while downlink stays active.
		segments := [][]byte{
			w1[:1], w1[1:4], w1[4:30], w1[30:],
			wPing[:3], wPing[3:],
			w2[:3], w2[3:7], w2[7:250], w2[250:],
		}
		for _, seg := range segments {
			if _, err := clientApp.Write(seg); err != nil {
				t.Fatalf("clientApp.Write segment: %v", err)
			}
			time.Sleep(40 * time.Millisecond)
		}

		gotUp := <-targetReadCh
		close(stopHeartbeat)
		if err := <-heartbeatDone; err != nil {
			t.Fatalf("heartbeat write: %v", err)
		}
		rx := <-clientRxCh
		if _, err := clientApp.Write(wClose); err != nil {
			t.Fatalf("clientApp.Write close: %v", err)
		}
		_ = clientApp.CloseWrite()
		if err := <-relayErrCh; err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
		if !bytes.Equal(gotUp, wantUp) {
			t.Fatalf("real tcp4 uplink corrupted (got %dB, want %dB)", len(gotUp), len(wantUp))
		}
		if rx.err != nil {
			t.Fatalf("client WS read error: %v", rx.err)
		}
		if !bytes.Equal(rx.data, wantDown.Bytes()) {
			t.Fatalf("real tcp4 downlink mismatch (got %dB, want %dB)", len(rx.data), wantDown.Len())
		}
		if len(rx.pongs) != 1 || string(rx.pongs[0]) != "live" {
			t.Fatalf("unexpected pongs: %q", rx.pongs)
		}
	})
}
