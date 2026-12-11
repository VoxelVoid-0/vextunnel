package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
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
		{
			name:   "single write handshake",
			chunks: [][]byte{append([]byte(BitTorrentProtocolHeader), []byte("1234567890")...)},
		},
		{
			name:   "split writes handshake",
			chunks: [][]byte{[]byte("\x13"), []byte("BitT"), []byte("orrent "), []byte("protocolPEERID")},
		},
		{
			name:   "http announce tracker",
			chunks: [][]byte{[]byte("GET /announce?info_hash=%aa%bb&peer_id=1 HTTP/1.1\r\nHost: tracker.example\r\n\r\n")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clientApp, clientSide := net.Pipe()
			targetSide, targetApp := net.Pipe()
			defer clientApp.Close()
			defer targetApp.Close()

			targetReceived := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(targetApp)
				targetReceived <- b
			}()

			relayErrCh := make(chan error, 1)
			go func() {
				relayErrCh <- r.Relay(context.Background(), clientSide, targetSide)
			}()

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
		{
			name:   "normal HTTP GET",
			chunks: [][]byte{[]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")},
		},
		{
			name:   "TLS ClientHello",
			chunks: [][]byte{[]byte{0x16, 0x03, 0x01, 0x00, 0x2f, 'h', 'e', 'l', 'l', 'o'}},
		},
		{
			name:   "0x13 prefix non-bittorrent",
			chunks: [][]byte{[]byte("\x13Bit"), []byte("Coin-Protocol-Hello")},
		},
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
