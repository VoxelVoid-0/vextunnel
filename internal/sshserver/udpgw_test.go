package sshserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/udpgw"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func allowLoopbackUDPTest(ip netip.Addr, port uint16) error {
	if security.IsBlockedUDPPort(port) {
		return security.ErrBlockedPort
	}
	if ip.Unmap() == netip.MustParseAddr("127.0.0.1") {
		return nil
	}
	return security.ValidateUDPTarget(ip, port)
}

func startUDPEchoServer(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP echo: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, remote, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], remote)
		}
	}()

	ap := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func TestEndToEndIngressSSHEmbeddedUDPGWAndSSRFGuard(t *testing.T) {
	t.Parallel()

	echoAddr := startUDPEchoServer(t)

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	gw := udpgw.New(udpgw.Options{
		ValidateTarget: allowLoopbackUDPTest,
		Logger:         logger,
	})

	const secretPass = "s3cr3t-vextunnel-pass!"
	sshSrv, err := New(Options{
		HostKeyDir:    t.TempDir(),
		Authenticator: NewStaticAuthenticator(map[string]string{"alice": secretPass}),
		Dialer:        security.NewSafeDialer(2 * time.Second),
		UDPGWPort:     7300,
		UDPGWHandler:  gw,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	ingSrv, err := ingress.NewServer(ingress.Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     3 * time.Second,
		AutoDetectTimeout:  120 * time.Millisecond,
		Logger:             logger,
		Handler: func(ctx context.Context, conn net.Conn, meta ingress.ConnMeta) {
			sshSrv.HandleConn(ctx, conn, meta.ClientIP)
		},
	})
	if err != nil {
		t.Fatalf("ingress.NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ingSrv.Listen(ctx); err != nil {
		t.Fatalf("ingress.Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- ingSrv.Serve(ctx) }()

	ingAddr := ingSrv.Addrs()[0].String()

	// 1. Trigger auth failure log check.
	const badPass = "wrong-secret-attempt"
	badConn := dialAndHandshakeAndroidSplit(t, ingAddr)
	_, _, _, err = ssh.NewClientConn(badConn, ingAddr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password(badPass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	_ = badConn.Close()
	if err == nil {
		t.Fatal("expected auth failure")
	}

	// 2. Authenticate and verify direct-tcpip 127.0.0.1:7300 + localhost:7300 -> UDPGW.
	rawConn := dialAndHandshakeAndroidSplit(t, ingAddr)
	cConn, chans, reqs, err := ssh.NewClientConn(rawConn, ingAddr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password(secretPass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	client := ssh.NewClient(cConn, chans, reqs)

	for _, udpgwTarget := range []string{"127.0.0.1:7300", "localhost:7300"} {
		ch, err := client.Dial("tcp", udpgwTarget)
		if err != nil {
			t.Fatalf("client.Dial(%s): %v", udpgwTarget, err)
		}

		reqWire, err := udpgw.EncodeFrame(udpgw.Frame{
			ConID:   101,
			Addr:    echoAddr.Addr(),
			Port:    echoAddr.Port(),
			Payload: []byte("udpgw-e2e-ping"),
		})
		if err != nil {
			t.Fatalf("udpgw.EncodeFrame: %v", err)
		}
		if _, err := ch.Write(reqWire); err != nil {
			t.Fatalf("ch.Write(%s): %v", udpgwTarget, err)
		}

		_ = ch.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := udpgw.ReadFrame(ch, nil)
		if err != nil {
			t.Fatalf("udpgw.ReadFrame(%s): %v", udpgwTarget, err)
		}
		if resp.ConID != 101 || resp.Addr != echoAddr.Addr() || resp.Port != echoAddr.Port() ||
			string(resp.Payload) != "udpgw-e2e-ping" {
			t.Fatalf("unexpected UDPGW echo response on %s: %+v", udpgwTarget, resp)
		}
		_ = ch.Close()
	}

	// 3. Other loopback targets must STILL be rejected by SafeDialer.
	for _, blocked := range []string{"127.0.0.1:7301", "127.0.0.1:22"} {
		conn, err := client.Dial("tcp", blocked)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected %s to be rejected", blocked)
		}
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("target %s error = %v, want ssh.Prohibited", blocked, err)
		}
	}

	_ = client.Close()
	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ingress.Serve: %v", err)
	}

	// 4. Verify structured auth logs contain username/IP and never passwords.
	logs := logBuf.String()
	for _, want := range []string{"event=ssh_auth_failed", "event=ssh_auth_succeeded", "username=alice", "ip=127.0.0.1"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}
	for _, secret := range []string{secretPass, badPass} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked secret password %q", secret)
		}
	}
}
