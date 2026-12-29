package sshserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
)

type sshTestOutbound struct {
	name     string
	tcpCalls atomic.Int32
}

func (o *sshTestOutbound) Name() string { return o.name }

func (o *sshTestOutbound) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	o.tcpCalls.Add(1)
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", address)
}

func (o *sshTestOutbound) ListenUDP(_ context.Context) (router.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

type egressCaptureUDPGW struct {
	gotEgress atomic.Value
}

func (h *egressCaptureUDPGW) ServeChannel(_ context.Context, ch io.ReadWriteCloser) error {
	h.gotEgress.Store("legacy-no-egress")
	_ = ch.Close()
	return nil
}

func (h *egressCaptureUDPGW) ServeChannelWithEgress(_ context.Context, ch io.ReadWriteCloser, egress string) error {
	h.gotEgress.Store(egress)
	_, _ = ch.Write([]byte("egress:" + egress))
	_ = ch.Close()
	return nil
}

func TestSSHEgressPlumbingAndPreDialTorrentLog(t *testing.T) {
	t.Parallel()

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	customOB := &sshTestOutbound{name: "warp"}
	rtr := router.New(router.Options{
		BlockTorrent:      true,
		ExtraBlockedPorts: []int{25565},
		Outbounds: map[string]router.Outbound{
			"warp": customOB,
		},
	})

	udpgwCap := &egressCaptureUDPGW{}
	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	srv, err := New(Options{
		HostKeyDir:    t.TempDir(),
		Authenticator: NewStaticAuthenticator(map[string]string{"alice": "pass123"}),
		Router:        rtr,
		BlockTorrent:  true,
		UDPGWPort:     7300,
		UDPGWHandler:  udpgwCap,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	sshLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ssh: %v", err)
	}
	defer func() { _ = sshLn.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, acceptErr := sshLn.Accept()
		if acceptErr != nil {
			return
		}
		srv.HandleConnWithInboundAndEgress(context.Background(), c, netip.MustParseAddr("198.51.100.90"), "warp-in", "warp")
	}()

	raw, err := net.DialTimeout("tcp4", sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial ssh: %v", err)
	}
	cliConn, chans, reqs, err := ssh.NewClientConn(raw, sshLn.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pass123")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	client := ssh.NewClient(cliConn, chans, reqs)
	defer func() { _ = client.Close() }()

	// 1) Normal direct-tcpip routes through custom "warp" Outbound.
	ch, err := client.Dial("tcp", echoAddr.String())
	if err != nil {
		t.Fatalf("direct-tcpip dial over warp failed: %v", err)
	}
	_, _ = ch.Write([]byte("hello-warp"))
	buf := make([]byte, len("hello-warp"))
	if _, err := io.ReadFull(ch, buf); err != nil || string(buf) != "hello-warp" {
		t.Fatalf("echo got (%q, %v), want hello-warp", buf, err)
	}
	_ = ch.Close()
	if customOB.tcpCalls.Load() != 1 {
		t.Fatalf("customOB tcpCalls = %d, want 1", customOB.tcpCalls.Load())
	}

	// 2) Torrent port 6881 rejected with ssh.Prohibited + emits event=torrent_blocked.
	if _, err := client.Dial("tcp", "93.184.216.34:6881"); err == nil {
		t.Fatal("expected direct-tcpip to port 6881 to be rejected")
	}
	// 3) ExtraBlockedPorts 25565 rejected before hitting customOB.
	if _, err := client.Dial("tcp", "93.184.216.34:25565"); err == nil {
		t.Fatal("expected direct-tcpip to extra blocked port 25565 to be rejected")
	}
	if customOB.tcpCalls.Load() != 1 {
		t.Fatalf("blocked ports should not dial Outbound: tcpCalls=%d, want 1", customOB.tcpCalls.Load())
	}

	// 4) UDPGW channel forwards egress="warp" via ServeChannelWithEgress.
	udpCh, err := client.Dial("tcp", "127.0.0.1:7300")
	if err != nil {
		t.Fatalf("dial udpgw channel: %v", err)
	}
	got, _ := io.ReadAll(udpCh)
	_ = udpCh.Close()
	if string(got) != "egress:warp" {
		t.Fatalf("udpgw channel returned %q, want egress:warp", got)
	}
	if gotEgress, _ := udpgwCap.gotEgress.Load().(string); gotEgress != "warp" {
		t.Fatalf("udpgwCap got egress=%q, want warp", gotEgress)
	}

	_ = client.Close()
	<-done

	logs := logBuf.String()
	if !strings.Contains(logs, "event=torrent_blocked") || !strings.Contains(logs, "egress=warp") {
		t.Fatalf("expected event=torrent_blocked with egress=warp in logs:\n%s", logs)
	}
}
