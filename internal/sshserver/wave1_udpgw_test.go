package sshserver

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/udpgw"
)

func TestUDPGWStandardPortsAndDisabledBehavior(t *testing.T) {
	t.Parallel()

	echoAddr := startUDPEchoServer(t)
	gw := udpgw.New(udpgw.Options{ValidateTarget: allowLoopbackUDPTest})

	srv, err := New(Options{
		HostKeyDir:        t.TempDir(),
		Authenticator:     NewStaticAuthenticator(map[string]string{"alice": "pass1234"}),
		Router:            router.New(router.Options{Dialer: security.NewSafeDialer(2 * time.Second)}),
		UDPGWPort:         7400,
		UDPGWHandler:      gw,
		KeepaliveInterval: -1,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := dialPipeSSH(t, srv, ctx, "alice", "pass1234", netip.MustParseAddr("198.51.100.10"))
	if err != nil {
		t.Fatalf("dialPipeSSH: %v", err)
	}
	defer client.Close()

	for _, target := range []string{"127.0.0.1:7100", "127.0.0.1:7200", "127.0.0.1:7300", "localhost:7200", "127.0.0.1:7400"} {
		ch, err := client.Dial("tcp", target)
		if err != nil {
			t.Fatalf("client.Dial(%s): %v", target, err)
		}
		wire, err := udpgw.EncodeFrame(udpgw.Frame{
			ConID: 7, Addr: echoAddr.Addr(), Port: echoAddr.Port(), Payload: []byte("ping-" + target),
		})
		if err != nil {
			t.Fatalf("EncodeFrame: %v", err)
		}
		if _, err := ch.Write(wire); err != nil {
			t.Fatalf("ch.Write(%s): %v", target, err)
		}
		_ = ch.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := udpgw.ReadFrame(ch, nil)
		_ = ch.Close()
		if err != nil || string(resp.Payload) != "ping-"+target {
			t.Fatalf("UDPGW response on %s = (%+v, %v)", target, resp, err)
		}
	}

	if conn, err := client.Dial("tcp", "127.0.0.1:7301"); err == nil {
		_ = conn.Close()
		t.Fatal("expected 127.0.0.1:7301 to be rejected")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("127.0.0.1:7301 error = %v, want ssh.Prohibited", err)
		}
	}

	// With UDPGWHandler == nil, 127.0.0.1:7300 must be rejected.
	noUDSrv, err := New(Options{
		HostKeyDir:        t.TempDir(),
		Authenticator:     NewStaticAuthenticator(map[string]string{"alice": "pass1234"}),
		Router:            router.New(router.Options{Dialer: security.NewSafeDialer(2 * time.Second)}),
		UDPGWPort:         7300,
		KeepaliveInterval: -1,
	})
	if err != nil {
		t.Fatalf("sshserver.New noUDPGW: %v", err)
	}
	noUDClient, err := dialPipeSSH(t, noUDSrv, ctx, "alice", "pass1234", netip.MustParseAddr("198.51.100.11"))
	if err != nil {
		t.Fatalf("dialPipeSSH noUDPGW: %v", err)
	}
	defer noUDClient.Close()
	if conn, err := noUDClient.Dial("tcp", "127.0.0.1:7300"); err == nil {
		_ = conn.Close()
		t.Fatal("expected 127.0.0.1:7300 to be rejected when UDPGWHandler is nil")
	}
}
