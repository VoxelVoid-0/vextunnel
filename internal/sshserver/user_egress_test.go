package sshserver

import (
	"context"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type sshHermeticOutbound struct {
	name       string
	tcpTarget  string
	tcpCalls   atomic.Int32
	failClosed atomic.Bool
}

func (o *sshHermeticOutbound) Name() string { return o.name }

func (o *sshHermeticOutbound) DialTCP(ctx context.Context, _ string) (net.Conn, error) {
	o.tcpCalls.Add(1)
	if o.failClosed.Load() {
		return nil, warp.ErrUnavailable
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", o.tcpTarget)
}

func (o *sshHermeticOutbound) ListenUDP(_ context.Context) (router.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

func TestSSHMultiUserEgressLiveSwitchAndFailClosed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, acceptErr := echoLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ssh_egress.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	acct := accounting.NewManager(accounting.Options{
		Store:               st,
		MultiLoginPolicy:    accounting.PolicyStrictReject,
		ExpiryCheckInterval: 50 * time.Millisecond,
	})
	acct.Start(ctx)
	defer func() { _ = acct.Shutdown(context.Background()) }()

	hash, err := security.HashPasswordArgon2id("secret123")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	for _, u := range []store.User{
		{Username: "u_direct", PasswordHash: hash, Protocols: "ssh", MaxDevices: 4, EgressMode: store.EgressModeDirect},
		{Username: "u_warp", PasswordHash: hash, Protocols: "ssh", MaxDevices: 4, EgressMode: store.EgressModeWARP},
		{Username: "u_ai", PasswordHash: hash, Protocols: "ssh", MaxDevices: 4, EgressMode: store.EgressModeAIStreaming},
	} {
		if _, err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s): %v", u.Username, err)
		}
	}

	directOB := &sshHermeticOutbound{name: router.EgressDirect, tcpTarget: echoAddr}
	warpOB := &sshHermeticOutbound{name: router.EgressWARP, tcpTarget: echoAddr}

	warpMgr := warp.NewManager(nil, nil)
	defer warpMgr.Close()
	priv, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	applyWARP := func(enabled bool, mode warp.RoutingMode) {
		t.Helper()
		if err := warpMgr.ApplyConfig(ctx, warp.Config{
			Enabled:        enabled,
			RoutingMode:    mode,
			Source:         warp.SourceManual,
			PrivateKey:     priv,
			Endpoint:       "162.159.192.1:2408",
			IPv4:           "172.16.0.2",
			CustomDomains:  []string{"custom.ssh.example"},
			ExcludeDomains: []string{"drive.google.com"},
		}); err != nil {
			t.Fatalf("ApplyConfig: %v", err)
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

	udpgwCap := &egressCaptureUDPGW{}
	srv, err := New(Options{
		HostKeyDir:    t.TempDir(),
		Authenticator: NewSQLiteAuthenticator(st, acct),
		Accounting:    acct,
		Router:        rtr,
		BlockTorrent:  true,
		UDPGWPort:     7300,
		UDPGWHandler:  udpgwCap,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	dialSSH := func(username, inboundEgress string) (*ssh.Client, <-chan struct{}) {
		t.Helper()
		sshLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen ssh: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = sshLn.Close() }()
			s, acceptErr := sshLn.Accept()
			if acceptErr != nil {
				return
			}
			srv.HandleConnWithInboundAndEgress(ctx, s, netip.MustParseAddr("198.51.100.91"), "ssh-shared", inboundEgress)
		}()
		raw, err := net.DialTimeout("tcp4", sshLn.Addr().String(), 2*time.Second)
		if err != nil {
			_ = sshLn.Close()
			t.Fatalf("Dial ssh(%s): %v", username, err)
		}
		cliConn, chans, reqs, err := ssh.NewClientConn(raw, sshLn.Addr().String(), &ssh.ClientConfig{
			User:            username,
			Auth:            []ssh.AuthMethod{ssh.Password("secret123")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
		if err != nil {
			_ = raw.Close()
			t.Fatalf("NewClientConn(%s): %v", username, err)
		}
		return ssh.NewClient(cliConn, chans, reqs), done
	}

	checkEcho := func(cli *ssh.Client, target string) {
		t.Helper()
		ch, err := cli.Dial("tcp", target)
		if err != nil {
			t.Fatalf("Dial(%s): %v", target, err)
		}
		defer func() { _ = ch.Close() }()
		_, _ = ch.Write([]byte("ok"))
		got := make([]byte, 2)
		if _, err := io.ReadFull(ch, got); err != nil || string(got) != "ok" {
			t.Fatalf("echo(%s) = (%q, %v)", target, got, err)
		}
	}

	checkUDPGW := func(cli *ssh.Client, wantEgress string) {
		t.Helper()
		ch, err := cli.Dial("tcp", "127.0.0.1:7300")
		if err != nil {
			t.Fatalf("UDPGW dial: %v", err)
		}
		got, _ := io.ReadAll(ch)
		_ = ch.Close()
		if string(got) != "egress:"+wantEgress {
			t.Fatalf("UDPGW egress = %q, want %q", got, "egress:"+wantEgress)
		}
	}

	// 1. u_direct on shared "direct" inbound bypasses global routing_mode="all" for TCP & UDPGW,
	//    then live-switches to "warp" WITHOUT disconnecting the active SSH session!
	cliDirect, doneDirect := dialSSH("u_direct", router.EgressDirect)
	checkEcho(cliDirect, "chatgpt.com:443")
	checkUDPGW(cliDirect, router.EgressDirect)
	if directOB.tcpCalls.Load() != 1 || warpOB.tcpCalls.Load() != 0 {
		t.Fatalf("u_direct under global all: direct=%d warp=%d, want (1, 0)", directOB.tcpCalls.Load(), warpOB.tcpCalls.Load())
	}

	// Live egress_mode switch on open SSH connection (zero kick!).
	acct.SetUserEgressMode("u_direct", store.EgressModeWARP)
	if acct.ActiveSessionCount("u_direct") != 1 {
		t.Fatal("active SSH session was kicked on live SetUserEgressMode")
	}
	checkEcho(cliDirect, "example.com:443")
	checkUDPGW(cliDirect, router.EgressWARP)
	if warpOB.tcpCalls.Load() != 1 || directOB.tcpCalls.Load() != 1 {
		t.Fatalf("after live switch to warp: direct=%d warp=%d, want (1, 1)", directOB.tcpCalls.Load(), warpOB.tcpCalls.Load())
	}
	_ = cliDirect.Close()
	<-doneDirect
	// Restore u_direct in RAM for inbound "warp" immunity test.
	acct.SetUserEgressMode("u_direct", store.EgressModeDirect)

	// 2. Inbound "warp" hard override immunity: u_direct on inbound "warp" cannot downgrade.
	cliWarpIn, doneWarpIn := dialSSH("u_direct", router.EgressWARP)
	checkEcho(cliWarpIn, "drive.google.com:443")
	checkUDPGW(cliWarpIn, router.EgressWARP)
	if warpOB.tcpCalls.Load() != 2 || directOB.tcpCalls.Load() != 1 {
		t.Fatalf("inbound warp immunity failed: direct=%d warp=%d, want (1, 2)", directOB.tcpCalls.Load(), warpOB.tcpCalls.Load())
	}
	_ = cliWarpIn.Close()
	<-doneWarpIn

	// 3. Disable WARP: u_warp fails closed; u_ai fails closed on matched domains, allows excluded/unmatched via direct.
	applyWARP(false, warp.RoutingModeInbounds)
	dBefore := directOB.tcpCalls.Load()

	cliWarp, doneWarp := dialSSH("u_warp", router.EgressDirect)
	if _, err := cliWarp.Dial("tcp", "example.com:443"); err == nil {
		t.Fatal("u_warp should fail closed when WARP is disabled")
	}
	checkUDPGW(cliWarp, router.EgressWARP)
	_ = cliWarp.Close()
	<-doneWarp

	cliAI, doneAI := dialSSH("u_ai", router.EgressDirect)
	if _, err := cliAI.Dial("tcp", "chatgpt.com:443"); err == nil {
		t.Fatal("u_ai matched built-in domain should fail closed when WARP is disabled")
	}
	if _, err := cliAI.Dial("tcp", "app.custom.ssh.example:443"); err == nil {
		t.Fatal("u_ai matched custom domain should fail closed when WARP is disabled")
	}
	if directOB.tcpCalls.Load() != dBefore {
		t.Fatalf("fail-closed SSH channels leaked to directOB: before=%d after=%d", dBefore, directOB.tcpCalls.Load())
	}
	checkEcho(cliAI, "drive.google.com:443")
	checkEcho(cliAI, "example.com:443")
	checkUDPGW(cliAI, router.EgressDirect)
	if directOB.tcpCalls.Load() != dBefore+2 {
		t.Fatalf("u_ai excluded/unmatched direct count = %d, want %d", directOB.tcpCalls.Load(), dBefore+2)
	}
	_ = cliAI.Close()
	<-doneAI
}
