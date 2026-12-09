package sshserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func setupPhase3Env(t *testing.T, maxFailures int) (*store.Store, *accounting.Manager, *Server) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "vextunnel.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{
		Store:            st,
		FlushInterval:    50 * time.Millisecond,
		MultiLoginPolicy: accounting.PolicyStrictReject,
	})
	acctCtx, acctCancel := context.WithCancel(context.Background())
	acct.Start(acctCtx)
	t.Cleanup(func() {
		acctCancel()
		_ = acct.Shutdown(context.Background())
	})

	limiter := security.NewAuthRateLimiter(maxFailures, 30*time.Second)
	rtr := router.New(router.Options{
		Dialer:       loopbackTestDialer{},
		BlockTorrent: true,
		IdleTimeout:  3 * time.Second,
	})

	srv, err := New(Options{
		HostKeyDir:        t.TempDir(),
		Authenticator:     NewSQLiteAuthenticator(st, acct),
		AuthRateLimiter:   limiter,
		Accounting:        acct,
		Router:            rtr,
		BlockTorrent:      true,
		KeepaliveInterval: -1,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}
	return st, acct, srv
}

func dialPipeSSH(t *testing.T, srv *Server, ctx context.Context, user, pass string, ip netip.Addr) (*ssh.Client, error) {
	t.Helper()
	cSide, sSide := newBufferedMemPipe()
	go srv.HandleConn(ctx, sSide, ip)

	cConn, chans, reqs, err := ssh.NewClientConn(cSide, "pipe", &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = cSide.Close()
		return nil, err
	}
	return ssh.NewClient(cConn, chans, reqs), nil
}

func TestPhase3SQLiteAuthAccountingQuotaMaxDevicesAndTorrent(t *testing.T) {
	t.Parallel()

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	st, acct, srv := setupPhase3Env(t, 5)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pass := "phase3-user-pass!"
	hash, err := store.HashPassword(pass)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	const quotaLimit = 16 * 1024
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "alice",
		PasswordHash: hash,
		MaxDevices:   1,
		QuotaBytes:   quotaLimit,
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	clientIP := netip.MustParseAddr("198.51.100.40")
	c1, err := dialPipeSSH(t, srv, ctx, "alice", pass, clientIP)
	if err != nil {
		t.Fatalf("first SSH login failed: %v", err)
	}
	defer c1.Close()

	// max_devices=1 rejects concurrent 2nd login.
	if c2, err := dialPipeSSH(t, srv, ctx, "alice", pass, netip.MustParseAddr("198.51.100.41")); err == nil {
		_ = c2.Close()
		t.Fatal("expected 2nd concurrent login to be rejected when max_devices=1")
	}

	// BitTorrent port 6881 must be rejected with ssh.Prohibited.
	if btPortConn, err := c1.Dial("tcp", "127.0.0.1:6881"); err == nil {
		_ = btPortConn.Close()
		t.Fatal("expected BitTorrent port 6881 to be rejected")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("port 6881 error = %v, want ssh.Prohibited", err)
		}
	}

	// BitTorrent peer-wire handshake over direct-tcpip must be dropped immediately.
	btConn, err := c1.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Dial echo for BitTorrent check: %v", err)
	}
	_, _ = btConn.Write([]byte(router.BitTorrentProtocolHeader + "00000000000000000000"))
	_ = btConn.SetReadDeadline(time.Now().Add(time.Second))
	btResp := make([]byte, 64)
	if n, err := btConn.Read(btResp); err == nil && n > 0 {
		t.Fatalf("expected BitTorrent stream to be dropped with 0 echo bytes, got %q", string(btResp[:n]))
	}
	_ = btConn.Close()

	// Normal traffic passes and exceeds 16 KiB quota, triggering auto-disconnect + DB flush.
	tc, err := c1.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Dial echo: %v", err)
	}
	payload := bytes.Repeat([]byte("V"), 20*1024)
	go func() {
		_, _ = tc.Write(payload)
	}()
	_, _ = io.Copy(io.Discard, tc)
	_ = tc.Close()

	// Wait for session unregister + flush to SQLite.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if acct.ActiveSessionCount("alice") == 0 {
			u, err := st.GetUser(ctx, "alice")
			if err == nil && u.UsedBytes >= quotaLimit {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	u, err := st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if u.UsedBytes < quotaLimit {
		t.Fatalf("UsedBytes = %d, want >= %d", u.UsedBytes, quotaLimit)
	}
	if acct.ActiveSessionCount("alice") != 0 {
		t.Fatalf("ActiveSessionCount = %d, want 0 after quota cut", acct.ActiveSessionCount("alice"))
	}

	// Exhausted user must be rejected on next login.
	if c3, err := dialPipeSSH(t, srv, ctx, "alice", pass, clientIP); err == nil {
		_ = c3.Close()
		t.Fatal("expected quota-exhausted user login to be rejected")
	}
}

func TestPhase3AuthRateLimiterBlocksBruteForce(t *testing.T) {
	t.Parallel()

	st, _, srv := setupPhase3Env(t, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pass := "valid-password"
	hash, _ := store.HashPassword(pass)
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "bob",
		PasswordHash: hash,
		MaxDevices:   1,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	attackerIP := netip.MustParseAddr("203.0.113.77")
	for i := 0; i < 3; i++ {
		if c, err := dialPipeSSH(t, srv, ctx, "bob", "wrong-password", attackerIP); err == nil {
			_ = c.Close()
			t.Fatal("expected wrong password to fail")
		}
	}

	// Even the valid password must now be rejected because attackerIP is banned.
	if c, err := dialPipeSSH(t, srv, ctx, "bob", pass, attackerIP); err == nil {
		_ = c.Close()
		t.Fatal("expected banned IP to be rejected even with valid password")
	}

	// A different IP can still log in cleanly.
	cleanIP := netip.MustParseAddr("203.0.113.88")
	c, err := dialPipeSSH(t, srv, ctx, "bob", pass, cleanIP)
	if err != nil {
		t.Fatalf("clean IP login failed: %v", err)
	}
	_ = c.Close()
}
