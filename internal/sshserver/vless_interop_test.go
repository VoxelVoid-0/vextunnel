package sshserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestSSHProtocolEnforcementAndFirstUseActivation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ssh-vless.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	acct := accounting.NewManager(accounting.ManagerConfig{Store: st, MultiLoginPolicy: accounting.PolicyStrictReject})
	acct.Start(ctx)
	defer func() { _ = acct.Shutdown(context.Background()) }()

	hash, _ := security.HashPasswordArgon2id("secret123")
	if _, err := st.CreateUser(ctx, store.User{
		Username: "vless_only", PasswordHash: hash, Protocols: "vless_tcp,vless_ws", MaxDevices: 2,
	}); err != nil {
		t.Fatalf("CreateUser vless_only: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{
		Username: "ssh_first", PasswordHash: hash, Protocols: "ssh", MaxDevices: 2,
		StartAfterFirstUse: true, ExpiryDays: 10,
	}); err != nil {
		t.Fatalf("CreateUser ssh_first: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	limiter := security.NewAuthRateLimiter(2, 5*time.Minute)

	srv, err := New(Options{
		HostKeyDir:      t.TempDir(),
		Authenticator:   NewSQLiteAuthenticator(st, acct),
		AuthRateLimiter: limiter,
		Accounting:      acct,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	dialSSH := func(clientIP netip.Addr, user string) (ssh.Conn, <-chan *ssh.Request, error) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.HandleConn(ctx, c, clientIP)
		}()
		c2, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if err != nil {
			return nil, nil, err
		}
		cli, _, reqs, dialErr := ssh.NewClientConn(c2, ln.Addr().String(), &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.Password("secret123")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         2 * time.Second,
		})
		if dialErr != nil {
			_ = c2.Close()
			<-done
			return nil, nil, dialErr
		}
		return cli, reqs, nil
	}

	// 1. VLESS-only user must be denied SSH via ssh_session_denied without triggering ban.
	vlessIP := netip.MustParseAddr("198.51.100.77")
	for i := 0; i < 3; i++ {
		if _, _, dialErr := dialSSH(vlessIP, "vless_only"); dialErr == nil {
			t.Fatalf("vless_only user unexpectedly authenticated over SSH")
		}
	}
	if limiter.IsBanned(vlessIP) {
		t.Fatalf("vlessIP should NOT be banned on protocol denial")
	}

	// 2. SSH user with start_after_first_use must activate expires_at atomically.
	cli, reqs, dialErr := dialSSH(netip.MustParseAddr("198.51.100.78"), "ssh_first")
	if dialErr != nil {
		t.Fatalf("ssh_first login failed: %v", dialErr)
	}
	go ssh.DiscardRequests(reqs)
	_ = cli.Close()

	got, err := st.GetUser(ctx, "ssh_first")
	if err != nil || got.ExpiresAt.IsZero() {
		t.Fatalf("ssh_first start_after_first_use not activated: user=%+v err=%v", got, err)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "event=ssh_session_denied") {
		t.Fatalf("expected event=ssh_session_denied in logs:\n%s", logs)
	}
	if strings.Contains(logs, "event=ssh_auth_failed") {
		t.Fatalf("unexpected event=ssh_auth_failed in logs:\n%s", logs)
	}
	_ = errors.Is(ErrProtocolNotAllowed, ErrProtocolNotAllowed)
}
