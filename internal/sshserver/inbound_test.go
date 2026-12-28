package sshserver

import (
	"context"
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

func TestSSHAntiPortHoppingAndFail2banSeparation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ssh-inbound.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	acct := accounting.NewManager(accounting.ManagerConfig{Store: st, MultiLoginPolicy: accounting.PolicyStrictReject})
	acct.Start(ctx)
	defer func() { _ = acct.Shutdown(context.Background()) }()

	hash, err := security.HashPasswordArgon2id("goodpass123")
	if err != nil {
		t.Fatalf("HashPasswordArgon2id: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{
		Username:           "ssh_bound",
		PasswordHash:       hash,
		Protocols:          "ssh",
		AllowedInbounds:    "game-8443",
		MaxDevices:         2,
		StartAfterFirstUse: true,
		ExpiryDays:         10,
	}); err != nil {
		t.Fatalf("CreateUser ssh_bound: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "ssh_any",
		PasswordHash: hash,
		Protocols:    "ssh",
		MaxDevices:   2,
	}); err != nil {
		t.Fatalf("CreateUser ssh_any: %v", err)
	}

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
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

	dialSSH := func(clientIP netip.Addr, inboundID, user, pass string, useLegacy bool) (ssh.Conn, <-chan *ssh.Request, <-chan struct{}, error) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			if useLegacy {
				srv.HandleConn(ctx, c, clientIP)
			} else {
				srv.HandleConnWithInbound(ctx, c, clientIP, inboundID)
			}
		}()
		raw, dialErr := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if dialErr != nil {
			return nil, nil, done, dialErr
		}
		cli, _, reqs, err := ssh.NewClientConn(raw, ln.Addr().String(), &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.Password(pass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         2 * time.Second,
		})
		if err != nil {
			_ = raw.Close()
			<-done
			return nil, nil, done, err
		}
		return cli, reqs, done, nil
	}

	// 1. Valid password + disallowed inbound must fail WITHOUT banning IP or activating first-use expiry.
	validIP := netip.MustParseAddr("198.51.100.81")
	for i := 0; i < 3; i++ {
		if _, _, _, err := dialSSH(validIP, "wss-443", "ssh_bound", "goodpass123", false); err == nil {
			t.Fatalf("ssh_bound unexpectedly authenticated on disallowed inbound wss-443")
		}
	}
	if _, _, _, err := dialSSH(validIP, "", "ssh_bound", "goodpass123", true); err == nil {
		t.Fatalf("ssh_bound unexpectedly authenticated via legacy HandleConn (empty inbound)")
	}
	if limiter.IsBanned(validIP) {
		t.Fatalf("validIP should NOT be banned on inbound policy denial")
	}
	if acct.ActiveSessionCount("ssh_bound") != 0 {
		t.Fatalf("expected 0 sessions for ssh_bound after denial")
	}
	uBefore, err := st.GetUser(ctx, "ssh_bound")
	if err != nil || !uBefore.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use must NOT activate on inbound denial: user=%+v err=%v", uBefore, err)
	}

	// 2. Wrong password on any inbound MUST still call RecordFailure and trigger fail2ban log event.
	badIP := netip.MustParseAddr("198.51.100.82")
	for i := 0; i < 2; i++ {
		if _, _, _, err := dialSSH(badIP, "wss-443", "ssh_bound", "wrongpass", false); err == nil {
			t.Fatalf("wrong password unexpectedly succeeded")
		}
	}
	if !limiter.IsBanned(badIP) {
		t.Fatalf("badIP should be banned after 2 wrong passwords")
	}

	// 3. Valid password + allowed inbound succeeds, records InboundID in accounting, and activates first-use expiry.
	cli, reqs, done, err := dialSSH(validIP, "game-8443", "ssh_bound", "goodpass123", false)
	if err != nil {
		t.Fatalf("ssh_bound login on allowed inbound game-8443 failed: %v", err)
	}
	go ssh.DiscardRequests(reqs)

	active := acct.ActiveSessions()
	if len(active) != 1 || active[0].InboundID != "game-8443" || active[0].Proto != accounting.ProtoSSH {
		t.Fatalf("active sessions = %+v, want 1 ssh session on game-8443", active)
	}
	_ = cli.Close()
	<-done

	uAfter, err := st.GetUser(ctx, "ssh_bound")
	if err != nil || uAfter.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use did not activate on allowed inbound: user=%+v err=%v", uAfter, err)
	}

	// 4. Unrestricted user remains 100% compatible with legacy HandleConn.
	cliAny, reqsAny, doneAny, err := dialSSH(validIP, "", "ssh_any", "goodpass123", true)
	if err != nil {
		t.Fatalf("ssh_any legacy HandleConn failed: %v", err)
	}
	go ssh.DiscardRequests(reqsAny)
	_ = cliAny.Close()
	<-doneAny

	logs := logBuf.String()
	for _, want := range []string{
		"event=ssh_session_denied",
		ErrInboundNotAllowed.Error(),
		"inbound=wss-443",
		"event=ssh_auth_failed",
		"ip=" + badIP.String(),
		"event=ssh_auth_succeeded",
		"inbound=game-8443",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("missing %q in logs:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "event=ssh_auth_failed reason=\"sshserver: authentication failed\" ip="+validIP.String()) {
		t.Fatalf("unexpected ssh_auth_failed for validIP:\n%s", logs)
	}
}
