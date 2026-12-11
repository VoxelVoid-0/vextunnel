package sshserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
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

func TestDummyNoopSessionChannelLimitsAndCleanup(t *testing.T) {
	t.Parallel()

	srv, err := New(Options{
		HostKeyDir:        t.TempDir(),
		Authenticator:     NewStaticAuthenticator(map[string]string{"alice": "pass1234"}),
		KeepaliveInterval: -1,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	cSide, sSide := newBufferedMemPipe()
	defer cSide.Close()
	defer sSide.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(ctx, sSide, netip.MustParseAddr("198.51.100.10"))
	}()

	cConn, chans, reqs, err := ssh.NewClientConn(cSide, "pipe", &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pass1234")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	client := ssh.NewClient(cConn, chans, reqs)

	// Open up to 2 concurrent dummy "session" channels (keep StdinPipe open so EOF is not sent early).
	s1, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession #1: %v", err)
	}
	s1Stdin, err := s1.StdinPipe()
	if err != nil {
		t.Fatalf("s1.StdinPipe: %v", err)
	}
	if err := s1.Setenv("LANG", "en_US.UTF-8"); err != nil {
		t.Fatalf("Setenv: %v", err)
	}
	if err := s1.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := s1.WindowChange(40, 120); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	if err := s1.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if _, err := io.WriteString(s1Stdin, "ignored stdin payload\n"); err != nil {
		t.Fatalf("write s1Stdin: %v", err)
	}

	for _, reqName := range []string{"x11-req", "auth-agent-req@openssh.com", "unknown-custom-req"} {
		if ok, err := s1.SendRequest(reqName, true, nil); err != nil || ok {
			t.Fatalf("SendRequest(%q) = (%v, %v), want (false, nil)", reqName, ok, err)
		}
	}

	s2, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession #2: %v", err)
	}
	s2Stdin, err := s2.StdinPipe()
	if err != nil {
		t.Fatalf("s2.StdinPipe: %v", err)
	}
	if err := s2.Shell(); err != nil {
		t.Fatalf("s2.Shell: %v", err)
	}

	// 3rd concurrent "session" channel must fail with ssh.ResourceShortage.
	if _, _, err := cConn.OpenChannel("session", nil); err == nil {
		t.Fatal("expected 3rd concurrent session to be rejected")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.ResourceShortage {
			t.Fatalf("3rd session error = %v, want ssh.ResourceShortage", err)
		}
	}

	// Closing s2 frees a slot; verify exec and subsystem are rejected over the wire.
	_ = s2Stdin.Close()
	_ = s2.Close()

	var sExec *ssh.Session
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sExec, err = client.NewSession()
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("NewSession after s2 close: %v", err)
	}
	if err := sExec.Run("id"); err == nil {
		t.Fatal("expected exec to be rejected on dummy session")
	}
	_ = sExec.Close()

	var sSub *ssh.Session
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sSub, err = client.NewSession()
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("NewSession for subsystem check: %v", err)
	}
	if err := sSub.RequestSubsystem("sftp"); err == nil {
		t.Fatal("expected sftp subsystem to be rejected on dummy session")
	}
	_ = sSub.Close()

	// Unsupported channel types must fail with ssh.Prohibited.
	if _, _, err := cConn.OpenChannel("forwarded-tcpip", nil); err == nil {
		t.Fatal("expected forwarded-tcpip to be rejected")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("forwarded-tcpip error = %v, want ssh.Prohibited", err)
		}
	}

	_ = s2.Close()
	// Cancel connection context while s1 is still open and ensure HandleConn exits cleanly.
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleConn did not exit cleanly after context cancellation with active dummy session")
	}
	_ = client.Close()
}

func TestAuthFailureVsSessionDeniedLogsAndRateLimiter(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "auth-logs.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	acct := accounting.NewManager(accounting.Options{
		Store:            st,
		MultiLoginPolicy: accounting.PolicyStrictReject,
		Logger:           logger,
	})
	limiter := security.NewAuthRateLimiter(2, 30*time.Second)

	srv, err := New(Options{
		HostKeyDir:        t.TempDir(),
		Authenticator:     NewSQLiteAuthenticator(st, acct),
		AuthRateLimiter:   limiter,
		Accounting:        acct,
		KeepaliveInterval: -1,
		Logger:            logger,
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	pass := "valid-secret!"
	hash, err := store.HashPassword(pass)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	create := func(name, status string, quota int64, exp time.Time) {
		if _, err := st.CreateUser(ctx, store.User{
			Username:     name,
			PasswordHash: hash,
			Status:       status,
			QuotaBytes:   quota,
			MaxDevices:   1,
			ExpiresAt:    exp,
		}); err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
	}
	create("locked_u", store.StatusLocked, 0, time.Time{})
	create("expired_u", store.StatusActive, 0, time.Now().UTC().Add(-time.Hour))
	create("quota_u", store.StatusActive, 100, time.Time{})
	if err := st.AddUsageBatch(ctx, []store.UsageDelta{{Username: "quota_u", UpBytes: 100}}); err != nil {
		t.Fatalf("AddUsageBatch: %v", err)
	}
	create("busy_u", store.StatusActive, 0, time.Time{})

	// Hold one active session for busy_u.
	activeClient, err := dialPipeSSH(t, srv, ctx, "busy_u", pass, netip.MustParseAddr("198.51.100.1"))
	if err != nil {
		t.Fatalf("initial busy_u login: %v", err)
	}
	defer activeClient.Close()

	// Valid passwords denied by policy from policyIP must emit ssh_session_denied and NEVER ban policyIP.
	policyIP := netip.MustParseAddr("198.51.100.50")
	for _, uname := range []string{"locked_u", "expired_u", "quota_u", "busy_u"} {
		if c, err := dialPipeSSH(t, srv, ctx, uname, pass, policyIP); err == nil {
			_ = c.Close()
			t.Fatalf("expected %s login to be denied", uname)
		}
	}
	if limiter.IsBanned(policyIP) {
		t.Fatal("policy denials must not trigger IP rate-limit ban")
	}

	logs := logBuf.String()
	if strings.Contains(logs, "event=ssh_auth_failed") {
		t.Fatalf("unexpected ssh_auth_failed in policy denial logs:\n%s", logs)
	}
	if strings.Count(logs, "event=ssh_session_denied") != 4 {
		t.Fatalf("expected 4 ssh_session_denied events, got:\n%s", logs)
	}

	// Bad credentials from badIP must emit ssh_auth_failed and trigger ban after 2 failures.
	badIP := netip.MustParseAddr("203.0.113.99")
	for i := 0; i < 2; i++ {
		if c, err := dialPipeSSH(t, srv, ctx, "busy_u", "wrong-pass", badIP); err == nil {
			_ = c.Close()
			t.Fatal("expected wrong password failure")
		}
	}
	if !limiter.IsBanned(badIP) {
		t.Fatal("expected badIP to be banned after wrong password failures")
	}
	if c, err := dialPipeSSH(t, srv, ctx, "busy_u", pass, badIP); err == nil {
		_ = c.Close()
		t.Fatal("expected banned IP login to fail")
	}
	if got := strings.Count(logBuf.String(), "event=ssh_auth_failed"); got != 3 {
		t.Fatalf("ssh_auth_failed count = %d, want 3 (2 bad pass + 1 rate_limited):\n%s", got, logBuf.String())
	}
}
