package vless

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestVLESSAntiPortHoppingTCPAndWS(t *testing.T) {
	t.Parallel()
	fix := newTestFixture(t, 2, true)
	ctx := context.Background()

	hash, err := security.HashPasswordArgon2id("vlesspass")
	if err != nil {
		t.Fatalf("HashPasswordArgon2id: %v", err)
	}
	boundUser, err := fix.st.CreateUser(ctx, store.User{
		Username:           "vless_bound",
		PasswordHash:       hash,
		MaxDevices:         2,
		Protocols:          "vless_tcp,vless_ws",
		AllowedInbounds:    "game-8443",
		StartAfterFirstUse: true,
		ExpiryDays:         7,
	})
	if err != nil {
		t.Fatalf("CreateUser bound: %v", err)
	}
	unrestrictedUser, err := fix.st.CreateUser(ctx, store.User{
		Username:     "vless_any",
		PasswordHash: hash,
		MaxDevices:   2,
		Protocols:    "vless_tcp,vless_ws",
	})
	if err != nil {
		t.Fatalf("CreateUser any: %v", err)
	}

	echoPort := uint16(fix.echo.Addr().(*net.TCPAddr).Port)
	boundUUID, err := store.ParseUUID(boundUser.UUID)
	if err != nil {
		t.Fatalf("ParseUUID bound: %v", err)
	}
	anyUUID, err := store.ParseUUID(unrestrictedUser.UUID)
	if err != nil {
		t.Fatalf("ParseUUID any: %v", err)
	}
	clientIP := netip.MustParseAddr("198.51.100.44")

	// 1. Disallowed inbounds (TCP + WS + legacy empty inbound) MUST close with 0 bytes,
	// zero sessions, no start_after_first_use activation, and zero rateLimiter penalties.
	disallowedCases := []struct {
		proto     accounting.SessionProto
		inboundID string
	}{
		{accounting.ProtoVLESSTCP, "wss-443"},
		{accounting.ProtoVLESSWS, "plain-8080"},
		{accounting.ProtoVLESSTCP, "wss-443"},
		{accounting.ProtoVLESSWS, ""},
	}
	for _, tc := range disallowedCases {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if tc.inboundID == "" {
				fix.srv.HandleStream(ctx, c2, clientIP, tc.proto)
			} else {
				fix.srv.HandleStreamWithInbound(ctx, c2, clientIP, tc.proto, tc.inboundID)
			}
		}()

		hdr := buildVLESSRequest(boundUUID, nil, CmdTCP, echoPort, AtypIPv4, []byte{127, 0, 0, 1})
		_, _ = c1.Write(hdr)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, _ := io.ReadAll(c1)
		_ = c1.Close()
		<-done

		if len(got) != 0 {
			t.Fatalf("proto=%s inbound=%q wrote %d bytes, want 0", tc.proto, tc.inboundID, len(got))
		}
	}

	if fix.limiter.IsBanned(clientIP) {
		t.Fatalf("clientIP was falsely banned on disallowed inbound attempts")
	}
	if len(fix.acct.ActiveSessions()) != 0 {
		t.Fatalf("expected 0 active sessions after disallowed attempts, got %d", len(fix.acct.ActiveSessions()))
	}
	uCheck, err := fix.st.GetUser(ctx, boundUser.Username)
	if err != nil || !uCheck.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use must NOT activate on inbound denial: user=%+v err=%v", uCheck, err)
	}
	logs := fix.logs.String()
	for _, want := range []string{
		"event=vless_session_denied",
		ErrInboundNotAllowed.Error(),
		"inbound=wss-443",
		"inbound=plain-8080",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("missing %q in logs:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "event=vless_auth_failed") {
		t.Fatalf("unexpected vless_auth_failed in logs:\n%s", logs)
	}

	// 2. Allowed inbound (game-8443) succeeds, tracks InboundID live, and activates first-use expiry.
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fix.srv.HandleStreamWithInbound(ctx, c2, clientIP, accounting.ProtoVLESSWS, "game-8443")
	}()

	payload := []byte("hello-game-8443")
	hdr := buildVLESSRequest(boundUUID, nil, CmdTCP, echoPort, AtypIPv4, []byte{127, 0, 0, 1})
	if _, err := c1.Write(append(hdr, payload...)); err != nil {
		t.Fatalf("write allowed vless request: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 2+len(payload))
	if _, err := io.ReadFull(c1, resp); err != nil {
		t.Fatalf("read allowed vless response: %v", err)
	}
	if !bytes.Equal(resp, append([]byte{0x00, 0x00}, payload...)) {
		t.Fatalf("response = %x, want 0000+%q", resp, payload)
	}

	active := fix.acct.ActiveSessions()
	if len(active) != 1 || active[0].InboundID != "game-8443" || active[0].Proto != accounting.ProtoVLESSWS {
		t.Fatalf("active sessions = %+v, want 1 session on game-8443/vless_ws", active)
	}
	_ = c1.Close()
	<-done

	uAfter, err := fix.st.GetUser(ctx, boundUser.Username)
	if err != nil || uAfter.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use did not activate on allowed inbound: user=%+v err=%v", uAfter, err)
	}

	// 3. Legacy HandleStream compatibility for unrestricted users.
	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		fix.srv.HandleStream(ctx, c4, clientIP, accounting.ProtoVLESSTCP)
	}()
	hdr2 := buildVLESSRequest(anyUUID, nil, CmdTCP, echoPort, AtypIPv4, []byte{127, 0, 0, 1})
	if _, err := c3.Write(append(hdr2, []byte("ok")...)); err != nil {
		t.Fatalf("write legacy vless request: %v", err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp2 := make([]byte, 4)
	if _, err := io.ReadFull(c3, resp2); err != nil || !bytes.Equal(resp2, []byte{0x00, 0x00, 'o', 'k'}) {
		t.Fatalf("legacy unrestricted response = %x err=%v", resp2, err)
	}
	_ = c3.Close()
	<-done2
}
