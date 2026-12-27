package tgbot

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

func extractCallbacks(t *testing.T, call recordedCall) []InlineKeyboardButton {
	t.Helper()
	rawMarkup, ok := call.Body["reply_markup"]
	if !ok || rawMarkup == nil {
		return nil
	}
	rm, ok := rawMarkup.(map[string]any)
	if !ok {
		return nil
	}
	rows, _ := rm["inline_keyboard"].([]any)
	var out []InlineKeyboardButton
	for _, rowAny := range rows {
		row, _ := rowAny.([]any)
		for _, btnAny := range row {
			bm, _ := btnAny.(map[string]any)
			btn := InlineKeyboardButton{
				Text:         fmt.Sprint(bm["text"]),
				CallbackData: fmt.Sprint(bm["callback_data"]),
			}
			if len(btn.CallbackData) > 64 {
				t.Errorf("callback_data exceeds Telegram 64-byte cap (%d bytes): %q", len(btn.CallbackData), btn.CallbackData)
			}
			out = append(out, btn)
		}
	}
	return out
}

func newCommandTestHarness(t *testing.T, nowFn func() time.Time) (*Bot, *store.Store, *accounting.Manager, *mockTGServer, int64) {
	t.Helper()
	st := openBotTestStore(t)
	acct := accounting.NewManager(accounting.Options{
		Store:            st,
		FlushInterval:    time.Hour,
		MultiLoginPolicy: accounting.PolicyKickOldest,
		Now:              nowFn,
		Logger:           discardLogger(),
	})
	mock := newMockTGServer(t)
	const adminID int64 = 555001

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = true
	cfg.TelegramBotToken = "123456:CMD_TEST_TOKEN"
	cfg.AdminChatID = adminID
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:     cfg,
		BaseURL:    mock.srv.URL,
		Version:    "v2.7.0-test",
		BackupDir:  t.TempDir(),
		StartedAt:  nowFn().Add(-2 * time.Hour),
		Store:      st,
		Accounting: acct,
		Telemetry:  telemetry.NewCollector(),
		Portal: config.PortalConfig{
			Enabled:       true,
			Title:         "VexTest",
			PublicHost:    "vpn.example.com",
			PublicPort:    443,
			PublicBaseURL: "https://sub.example.com",
		},
		VLESS: config.VLESSConfig{
			Enabled:      true,
			WSPath:       "/vless",
			AllowTCPTLS:  true,
			AllowWSTLS:   true,
			AllowWSPlain: false,
		},
		Listeners: []config.ListenerConfig{
			{Enabled: true, Addr: "0.0.0.0:443", Mode: config.ModeWSS, Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS}},
			{Enabled: true, Addr: "0.0.0.0:80", Mode: config.ModeWS, Protocols: []string{config.ProtoSSH}},
		},
		UDPGWEnabled: true,
		UDPGWPort:    7300,
		HTTPClient:   mock.srv.Client(),
		BackoffBase:  10 * time.Millisecond,
		BackoffMax:   30 * time.Millisecond,
		Now:          nowFn,
		Logger:       discardLogger(),
	})
	return bot, st, acct, mock, adminID
}

func TestOpsCommandsStatusOnlineKickExpiring(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	bot, st, acct, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()

	hash, _ := store.HashPassword("test-pass")
	alice, err := st.CreateUser(ctx, store.User{
		Username:     "alice",
		PasswordHash: hash,
		Protocols:    store.ProtoSSH + "," + store.ProtoVLESSTCP,
		MaxDevices:   3,
		QuotaBytes:   10 << 30,
		ExpiresAt:    now.Add(20 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	// Expiring soon (2 days)
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "bob_soon",
		PasswordHash: hash,
		MaxDevices:   1,
		QuotaBytes:   10 << 30,
		ExpiresAt:    time.Now().UTC().Add(36 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser bob_soon: %v", err)
	}
	// High quota usage (>= 80%)
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "carol_quota",
		PasswordHash: hash,
		MaxDevices:   1,
		QuotaBytes:   1000,
		UsedBytes:    850,
	}); err != nil {
		t.Fatalf("CreateUser carol_quota: %v", err)
	}
	// Locked user should not appear in /expiring
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "dave_locked",
		PasswordHash: hash,
		Locked:       true,
		QuotaBytes:   1000,
		UsedBytes:    900,
	}); err != nil {
		t.Fatalf("CreateUser dave_locked: %v", err)
	}

	// Register live SSH + VLESS sessions for alice
	sess1, err := acct.RegisterSession(alice, netip.MustParseAddr("198.51.100.10"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession ssh: %v", err)
	}
	sess2, err := acct.RegisterSessionWithProto(alice, "198.51.100.10", accounting.ProtoVLESSTCP, func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession vless: %v", err)
	}
	_ = sess1
	_ = sess2

	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	// 1. /status
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 1, Date: now.Unix(), Text: "/status", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/status sendMessage count = %d, want 1", len(sends))
	}
	statusText := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"VexTunnel Status", "v2.7.0-test", "2h 0m", "<code>1</code> online user\n", "SSH: <code>1</code>", "VLESS: <code>1</code>"} {
		if !strings.Contains(statusText, want) {
			t.Fatalf("/status missing %q in %q", want, statusText)
		}
	}
	extractCallbacks(t, sends[0])

	// 2. /online + 1-tap Kick
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 2,
		Message:  &Message{MessageID: 2, Date: now.Unix(), Text: "/online", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/online sendMessage count = %d, want 1", len(sends))
	}
	onlineText := fmt.Sprint(sends[0].Body["text"])
	if !strings.Contains(onlineText, "<code>1</code> user · <code>2</code> sessions") {
		t.Fatalf("/online singular/plural mismatch: %q", onlineText)
	}
	btns := extractCallbacks(t, sends[0])
	wantKickCB := fmt.Sprintf("o:u:%d:0", alice.ID)
	foundKick := false
	for _, b := range btns {
		if b.CallbackData == wantKickCB {
			foundKick = true
		}
	}
	if !foundKick {
		t.Fatalf("/online missing kick callback %q; buttons=%+v", wantKickCB, btns)
	}

	// Tap Kick
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 3,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-kick-alice",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 20, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    wantKickCB,
		},
	})
	if cnt := acct.ActiveSessionCount("alice"); cnt != 0 {
		t.Fatalf("alice active sessions after kick = %d, want 0", cnt)
	}
	audits, err := st.ListAuditLogs(ctx, "alice", 10)
	if err != nil || len(audits) == 0 || audits[0].Event != "admin_user_kick" || audits[0].ClientIP != "tgbot" {
		t.Fatalf("expected admin_user_kick audit with actor tgbot, got %+v (err=%v)", audits, err)
	}
	if edits := mock.callsByMethod("editMessageText"); len(edits) != 1 || !strings.Contains(fmt.Sprint(edits[0].Body["text"]), "No active VPN sessions") {
		t.Fatalf("expected refreshed /online empty view, got %+v", edits)
	}

	// 3. /expiring
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 4,
		Message:  &Message{MessageID: 4, Date: now.Unix(), Text: "/expiring", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/expiring sendMessage count = %d, want 1", len(sends))
	}
	expText := fmt.Sprint(sends[0].Body["text"])
	if !strings.Contains(expText, "bob_soon") || !strings.Contains(expText, "carol_quota") {
		t.Fatalf("/expiring should list bob_soon and carol_quota, got %q", expText)
	}
	if strings.Contains(expText, "dave_locked") {
		t.Fatalf("/expiring should not include locked user dave_locked, got %q", expText)
	}
	extractCallbacks(t, sends[0])
}

func TestUsersPaginationAndUserActions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	bot, st, acct, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()

	hash, _ := store.HashPassword("pw")
	var target *store.User
	for i := 0; i < 10; i++ {
		uname := fmt.Sprintf("user_%02d", i)
		note := ""
		if i == 0 {
			note = `<script>alert("x") & <b>tag</b></script>`
		}
		u, err := st.CreateUser(ctx, store.User{
			Username:     uname,
			PasswordHash: hash,
			Protocols:    store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
			MaxDevices:   2,
			QuotaBytes:   10 << 30,
			UsedBytes:    2 << 30,
			UsedUpBytes:  1 << 30,
			UsedDownBytes: 1 << 30,
			ExpiresAt:    now.Add(10 * 24 * time.Hour),
			Note:         note,
		})
		if err != nil {
			t.Fatalf("CreateUser %s: %v", uname, err)
		}
		if i == 0 {
			target = u
		}
	}

	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	// 1. /users page 0 -> 8 users + Next button
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 1, Date: now.Unix(), Text: "/users", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/users sendMessage = %d, want 1", len(sends))
	}
	btns := extractCallbacks(t, sends[0])
	hasNext := false
	for _, b := range btns {
		if b.CallbackData == "u:l:1" {
			hasNext = true
		}
	}
	if !hasNext {
		t.Fatalf("/users page 0 missing Next button u:l:1; buttons=%+v", btns)
	}

	// Page 1 via callback
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 2,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-p1",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 10, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    "u:l:1",
		},
	})
	edits := mock.callsByMethod("editMessageText")
	if len(edits) != 1 || !strings.Contains(fmt.Sprint(edits[0].Body["text"]), "page 2/2") {
		t.Fatalf("expected page 2/2 edit, got %+v", edits)
	}
	extractCallbacks(t, edits[0])

	// 2. /user user_00 -> HTML escaping check
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 3,
		Message:  &Message{MessageID: 3, Date: now.Unix(), Text: "/user user_00", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	sends = mock.callsByMethod("sendMessage")
	cardText := fmt.Sprint(sends[0].Body["text"])
	if strings.Contains(cardText, "<script>") || !strings.Contains(cardText, "&lt;script&gt;") {
		t.Fatalf("expected HTML-escaped note in user card, got %q", cardText)
	}
	if !strings.Contains(cardText, "<code>SSH · VLESS-TCP · VLESS-WS</code>") {
		t.Fatalf("expected formatted protocols in user card, got %q", cardText)
	}
	extractCallbacks(t, sends[0])

	// Register an active session with pending traffic to test disable kick + traffic reset
	sess, err := acct.RegisterSession(target, netip.MustParseAddr("198.51.100.55"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	_ = sess.AddBytes(50000, 75000)

	// 3. Disable user -> locks in DB & kicks active session
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 4,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-disable",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 11, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:t:%d:0", target.ID),
		},
	})
	reloaded, _ := st.GetUserByID(ctx, target.ID)
	if !reloaded.IsLocked() {
		t.Fatalf("expected user_00 locked after toggle")
	}
	if acct.ActiveSessionCount("user_00") != 0 {
		t.Fatalf("expected active session kicked when user disabled")
	}

	// 4. Enable user
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 5,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-enable",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 11, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:t:%d:0", target.ID),
		},
	})
	reloaded, _ = st.GetUserByID(ctx, target.ID)
	if reloaded.IsLocked() {
		t.Fatalf("expected user_00 unlocked after second toggle")
	}

	// 5. +7d Extend
	prevExp := reloaded.ExpiresAt
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 6,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-ext7",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 11, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:e:%d:7:0", target.ID),
		},
	})
	reloaded, _ = st.GetUserByID(ctx, target.ID)
	if gotDiff := reloaded.ExpiresAt.Sub(prevExp); gotDiff != 7*24*time.Hour {
		t.Fatalf("expiry delta = %v, want 7d", gotDiff)
	}

	// 6. Race-safe Reset Traffic (clears persisted + live pending bytes)
	sess2, err := acct.RegisterSession(reloaded, netip.MustParseAddr("198.51.100.56"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession2: %v", err)
	}
	_ = sess2.AddBytes(12345, 0)
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 7,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-reset",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 11, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:r:%d:0", target.ID),
		},
	})
	reloaded, _ = st.GetUserByID(ctx, target.ID)
	if reloaded.UsedBytes != 0 || acct.PendingBytes("user_00") != 0 {
		t.Fatalf("expected UsedBytes=0 and PendingBytes=0 after reset, got %d / %d", reloaded.UsedBytes, acct.PendingBytes("user_00"))
	}

	// 7. Get Config (VLESS URIs + SubURL + SSH password-once notice)
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 8,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-cfg",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 11, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:c:%d", target.ID),
		},
	})
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("Get Config sendMessage count = %d, want 1", len(sends))
	}
	cfgText := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"vless://", "https://sub.example.com/sub/", "UDPGW Port", "only displayed once upon creation"} {
		if !strings.Contains(cfgText, want) {
			t.Fatalf("Get Config missing %q in %q", want, cfgText)
		}
	}

	// Verify audit logs recorded with actor "tgbot"
	audits, err := st.ListAuditLogs(ctx, "user_00", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	seenEvents := make(map[string]bool)
	for _, a := range audits {
		if a.ClientIP == "tgbot" {
			seenEvents[a.Event] = true
		}
	}
	if !seenEvents["admin_user_update"] || !seenEvents["admin_user_reset_quota"] {
		t.Fatalf("missing expected tgbot audit events, got %+v", seenEvents)
	}
}

func TestTwoStepDeleteNonceExpiryReplayAndCallbackCap(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	bot, st, acct, mock, adminID := newCommandTestHarness(t, nowFn)
	ctx := context.Background()

	hash, _ := store.HashPassword("del-pw")
	long64 := strings.Repeat("a", 64)
	u, err := st.CreateUser(ctx, store.User{
		Username:     long64,
		PasswordHash: hash,
		MaxDevices:   2,
	})
	if err != nil {
		t.Fatalf("CreateUser 64-char: %v", err)
	}
	if _, err := acct.RegisterSession(u, netip.MustParseAddr("198.51.100.88"), func() {}, func() {}); err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}

	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	triggerDeletePrompt := func() string {
		mock.resetCalls()
		bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
			UpdateID: 10,
			CallbackQuery: &CallbackQuery{
				ID:      "cb-del-prompt",
				From:    &TGUser{ID: adminID},
				Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
				Data:    fmt.Sprintf("u:d:%d:0", u.ID),
			},
		})
		edits := mock.callsByMethod("editMessageText")
		if len(edits) != 1 {
			t.Fatalf("delete prompt edit count = %d, want 1", len(edits))
		}
		btns := extractCallbacks(t, edits[0])
		for _, b := range btns {
			if strings.HasPrefix(b.CallbackData, "u:dc:") {
				if len(b.CallbackData) > 37 {
					t.Fatalf("delete confirm callback_data = %d bytes (%q), want <= 37", len(b.CallbackData), b.CallbackData)
				}
				return b.CallbackData
			}
		}
		t.Fatalf("delete confirm button not found in %+v", btns)
		return ""
	}

	// 1. Cancel invalidates nonce
	cbConfirm1 := triggerDeletePrompt()
	bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
		UpdateID: 11,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-cancel",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    fmt.Sprintf("u:dx:%d:0", u.ID),
		},
	})
	// Using cancelled nonce must fail
	bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
		UpdateID: 12,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-use-cancelled",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    cbConfirm1,
		},
	})
	if _, err := st.GetUserByID(ctx, u.ID); err != nil {
		t.Fatalf("user should still exist after cancelled nonce: %v", err)
	}

	// 2. Expired nonce (> 60s TTL) rejected
	cbConfirm2 := triggerDeletePrompt()
	advance(61 * time.Second)
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
		UpdateID: 13,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-expired",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    cbConfirm2,
		},
	})
	if _, err := st.GetUserByID(ctx, u.ID); err != nil {
		t.Fatalf("user should still exist after expired nonce: %v", err)
	}
	ans := mock.callsByMethod("answerCallbackQuery")
	if len(ans) != 1 || !strings.Contains(fmt.Sprint(ans[0].Body["text"]), "expired") {
		t.Fatalf("expected expired confirmation alert, got %+v", ans)
	}

	// 3. Valid confirm within 60s deletes user + kicks sessions + writes audit
	cbConfirm3 := triggerDeletePrompt()
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
		UpdateID: 14,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-confirm-ok",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    cbConfirm3,
		},
	})
	if _, err := st.GetUserByID(ctx, u.ID); err == nil {
		t.Fatalf("expected user deleted after valid confirmation")
	}
	if acct.ActiveSessionCount(long64) != 0 {
		t.Fatalf("expected active session removed on delete")
	}
	audits, _ := st.ListAuditLogs(ctx, long64, 5)
	if len(audits) == 0 || audits[0].Event != "admin_user_delete" || audits[0].ClientIP != "tgbot" {
		t.Fatalf("expected admin_user_delete audit with actor tgbot, got %+v", audits)
	}

	// 4. Single-use replay rejection
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
		UpdateID: 15,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-replay",
			From:    &TGUser{ID: adminID},
			Message: &Message{MessageID: 30, Chat: Chat{ID: adminID, Type: "private"}},
			Data:    cbConfirm3,
		},
	})
	ans = mock.callsByMethod("answerCallbackQuery")
	if len(ans) != 1 || !strings.Contains(fmt.Sprint(ans[0].Body["text"]), "expired or already used") {
		t.Fatalf("expected single-use replay rejection alert, got %+v", ans)
	}
}

func TestFormatExpirySummaryCeilingRoundingAndProtocols(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		u    store.User
		want string
	}{
		{
			name: "12d18h rounds up to 13d left",
			u:    store.User{ExpiresAt: now.Add(12*24*time.Hour + 18*time.Hour)},
			want: "2027-01-09 (13d left)",
		},
		{
			name: "17d1h rounds up to 18d left",
			u:    store.User{ExpiresAt: now.Add(17*24*time.Hour + time.Hour)},
			want: "2027-01-13 (18d left)",
		},
		{
			name: "exact 24h stays 1d left",
			u:    store.User{ExpiresAt: now.Add(24 * time.Hour)},
			want: "2026-12-28 (1d left)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatExpirySummary(&tc.u, now); got != tc.want {
				t.Fatalf("formatExpirySummary() = %q, want %q", got, tc.want)
			}
		})
	}

	if got := formatProtocols("ssh,vless_tcp,vless_ws"); got != "SSH · VLESS-TCP · VLESS-WS" {
		t.Fatalf("formatProtocols() = %q", got)
	}
	if got := pluralize(1, "user", "users"); got != "user" {
		t.Fatalf("pluralize(1) = %q, want user", got)
	}
	if got := pluralize(2, "user", "users"); got != "users" {
		t.Fatalf("pluralize(2) = %q, want users", got)
	}
}
