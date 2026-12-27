package tgbot

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

var sshPasswordLineRe = regexp.MustCompile(`Password: <code>([A-Za-z0-9]+)</code>`)

func TestNewUserWizardFlowValidationExpiryAndCancel(t *testing.T) {
	t.Parallel()

	var clkMu sync.Mutex
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	bot, st, _, mock, adminID := newCommandTestHarness(t, nowFn)
	ctx := context.Background()
	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	sendMsg := func(id int64, text string) {
		bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
			UpdateID: id,
			Message: &Message{
				MessageID: id,
				Date:      nowFn().Unix(),
				Text:      text,
				Chat:      Chat{ID: adminID, Type: "private"},
				From:      &TGUser{ID: adminID},
			},
		})
	}
	sendCB := func(id int64, data string) {
		bot.handleUpdate(ctx, cl, cfg, nowFn().Unix(), Update{
			UpdateID: id,
			CallbackQuery: &CallbackQuery{
				ID:      fmt.Sprintf("cb-%d", id),
				From:    &TGUser{ID: adminID},
				Message: &Message{MessageID: 50, Chat: Chat{ID: adminID, Type: "private"}},
				Data:    data,
			},
		})
	}

	// 1. Empty user_plans shows clean guidance to create plans in WebAdmin.
	sendMsg(1, "/new")
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "WebAdmin") {
		t.Fatalf("empty /new reply = %+v", sends)
	}

	// Create 2 saved plans (fixed expiry SSH+VLESS, and first-use VLESS-only).
	planFixed, err := st.CreatePlan(ctx, store.UserPlan{
		Name:               "VIP 30d <Pro>",
		QuotaBytes:         50 << 30,
		ExpiryDays:         30,
		StartAfterFirstUse: false,
		MaxDevices:         2,
		Protocols:          store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		GroupName:          "vip",
		Note:               "VIP & priority",
	})
	if err != nil {
		t.Fatalf("CreatePlan fixed: %v", err)
	}
	planFirstUse, err := st.CreatePlan(ctx, store.UserPlan{
		Name:               "VLESS Flex 14d",
		QuotaBytes:         0,
		ExpiryDays:         14,
		StartAfterFirstUse: true,
		MaxDevices:         3,
		Protocols:          store.ProtoVLESSTCP,
	})
	if err != nil {
		t.Fatalf("CreatePlan first-use: %v", err)
	}

	// Seed an existing user for duplicate rejection test.
	existingHash, _ := store.HashPassword("existing-pass")
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "taken_user",
		PasswordHash: existingHash,
		MaxDevices:   1,
	}); err != nil {
		t.Fatalf("CreateUser taken_user: %v", err)
	}

	// 2. /new displays saved plans as inline buttons.
	mock.resetCalls()
	sendMsg(2, "/new")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/new sendMessage count = %d, want 1", len(sends))
	}
	btns := extractCallbacks(t, sends[0])
	wantFixedCB := fmt.Sprintf("n:s:%d", planFixed.ID)
	wantFirstCB := fmt.Sprintf("n:s:%d", planFirstUse.ID)
	foundFixed, foundFirst := false, false
	for _, b := range btns {
		if b.CallbackData == wantFixedCB {
			foundFixed = true
		}
		if b.CallbackData == wantFirstCB {
			foundFirst = true
		}
	}
	if !foundFixed || !foundFirst {
		t.Fatalf("missing plan picker buttons %q/%q; got %+v", wantFixedCB, wantFirstCB, btns)
	}
	if !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "VIP 30d &lt;Pro&gt;") {
		t.Fatalf("expected HTML-escaped plan name, got %q", fmt.Sprint(sends[0].Body["text"]))
	}

	// 3. Select planFixed, test invalid username & duplicate username (wizard stays active).
	mock.resetCalls()
	sendCB(3, wantFixedCB)
	if edits := mock.callsByMethod("editMessageText"); len(edits) != 1 || !strings.Contains(fmt.Sprint(edits[0].Body["text"]), "username") {
		t.Fatalf("expected username prompt after selecting plan, got %+v", edits)
	}

	mock.resetCalls()
	sendMsg(4, "invalid name!@#")
	if sends = mock.callsByMethod("sendMessage"); len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "Invalid username") {
		t.Fatalf("expected invalid username rejection, got %+v", sends)
	}

	mock.resetCalls()
	sendMsg(5, "taken_user")
	if sends = mock.callsByMethod("sendMessage"); len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "already exists") {
		t.Fatalf("expected duplicate username rejection, got %+v", sends)
	}

	// 4. Send valid username -> creates user with exact fixed expiry, Argon2id SSH pass, VLESS URIs, Sub URL, audit log.
	mock.resetCalls()
	sendMsg(6, "new_alice")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("config card sendMessage count = %d, want 1", len(sends))
	}
	card := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{
		"User Created:",
		"<code>new_alice</code>",
		"VIP 30d &lt;Pro&gt;",
		"<code>SSH · VLESS-TCP · VLESS-WS</code>",
		"https://sub.example.com/sub/",
		"vless://",
		"SSH Credentials (shown once):",
		"vpn.example.com",
		"UDPGW Port: <code>7300</code>",
	} {
		if !strings.Contains(card, want) {
			t.Fatalf("config card missing %q in:\n%s", want, card)
		}
	}
	extractCallbacks(t, sends[0])
	// Verify 2-row created-user keyboard ([Manage User, New User] + [Menu]) so mobile doesn't clip.
	rm, _ := sends[0].Body["reply_markup"].(map[string]any)
	kbRows, _ := rm["inline_keyboard"].([]any)
	if len(kbRows) != 2 {
		t.Fatalf("created-user inline keyboard rows = %d, want 2: %+v", len(kbRows), kbRows)
	}
	row0, _ := kbRows[0].([]any)
	row1, _ := kbRows[1].([]any)
	if len(row0) != 2 || len(row1) != 1 {
		t.Fatalf("created-user keyboard layout = [%d, %d], want [2, 1]", len(row0), len(row1))
	}

	m := sshPasswordLineRe.FindStringSubmatch(card)
	if len(m) != 2 || len(m[1]) != sshPasswordLen {
		t.Fatalf("could not extract %d-char SSH password from card:\n%s", sshPasswordLen, card)
	}
	extractedPass := m[1]

	createdFixed, err := st.GetUser(ctx, "new_alice")
	if err != nil {
		t.Fatalf("GetUser new_alice: %v", err)
	}
	if !strings.HasPrefix(createdFixed.PasswordHash, "argon2id$") || !security.VerifyPassword(createdFixed.PasswordHash, []byte(extractedPass)) {
		t.Fatalf("extracted SSH password failed Argon2id verification against stored hash %q", createdFixed.PasswordHash)
	}
	wantExp := nowFn().UTC().Add(30 * 24 * time.Hour)
	if createdFixed.StartAfterFirstUse || createdFixed.ExpiryDays != 0 || !createdFixed.ExpiresAt.Equal(wantExp) {
		t.Fatalf("fixed expiry mismatch: startFirst=%v days=%d exp=%v want=%v",
			createdFixed.StartAfterFirstUse, createdFixed.ExpiryDays, createdFixed.ExpiresAt, wantExp)
	}
	if createdFixed.QuotaBytes != 50<<30 || createdFixed.MaxDevices != 2 || createdFixed.GroupName != "vip" {
		t.Fatalf("unexpected created user fields: %+v", createdFixed)
	}
	audits, err := st.ListAuditLogs(ctx, "new_alice", 5)
	if err != nil || len(audits) == 0 || audits[0].Event != "admin_user_create" || audits[0].ClientIP != "tgbot" {
		t.Fatalf("expected admin_user_create audit with actor tgbot, got %+v (err=%v)", audits, err)
	}

	// 5. Single-slot replacement: select planFixed then immediately select planFirstUse -> creates first-use VLESS-only user.
	mock.resetCalls()
	sendCB(7, wantFixedCB)
	sendCB(8, wantFirstCB)
	mock.resetCalls()
	sendMsg(9, "vless_bob")

	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("first-use config card sendMessage count = %d, want 1", len(sends))
	}
	vlessCard := fmt.Sprint(sends[0].Body["text"])
	if !strings.Contains(vlessCard, "vless://") || !strings.Contains(vlessCard, "https://sub.example.com/sub/") {
		t.Fatalf("vless card missing VLESS URI or Sub URL:\n%s", vlessCard)
	}
	if strings.Contains(vlessCard, "SSH Credentials") {
		t.Fatalf("VLESS-only user card should not show SSH credentials:\n%s", vlessCard)
	}
	createdFirst, err := st.GetUser(ctx, "vless_bob")
	if err != nil {
		t.Fatalf("GetUser vless_bob: %v", err)
	}
	if !createdFirst.StartAfterFirstUse || createdFirst.ExpiryDays != 14 || !createdFirst.ExpiresAt.IsZero() {
		t.Fatalf("first-use expiry mismatch: startFirst=%v days=%d exp=%v",
			createdFirst.StartAfterFirstUse, createdFirst.ExpiryDays, createdFirst.ExpiresAt)
	}

	// 6. /cancel clears pending wizard.
	mock.resetCalls()
	sendCB(10, wantFixedCB)
	sendMsg(11, "/cancel")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "Cancelled") {
		t.Fatalf("expected /cancel confirmation, got %+v", sends)
	}
	mock.resetCalls()
	sendMsg(12, "should_not_create")
	if _, err := st.GetUser(ctx, "should_not_create"); err == nil {
		t.Fatal("user should not be created after /cancel")
	}

	// 7. Cancel inline button (n:x) clears pending wizard.
	mock.resetCalls()
	sendCB(13, wantFixedCB)
	sendCB(14, "n:x")
	mock.resetCalls()
	sendMsg(15, "also_not_created")
	if _, err := st.GetUser(ctx, "also_not_created"); err == nil {
		t.Fatal("user should not be created after n:x cancel")
	}

	// 8. 5m TTL expiry clears wizard cleanly and refuses creation.
	mock.resetCalls()
	sendCB(16, wantFixedCB)
	advance(5*time.Minute + time.Second)
	mock.resetCalls()
	sendMsg(17, "late_user")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 || !strings.Contains(strings.ToLower(fmt.Sprint(sends[0].Body["text"])), "expired") {
		t.Fatalf("expected wizard expiration message, got %+v", sends)
	}
	if _, err := st.GetUser(ctx, "late_user"); err == nil {
		t.Fatal("user should not be created after 5m wizard TTL expired")
	}
}

func TestMenuButtonsAndBackupStreamingAndAutoBackup(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 16, 30, 0, 0, time.UTC)
	bot, st, _, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()
	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	// 1. /menu exposes active New User (n:p:0) and Backup DB (m:bk) buttons.
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			Date:      now.Unix(),
			Text:      "/menu",
			Chat:      Chat{ID: adminID, Type: "private"},
			From:      &TGUser{ID: adminID},
		},
	})
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/menu sendMessage count = %d, want 1", len(sends))
	}
	btns := extractCallbacks(t, sends[0])
	hasNewBtn, hasBkBtn := false, false
	for _, b := range btns {
		if b.CallbackData == "n:p:0" {
			hasNewBtn = true
		}
		if b.CallbackData == "m:bk" {
			hasBkBtn = true
		}
	}
	if !hasNewBtn || !hasBkBtn {
		t.Fatalf("/menu missing n:p:0 or m:bk buttons; got %+v", btns)
	}

	// 2. /backup streams a valid SQLite snapshot via multipart sendDocument and records tgbot audit.
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
		UpdateID: 2,
		Message: &Message{
			MessageID: 2,
			Date:      now.Unix(),
			Text:      "/backup",
			Chat:      Chat{ID: adminID, Type: "private"},
			From:      &TGUser{ID: adminID},
		},
	})
	docCalls := mock.callsByMethod("sendDocument")
	if len(docCalls) != 1 || docCalls[0].Doc == nil {
		t.Fatalf("expected 1 sendDocument call, got %+v", docCalls)
	}
	up := docCalls[0].Doc
	if up.ChatID != fmt.Sprintf("%d", adminID) {
		t.Fatalf("sendDocument chat_id = %q, want %d", up.ChatID, adminID)
	}
	if up.ParseMode != "HTML" || !strings.HasPrefix(up.Filename, "vextunnel-") || !strings.HasSuffix(up.Filename, ".db") {
		t.Fatalf("unexpected sendDocument metadata: filename=%q parseMode=%q caption=%q", up.Filename, up.ParseMode, up.Caption)
	}
	verifyPath := filepath.Join(t.TempDir(), "received-manual.db")
	if err := os.WriteFile(verifyPath, up.Data, 0o600); err != nil {
		t.Fatalf("WriteFile received db: %v", err)
	}
	if _, err := store.ValidateBackupFile(ctx, verifyPath, store.MaxWebRestoreDBBytes); err != nil {
		t.Fatalf("streamed /backup bytes failed ValidateBackupFile: %v", err)
	}
	audits, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundBkAudit := false
	for _, a := range audits {
		if a.Event == "admin_backup" && a.ClientIP == "tgbot" && strings.Contains(a.Detail, up.Filename) {
			foundBkAudit = true
			break
		}
	}
	if !foundBkAudit {
		t.Fatalf("missing admin_backup audit with actor tgbot; audits=%+v", audits)
	}

	// 3. SendAutoBackup <= 48 MiB streams valid SQLite bytes to admin_chat_id.
	autoFile := filepath.Join(bot.opts.BackupDir, "auto-vextunnel-20261227-163000.db")
	if err := st.Backup(ctx, autoFile); err != nil {
		t.Fatalf("seed auto backup: %v", err)
	}
	info, err := os.Stat(autoFile)
	if err != nil {
		t.Fatalf("stat autoFile: %v", err)
	}

	mock.resetCalls()
	if err := bot.SendAutoBackup(ctx, autoFile, filepath.Base(autoFile), info.Size()); err != nil {
		t.Fatalf("SendAutoBackup normal: %v", err)
	}
	docCalls = mock.callsByMethod("sendDocument")
	if len(docCalls) != 1 || docCalls[0].Doc == nil || docCalls[0].Doc.Filename != "auto-vextunnel-20261227-163000.db" {
		t.Fatalf("unexpected auto sendDocument calls: %+v", docCalls)
	}
	autoVerifyPath := filepath.Join(t.TempDir(), "received-auto.db")
	if err := os.WriteFile(autoVerifyPath, docCalls[0].Doc.Data, 0o600); err != nil {
		t.Fatalf("WriteFile received auto db: %v", err)
	}
	if _, err := store.ValidateBackupFile(ctx, autoVerifyPath, store.MaxWebRestoreDBBytes); err != nil {
		t.Fatalf("streamed SendAutoBackup bytes failed ValidateBackupFile: %v", err)
	}

	// 4. SendAutoBackup > 48 MiB skips sendDocument and sends clean WebAdmin fallback notice.
	mock.resetCalls()
	if err := bot.SendAutoBackup(ctx, autoFile, filepath.Base(autoFile), MaxTelegramBackupBytes+1024); err != nil {
		t.Fatalf("SendAutoBackup oversized: %v", err)
	}
	if docCalls = mock.callsByMethod("sendDocument"); len(docCalls) != 0 {
		t.Fatalf("oversized auto-backup should NOT call sendDocument, got %d calls", len(docCalls))
	}
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "48 MiB") || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "WebAdmin") {
		t.Fatalf("expected 48 MiB WebAdmin fallback notice, got %+v", sends)
	}

	// 5. SendAutoBackup redacts bot token from returned upload errors.
	mock.mu.Lock()
	mock.sendDocErr = "upstream failed for " + cfg.TelegramBotToken
	mock.mu.Unlock()
	err = bot.SendAutoBackup(ctx, autoFile, filepath.Base(autoFile), info.Size())
	if err == nil {
		t.Fatal("expected error when sendDocument returns 502")
	}
	if strings.Contains(err.Error(), cfg.TelegramBotToken) {
		t.Fatalf("SendAutoBackup error leaked raw bot token: %q", err.Error())
	}
}

func TestBackupCommandDeduplicatesAdminDMAlert(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)
	bot, st, _, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()

	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// Case 1: Alerts route to the same Admin DM (no webhook) -> zero redundant Telegram sendMessage.
	nCfg := bot.configSnapshot()
	nCfg.Enabled = true
	nCfg.CooldownSec = 0
	nCfg.TelegramChatID = "" // EffectiveAlertChatID() == AdminChatID
	disp := notify.New(notify.Options{
		Config:     &nCfg,
		HTTPClient: mock.srv.Client(),
		Logger:     discardLogger(),
	})
	defer func() { _ = disp.Close(ctx) }()
	bot.opts.Notifier = disp

	cl := bot.newClient(nCfg)
	bot.handleUpdate(ctx, cl, nCfg, now.Unix(), Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 1, Date: now.Unix(), Text: "/backup", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	time.Sleep(50 * time.Millisecond)
	if len(mock.callsByMethod("sendDocument")) != 1 {
		t.Fatalf("case 1: expected 1 sendDocument, got %d", len(mock.callsByMethod("sendDocument")))
	}
	if len(mock.callsByMethod("sendMessage")) != 0 {
		t.Fatalf("case 1: expected 0 duplicate Telegram sendMessage alerts, got %+v", mock.callsByMethod("sendMessage"))
	}

	// Case 2: Alerts route to same Admin DM + Webhook configured -> Webhook fires, Telegram stays deduplicated.
	nCfg.WebhookURL = whSrv.URL
	disp.Reconfigure(nCfg)
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, nCfg, now.Unix(), Update{
		UpdateID: 2,
		Message:  &Message{MessageID: 2, Date: now.Unix(), Text: "/backup", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && webhookHits.Load() < 1 {
		time.Sleep(15 * time.Millisecond)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("case 2: expected 1 webhook hit, got %d", webhookHits.Load())
	}
	if len(mock.callsByMethod("sendMessage")) != 0 {
		t.Fatalf("case 2: expected 0 duplicate Telegram sendMessage alerts, got %+v", mock.callsByMethod("sendMessage"))
	}

	// Case 3: Separate Alert Chat ID (-100999888) -> Alert channel DOES receive Telegram sendMessage.
	nCfg.WebhookURL = ""
	nCfg.TelegramChatID = "-100999888"
	disp.Reconfigure(nCfg)
	mock.resetCalls()
	bot.handleUpdate(ctx, cl, nCfg, now.Unix(), Update{
		UpdateID: 3,
		Message:  &Message{MessageID: 3, Date: now.Unix(), Text: "/backup", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(mock.callsByMethod("sendMessage")) < 1 {
		time.Sleep(15 * time.Millisecond)
	}
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 || fmt.Sprint(sends[0].Body["chat_id"]) != "-100999888" {
		t.Fatalf("case 3: expected 1 alert sendMessage to -100999888, got %+v", sends)
	}

	audits, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil || len(audits) < 3 {
		t.Fatalf("expected 3 admin_backup audit entries, got %+v (err=%v)", audits, err)
	}
}
