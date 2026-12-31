package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

func TestServeTelegramBotAdminAPILiveReconfigure(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "serve-tgbot.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":10,"username":"wired_bot","first_name":"Wired"}}`))
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			select {
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Millisecond):
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":[]}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
		}
	}))
	defer mockTG.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		AdminAPI: config.AdminAPIConfig{
			Enabled:    true,
			ListenAddr: "127.0.0.1:0",
			AuthToken:  "test-admin-token",
			BackupDir:  t.TempDir(),
		},
	}

	initNotify := notify.DefaultRuntimeConfig()
	disp := notify.New(notify.Options{Config: &initNotify, HTTPClient: mockTG.Client(), Logger: logger})
	defer func() { _ = disp.Close(context.Background()) }()

	acct := accounting.NewManager(accounting.Options{Store: st, Logger: logger})
	tel := telemetry.NewCollector()

	botCtx := withTGBotHTTPClient(ctx, mockTG.Client())
	bot := initTelegramBot(botCtx, cfg, initNotify, "v2.7.0-test", time.Now().UTC(), st, acct, tel, disp, logger)
	if bot == nil {
		t.Fatal("initTelegramBot returned nil")
	}
	defer func() { _ = bot.Stop(context.Background()) }()

	adminSrv, err := newAdminAPIServer(cfg, "v2.7.0-test", st, acct, disp, bot, nil, tel, adminapi.NewLogBuffer(16), nil, logger)
	if err != nil {
		t.Fatalf("newAdminAPIServer: %v", err)
	}

	// Initially bot_status should be "off"
	req := httptest.NewRequest(http.MethodGet, "/v1/settings/notifications", nil)
	rec := httptest.NewRecorder()
	adminSrv.CoreHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET notifications = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"state":"off"`) {
		t.Fatalf("expected initial bot_status off, got %s", rec.Body.String())
	}

	// Live-enable bot via PUT /v1/settings/notifications
	putBody, _ := json.Marshal(map[string]any{
		"telegram_bot_token": "123456:LIVE_WIRE_TOKEN",
		"admin_chat_id":      987654321,
		"telegram_api_base":  mockTG.URL,
		"bot_enabled":        true,
	})
	putReq := httptest.NewRequest(http.MethodPut, "/v1/settings/notifications", bytes.NewReader(putBody))
	putRec := httptest.NewRecorder()
	adminSrv.CoreHandler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT notifications = %d (%s), want 200", putRec.Code, putRec.Body.String())
	}

	// Wait until bot transitions to active with @wired_bot
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stSnap := bot.Status()
		if stSnap.State == notify.BotStateActive && stSnap.BotUsername == "wired_bot" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("bot did not reach active state after Admin API live reconfigure; status=%+v", bot.Status())
}
