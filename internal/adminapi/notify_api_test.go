package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestAdminAPINotifySettingsMaskedSecretsAndLiveReload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "notify-api.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	var (
		mu       sync.Mutex
		hitCount int
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		hitCount++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}

	initCfg := notify.DefaultRuntimeConfig()
	disp := notify.New(notify.Options{
		Config:     &initCfg,
		HTTPClient: whSrv.Client(),
		Now:        nowFn,
	})
	defer func() {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_ = disp.Close(cctx)
	}()

	srv, err := New(Options{
		Store:     st,
		Notifier:  disp,
		BackupDir: filepath.Join(tmp, "backups"),
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	// 1. Default GET returns masked empty state and Decision 3A default device_evicted=false.
	getRec := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/settings/notifications", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET notifications = %d %s", getRec.Code, getRec.Body.String())
	}
	var got notifySettingsResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal GET: %v", err)
	}
	if got.Enabled || got.WebhookKind != notify.WebhookKindNone || got.Events.DeviceEvicted || !got.Events.BackupComplete {
		t.Fatalf("unexpected default settings: %+v", got)
	}

	// 2. Test alert with no channels returns 400.
	testRec0 := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(testRec0, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", bytes.NewReader([]byte(`{}`))))
	if testRec0.Code != http.StatusBadRequest {
		t.Fatalf("POST test without channels = %d, want 400", testRec0.Code)
	}

	// 3. Validation rejects enabled=true with no channel and out-of-range disk threshold.
	badRec := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(badRec, httptest.NewRequest(http.MethodPut, "/v1/settings/notifications",
		bytes.NewReader([]byte(`{"enabled":true}`))))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("PUT enabled without channel = %d, want 400", badRec.Code)
	}
	badDisk := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(badDisk, httptest.NewRequest(http.MethodPut, "/v1/settings/notifications",
		bytes.NewReader([]byte(`{"disk_threshold_pct":40}`))))
	if badDisk.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid disk_threshold_pct = %d, want 400", badDisk.Code)
	}

	// 4. PUT sets Telegram + Webhook + HMAC secret, persists to SQLite, and live-reloads Dispatcher.
	rawToken := "987654321:AAH_SUPER_SECRET_BOT_TOKEN_XYZ9"
	rawSecret := "my-super-secret-hmac-1234"
	rawWH := whSrv.URL + "/hooks/secret-webhook-path"
	putBody, _ := json.Marshal(map[string]any{
		"enabled":                true,
		"telegram_bot_token":     rawToken,
		"telegram_chat_id":       "-100999888",
		"telegram_api_base":      whSrv.URL,
		"webhook_url":            rawWH,
		"webhook_secret":         rawSecret,
		"cooldown_sec":           120,
		"events":                 map[string]any{"device_evicted": true, "backup_complete": false},
		"daily_digest_enabled":   true,
		"daily_digest_hour_utc":  7,
		"resource_alert_enabled": true,
		"disk_threshold_pct":     82,
		"ram_threshold_pct":      88,
	})
	putRec := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "/v1/settings/notifications", bytes.NewReader(putBody)))
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT notifications = %d %s", putRec.Code, putRec.Body.String())
	}

	// Raw secrets MUST NEVER appear in GET or PUT responses!
	for _, secret := range []string{rawToken, rawSecret, "secret-webhook-path"} {
		if strings.Contains(putRec.Body.String(), secret) {
			t.Fatalf("PUT response leaked secret %q: %s", secret, putRec.Body.String())
		}
	}
	var putOut notifySettingsResponse
	if err := json.Unmarshal(putRec.Body.Bytes(), &putOut); err != nil {
		t.Fatalf("unmarshal PUT: %v", err)
	}
	if !putOut.Enabled || !putOut.TelegramBotTokenSet || !putOut.WebhookURLSet || !putOut.WebhookSecretSet {
		t.Fatalf("expected all channels configured: %+v", putOut)
	}
	if putOut.WebhookKind != notify.WebhookKindGeneric || !putOut.Events.DeviceEvicted || putOut.Events.BackupComplete {
		t.Fatalf("unexpected PUT output: %+v", putOut)
	}

	// 5. Partial PUT omitting secret pointers MUST preserve existing secrets in SQLite & live Dispatcher.
	patchRec := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(patchRec, httptest.NewRequest(http.MethodPut, "/v1/settings/notifications",
		bytes.NewReader([]byte(`{"cooldown_sec":180}`))))
	if patchRec.Code != http.StatusOK {
		t.Fatalf("partial PUT = %d %s", patchRec.Code, patchRec.Body.String())
	}
	snap := disp.ConfigSnapshot()
	if snap.TelegramBotToken != rawToken || snap.WebhookURL != rawWH || snap.WebhookSecret != rawSecret || snap.CooldownSec != 180 {
		t.Fatalf("partial PUT clobbered secrets: %+v", snap)
	}

	// 6. POST /v1/notifications/test delivers synchronously and enforces 5s rate limit (429).
	testRec1 := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(testRec1, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", bytes.NewReader([]byte(`{}`))))
	if testRec1.Code != http.StatusOK {
		t.Fatalf("POST test #1 = %d %s", testRec1.Code, testRec1.Body.String())
	}
	var testOut struct {
		OK      bool                       `json:"ok"`
		Results []notify.ChannelTestResult `json:"results"`
	}
	if err := json.Unmarshal(testRec1.Body.Bytes(), &testOut); err != nil || !testOut.OK || len(testOut.Results) != 2 {
		t.Fatalf("unexpected test output: %s", testRec1.Body.String())
	}
	mu.Lock()
	gotHits := hitCount
	mu.Unlock()
	if gotHits != 2 {
		t.Fatalf("expected 2 webhook/tg hits from SendTest, got %d", gotHits)
	}

	testRec2 := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(testRec2, httptest.NewRequest(http.MethodPost, "/v1/notifications/test", bytes.NewReader([]byte(`{}`))))
	if testRec2.Code != http.StatusTooManyRequests {
		t.Fatalf("POST test #2 within 5s = %d, want 429", testRec2.Code)
	}

	// 7. Passing "" clears secrets explicitly.
	clearRec := httptest.NewRecorder()
	srv.CoreHandler().ServeHTTP(clearRec, httptest.NewRequest(http.MethodPut, "/v1/settings/notifications",
		bytes.NewReader([]byte(`{"telegram_bot_token":"","telegram_chat_id":"","webhook_secret":""}`))))
	if clearRec.Code != http.StatusOK {
		t.Fatalf("PUT clear secrets = %d %s", clearRec.Code, clearRec.Body.String())
	}
	snap = disp.ConfigSnapshot()
	if snap.TelegramBotToken != "" || snap.TelegramChatID != "" || snap.WebhookSecret != "" || snap.WebhookURL != rawWH {
		t.Fatalf("unexpected cleared config: %+v", snap)
	}

	// 8. Audit log recorded admin_notify_settings_update without leaking secrets.
	logs, err := st.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundAudit := false
	for _, entry := range logs {
		if entry.Event == "admin_notify_settings_update" {
			foundAudit = true
			if strings.Contains(entry.Detail, rawToken) || strings.Contains(entry.Detail, rawSecret) {
				t.Fatalf("audit log leaked secret: %+v", entry)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("missing admin_notify_settings_update audit log: %+v", logs)
	}
}
