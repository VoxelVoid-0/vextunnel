package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestEffectiveAlertChatIDAndValidation(t *testing.T) {
	t.Parallel()

	routeCases := []struct {
		name      string
		token     string
		adminID   int64
		alertChat string
		wantChat  string
		wantHasTG bool
	}{
		{"admin_only", "123:ABC", 987654321, "", "987654321", true},
		{"v260_override_only", "123:ABC", 0, "-100123456", "-100123456", true},
		{"equal_ids_dedup", "123:ABC", 987654321, "987654321", "987654321", true},
		{"distinct_override_wins", "123:ABC", 987654321, "-100999888", "-100999888", true},
		{"missing_token", "", 987654321, "", "987654321", false},
		{"neither_chat", "123:ABC", 0, "", "", false},
	}
	for _, tc := range routeCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultRuntimeConfig()
			cfg.TelegramBotToken = tc.token
			cfg.AdminChatID = tc.adminID
			cfg.TelegramChatID = tc.alertChat
			if got := cfg.EffectiveAlertChatID(); got != tc.wantChat {
				t.Fatalf("EffectiveAlertChatID() = %q, want %q", got, tc.wantChat)
			}
			if got := cfg.HasTelegram(); got != tc.wantHasTG {
				t.Fatalf("HasTelegram() = %v, want %v", got, tc.wantHasTG)
			}
		})
	}

	valCases := []struct {
		name    string
		mutate  func(*RuntimeConfig)
		wantErr string
	}{
		{
			name: "reject_negative_group_admin_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.AdminChatID = -1001234567890
			},
			wantErr: "positive private user ID",
		},
		{
			name: "reject_negative_one_admin_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.AdminChatID = -1
			},
			wantErr: "positive private user ID",
		},
		{
			name: "reject_non_numeric_alert_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.TelegramChatID = "@mychannel"
			},
			wantErr: "non-zero numeric chat ID",
		},
		{
			name: "reject_zero_alert_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.TelegramChatID = "0"
			},
			wantErr: "non-zero numeric chat ID",
		},
		{
			name: "reject_bot_enabled_without_admin_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.TelegramChatID = "-100999888"
				c.BotEnabled = true
			},
			wantErr: "bot_enabled requires",
		},
		{
			name: "reject_auto_backup_without_admin_chat_id",
			mutate: func(c *RuntimeConfig) {
				c.TelegramBotToken = "123:ABC"
				c.TelegramChatID = "-100999888"
				c.AutoBackupTelegram = true
			},
			wantErr: "auto_backup_telegram requires",
		},
		{
			name: "reject_admin_chat_id_without_token",
			mutate: func(c *RuntimeConfig) {
				c.AdminChatID = 987654321
			},
			wantErr: "telegram_bot_token requires",
		},
		{
			name: "allow_bot_and_auto_backup_when_alerts_disabled",
			mutate: func(c *RuntimeConfig) {
				c.Enabled = false
				c.TelegramBotToken = "123:ABC"
				c.AdminChatID = 987654321
				c.BotEnabled = true
				c.AutoBackupTelegram = true
			},
		},
		{
			name: "allow_v260_legacy_override_only",
			mutate: func(c *RuntimeConfig) {
				c.Enabled = true
				c.TelegramBotToken = "123:ABC"
				c.TelegramChatID = "-100555666"
			},
		},
	}
	for _, tc := range valCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultRuntimeConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	// Verify v2.6.0 stored JSON upgrades seamlessly via OverlayJSON.
	legacyJSON := `{"enabled":true,"telegram_bot_token":"12345:LEGACY_TOK","telegram_chat_id":"-100555777"}`
	upgraded, err := OverlayJSON(DefaultRuntimeConfig(), legacyJSON)
	if err != nil {
		t.Fatalf("OverlayJSON legacy: %v", err)
	}
	if upgraded.AdminChatID != 0 || upgraded.BotEnabled || upgraded.AutoBackupTelegram {
		t.Fatalf("legacy overlay unexpectedly set v2.7 fields: %+v", upgraded)
	}
	if upgraded.EffectiveAlertChatID() != "-100555777" || !upgraded.HasTelegram() {
		t.Fatalf("legacy overlay broke alert routing: %+v", upgraded)
	}
	if err := upgraded.Validate(); err != nil {
		t.Fatalf("legacy overlay Validate(): %v", err)
	}
}

func TestDispatcherDeduplicatedAlertRoutingAndSendTest(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		payloads []telegramPayload
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var p telegramPayload
		_ = json.Unmarshal(raw, &p)
		mu.Lock()
		payloads = append(payloads, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}

	// 1. AdminChatID only (TelegramChatID blank) -> routes once to AdminChatID.
	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.CooldownSec = 0
	cfg.TelegramBotToken = "123456:TOKEN_ROUTE"
	cfg.AdminChatID = 777888999
	cfg.TelegramAPIBase = tgSrv.URL
	d := New(Options{Config: &cfg, HTTPClient: tgSrv.Client(), Now: nowFn})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	res, err := d.SendTest(context.Background())
	if err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("SendTest admin-only failed: res=%+v err=%v", res, err)
	}

	// 2. Equal AdminChatID and TelegramChatID -> strictly 1 delivery (zero duplicates).
	cfg.TelegramChatID = "777888999"
	d.Reconfigure(cfg)
	clkMu.Lock()
	now = now.Add(10 * time.Second)
	clkMu.Unlock()
	if res, err := d.SendTest(context.Background()); err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("SendTest equal-ids failed: res=%+v err=%v", res, err)
	}

	// 3. Distinct Alert Chat ID override -> routes once to override only.
	cfg.TelegramChatID = "-100999111"
	d.Reconfigure(cfg)
	clkMu.Lock()
	now = now.Add(10 * time.Second)
	clkMu.Unlock()
	if res, err := d.SendTest(context.Background()); err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("SendTest override failed: res=%+v err=%v", res, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 3 {
		t.Fatalf("expected exactly 3 Telegram API calls (zero duplicates), got %d: %+v", len(payloads), payloads)
	}
	wantChats := []string{"777888999", "777888999", "-100999111"}
	for i, want := range wantChats {
		if payloads[i].ChatID != want {
			t.Fatalf("call %d chat_id = %q, want %q", i, payloads[i].ChatID, want)
		}
		if payloads[i].ParseMode != "HTML" {
			t.Fatalf("call %d parse_mode = %q, want HTML", i, payloads[i].ParseMode)
		}
	}
}

func TestFormatTelegramHTMLEscapingAndTruncation(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 27, 14, 30, 5, 0, time.UTC)
	ev := Event{
		Type:      EventBruteForceBan,
		Severity:  "warn",
		Subject:   `Ban <script>alert("x")</script> & 'test'`,
		Message:   `User <alice&bob> triggered "ban" from 1.2.3.4 <b>raw</b>`,
		Timestamp: ts,
		Metadata: map[string]string{
			"username": `<script>&"alice"`,
			"ip":       `198.51.100.7`,
			"note":     `a < b & c > d "quoted"`,
		},
	}

	out := FormatTelegramHTML(ev)
	if !strings.HasPrefix(out, "⚠️ <b>") {
		t.Fatalf("missing severity icon/bold header: %q", out)
	}
	for _, rawForbidden := range []string{`<script>`, `<b>raw</b>`, `<alice&bob>`, `"quoted"`} {
		if strings.Contains(out, rawForbidden) {
			t.Fatalf("unescaped payload %q found in HTML output: %s", rawForbidden, out)
		}
	}
	for _, wantEscaped := range []string{
		`&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &amp; &#39;test&#39;`,
		`&lt;alice&amp;bob&gt;`,
		`&lt;b&gt;raw&lt;/b&gt;`,
		`• <b>username:</b> <code>&lt;script&gt;&amp;&#34;alice&#34;</code>`,
		`<i>2026-12-27 14:30:05 UTC</i>`,
	} {
		if !strings.Contains(out, wantEscaped) {
			t.Fatalf("expected escaped fragment %q in output:\n%s", wantEscaped, out)
		}
	}

	// Adversarial payload with heavy HTML entity expansion must stay <= 4096 runes with zero broken entities.
	bigMeta := make(map[string]string, 24)
	for i := 0; i < 24; i++ {
		bigMeta[strings.Repeat("k", 80)+string(rune('a'+i))] = strings.Repeat(`"<>&'`, 120)
	}
	hugeEv := Event{
		Type:      EventResourceAlert,
		Severity:  "error",
		Subject:   strings.Repeat(`"<>&`, 120),
		Message:   strings.Repeat(`"<>&`, 600),
		Timestamp: ts,
		Metadata:  bigMeta,
	}
	hugeOut := FormatTelegramHTML(hugeEv)
	if n := utf8.RuneCountInString(hugeOut); n > 4096 {
		t.Fatalf("FormatTelegramHTML exceeded Telegram 4096 rune cap: %d", n)
	}
	brokenEntityRe := regexp.MustCompile(`&(?:[^a-zA-Z#]|(?:amp|lt|gt|#34|#39)[^;]|$)`)
	if loc := brokenEntityRe.FindString(hugeOut); loc != "" {
		t.Fatalf("detected broken HTML entity %q in truncated output", loc)
	}
	if !strings.HasSuffix(hugeOut, "<i>2026-12-27 14:30:05 UTC</i>") {
		t.Fatalf("missing UTC footer on truncated output")
	}

	// Rich Daily Digest card escapes hostname and renders structured metrics.
	digestEv := Event{
		Type:      EventDailyDigest,
		Severity:  "info",
		Subject:   "VexTunnel Daily Digest (2026-12-27)",
		Timestamp: ts,
		Metadata: map[string]string{
			"hostname":         `edge-<1>&"prod"`,
			"day_utc":          "2026-12-26",
			"traffic_24h":      "3.0 MiB",
			"traffic_up_24h":   "1.0 MiB",
			"traffic_down_24h": "2.0 MiB",
			"users_active":     "4",
			"users_total":      "5",
			"users_expired":    "1",
			"users_exhausted":  "0",
			"live_sessions":    "2",
			"cpu":              "12.5%",
			"ram":              "44.0%",
			"disk":             "31.2%",
		},
	}
	digestHTML := FormatTelegramHTML(digestEv)
	for _, want := range []string{
		"📊 <b>VexTunnel Daily Digest (2026-12-27)</b>",
		`<b>Host:</b> <code>edge-&lt;1&gt;&amp;&#34;prod&#34;</code> (<code>2026-12-26</code>)`,
		`<b>24h Traffic:</b> <code>3.0 MiB</code> (↑ <code>1.0 MiB</code> / ↓ <code>2.0 MiB</code>)`,
		`<b>Subscribers:</b> <code>4</code> active / <code>5</code> total (<code>1</code> expired, <code>0</code> exhausted)`,
		`<b>Live Sessions:</b> <code>2</code>`,
		`<b>System:</b> CPU <code>12.5%</code> · RAM <code>44.0%</code> · Disk <code>31.2%</code>`,
	} {
		if !strings.Contains(digestHTML, want) {
			t.Fatalf("digest HTML missing %q:\n%s", want, digestHTML)
		}
	}
}

func TestTelegramHTMLParseErrorPlainTextFallback(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		attempts []telegramPayload
		failMode string
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var p telegramPayload
		_ = json.Unmarshal(raw, &p)
		mu.Lock()
		attempts = append(attempts, p)
		mode := failMode
		mu.Unlock()

		if mode == "entity" && p.ParseMode == "HTML" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: can't parse entities: Can't find end of the entity starting at byte offset 18"}`))
			return
		}
		if mode == "chat_not_found" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	token := "123456:FALLBACK_SECRET_TOKEN"

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.CooldownSec = 0
	cfg.TelegramBotToken = token
	cfg.AdminChatID = 555666
	cfg.TelegramAPIBase = tgSrv.URL

	now := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	d := New(Options{Config: &cfg, HTTPClient: tgSrv.Client(), Now: nowFn, Logger: logger})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	// 1. Entity parse 400 -> automatic plain-text retry succeeds!
	mu.Lock()
	failMode = "entity"
	mu.Unlock()

	res, err := d.SendTest(context.Background())
	if err != nil || len(res) != 1 || !res[0].OK || res[0].StatusCode != http.StatusOK {
		t.Fatalf("expected plain-text fallback retry to succeed, got res=%+v err=%v", res, err)
	}
	mu.Lock()
	if len(attempts) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 attempts (HTML + plain fallback), got %d", len(attempts))
	}
	if attempts[0].ParseMode != "HTML" || attempts[1].ParseMode != "" {
		mu.Unlock()
		t.Fatalf("unexpected parse_mode sequence: %+v", attempts)
	}
	if !strings.Contains(attempts[1].Text, "[OK] VexTunnel test alert") {
		mu.Unlock()
		t.Fatalf("fallback payload not plain text: %q", attempts[1].Text)
	}
	attempts = nil
	failMode = "chat_not_found"
	mu.Unlock()

	if strings.Contains(logBuf.String(), token) {
		t.Fatalf("bot token leaked into fallback warning log: %s", logBuf.String())
	}

	// 2. Non-entity 400 (chat not found) -> must NOT retry.
	clkMu.Lock()
	now = now.Add(10 * time.Second)
	clkMu.Unlock()

	res2, err := d.SendTest(context.Background())
	if err != nil || len(res2) != 1 || res2[0].OK || res2[0].StatusCode != http.StatusBadRequest {
		t.Fatalf("expected non-entity 400 to fail without retry, got res=%+v err=%v", res2, err)
	}
	mu.Lock()
	gotCount := len(attempts)
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("non-entity 400 should not retry; got %d attempts", gotCount)
	}
}
