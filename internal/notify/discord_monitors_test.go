package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDiscordWebhookDetectionAndFormatting(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want bool
		kind string
	}{
		{"https://discord.com/api/webhooks/123456/secret-token", true, WebhookKindDiscord},
		{"https://discordapp.com/api/webhooks/123456/secret-token", true, WebhookKindDiscord},
		{"https://ptb.discord.com/api/webhooks/123456/secret-token", true, WebhookKindDiscord},
		{"https://canary.discord.com/api/webhooks/123456/secret-token", true, WebhookKindDiscord},
		{"https://canary.discordapp.com/api/v10/webhooks/123456/secret-token", true, WebhookKindDiscord},
		{"https://evil-discord.com/api/webhooks/123456/secret-token", false, WebhookKindGeneric},
		{"https://discord.com/other/path", false, WebhookKindGeneric},
		{"https://hooks.example.com/notify", false, WebhookKindGeneric},
		{"", false, WebhookKindNone},
	}
	for _, tc := range cases {
		if got := IsDiscordWebhookURL(tc.raw); got != tc.want {
			t.Errorf("IsDiscordWebhookURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
		if got := DetectWebhookKind(tc.raw); got != tc.kind {
			t.Errorf("DetectWebhookKind(%q) = %q, want %q", tc.raw, got, tc.kind)
		}
	}

	// Verify truncation and color mapping.
	ev := Event{
		Type:      EventResourceAlert,
		Severity:  "error",
		Subject:   strings.Repeat("A", 300),
		Message:   strings.Repeat("B", 2500),
		Timestamp: time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC),
		Metadata: map[string]string{
			"metric": "disk",
			"detail": strings.Repeat("C", 1200),
		},
	}
	raw, err := FormatDiscordPayload(ev)
	if err != nil {
		t.Fatalf("FormatDiscordPayload: %v", err)
	}
	var payload discordWebhookPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal discord payload: %v", err)
	}
	if payload.Username != "VexTunnel" || len(payload.Embeds) != 1 {
		t.Fatalf("unexpected discord payload envelope: %+v", payload)
	}
	em := payload.Embeds[0]
	if em.Color != discordColorError {
		t.Fatalf("embed color = %#x, want %#x", em.Color, discordColorError)
	}
	if len([]rune(em.Title)) != discordMaxTitleRunes || !strings.HasSuffix(em.Title, "...") {
		t.Fatalf("title not truncated safely: len=%d", len([]rune(em.Title)))
	}
	if len([]rune(em.Description)) != discordMaxDescriptionRunes || !strings.HasSuffix(em.Description, "...") {
		t.Fatalf("description not truncated safely: len=%d", len([]rune(em.Description)))
	}
	if len(em.Fields) != 2 || len([]rune(em.Fields[0].Value)) != discordMaxFieldValueRunes {
		t.Fatalf("unexpected embed fields: %+v", em.Fields)
	}
}

func TestDispatcherDiscordVsGenericHMACAndLiveReconfigure(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		discordBody []byte
		discordSig  string
		genericBody []byte
		genericSig  string
	)
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			if strings.Contains(r.URL.Host, "discord.com") {
				discordBody = raw
				discordSig = r.Header.Get("X-VexTunnel-Signature")
			} else {
				genericBody = raw
				genericSig = r.Header.Get("X-VexTunnel-Signature")
			}
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body:       io.NopCloser(bytes.NewReader(nil)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	// Start disabled (mirrors config.json notify.enabled=false).
	initCfg := DefaultRuntimeConfig()
	d := New(Options{
		Config:     &initCfg,
		HTTPClient: mockClient,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	if d.IsEventEnabled(EventDaemonStart) {
		t.Fatal("expected IsEventEnabled=false while disabled")
	}
	if d.Notify(Event{Type: EventDaemonStart, Subject: "boot", Message: "ignored"}) {
		t.Fatal("Notify should return false while disabled")
	}

	// Live reconfigure to Discord webhook without restart.
	discordCfg := DefaultRuntimeConfig()
	discordCfg.Enabled = true
	discordCfg.CooldownSec = 0
	discordCfg.WebhookURL = "https://discord.com/api/webhooks/99887766/SecretTokenXYZ"
	discordCfg.WebhookSecret = "ignored-for-discord"
	d.Reconfigure(discordCfg)

	if !d.IsEventEnabled(EventDaemonStart) {
		t.Fatal("expected IsEventEnabled=true after Reconfigure")
	}
	if d.IsEventEnabled(EventDeviceEvicted) {
		t.Fatal("expected EventDeviceEvicted default false (Decision 3A)")
	}
	if !d.Notify(Event{Type: EventDaemonStart, Severity: "ok", Subject: "Online", Message: "Daemon up"}) {
		t.Fatal("Notify to Discord failed")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(discordBody) > 0
		mu.Unlock()
		if got {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	if len(discordBody) == 0 {
		mu.Unlock()
		t.Fatal("Discord webhook did not receive payload")
	}
	if discordSig != "" {
		mu.Unlock()
		t.Fatalf("Discord webhook should not send HMAC header, got %q", discordSig)
	}
	var dp discordWebhookPayload
	if err := json.Unmarshal(discordBody, &dp); err != nil || dp.Username != "VexTunnel" || len(dp.Embeds) != 1 {
		mu.Unlock()
		t.Fatalf("invalid Discord payload: %s (err=%v)", string(discordBody), err)
	}
	mu.Unlock()

	// Live reconfigure to generic webhook with HMAC secret.
	genericCfg := DefaultRuntimeConfig()
	genericCfg.Enabled = true
	genericCfg.CooldownSec = 0
	genericCfg.WebhookURL = "https://hooks.example.com/vextunnel"
	genericCfg.WebhookSecret = "my-hmac-secret"
	d.Reconfigure(genericCfg)

	if !d.Notify(Event{Type: EventBackupComplete, Subject: "Backup", Message: "done"}) {
		t.Fatal("Notify to generic webhook failed")
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(genericBody) > 0
		mu.Unlock()
		if got {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(genericBody) == 0 {
		t.Fatal("generic webhook did not receive payload")
	}
	mac := hmac.New(sha256.New, []byte("my-hmac-secret"))
	_, _ = mac.Write(genericBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if genericSig != wantSig {
		t.Fatalf("generic HMAC = %q, want %q", genericSig, wantSig)
	}
}

func TestSafeDialerSSRFShieldBlocksLoopbackAndMetadata(t *testing.T) {
	t.Parallel()

	var hit atomic.Int32
	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer loopbackSrv.Close()

	// Do NOT inject HTTPClient — exercise production newHTTPClient with SafeDialer.
	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = loopbackSrv.URL + "/secret-path-token"
	d := New(Options{
		Config:  &cfg,
		Timeout: 2 * time.Second,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	results, err := d.SendTest(context.Background())
	if err != nil {
		t.Fatalf("SendTest unexpected top-level err: %v", err)
	}
	if len(results) != 1 || results[0].OK {
		t.Fatalf("expected loopback webhook to be blocked by SafeDialer, got %+v", results)
	}
	if hit.Load() != 0 {
		t.Fatalf("loopback server was hit %d times despite SSRF shield", hit.Load())
	}
	if strings.Contains(results[0].Error, "secret-path-token") {
		t.Fatalf("webhook secret path leaked in SendTest error: %q", results[0].Error)
	}

	// Verify metadata IP 169.254.169.254 is also blocked by SafeDialer.
	cfg.WebhookURL = "http://169.254.169.254/latest/meta-data"
	d.Reconfigure(cfg)
	d.mu.Lock()
	d.lastTestAt = time.Time{} // reset rate limit for second probe
	d.mu.Unlock()

	results, err = d.SendTest(context.Background())
	if err != nil {
		t.Fatalf("SendTest metadata unexpected err: %v", err)
	}
	if len(results) != 1 || results[0].OK {
		t.Fatalf("expected metadata IP to be blocked, got %+v", results)
	}
}

func TestSendTestRateLimitAndNoChannels(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := DefaultRuntimeConfig()
	d := New(Options{
		Config:     &cfg,
		HTTPClient: srv.Client(),
		Now:        nowFn,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	if _, err := d.SendTest(context.Background()); !errors.Is(err, ErrNoChannelsConfigured) {
		t.Fatalf("SendTest without channels err = %v, want ErrNoChannelsConfigured", err)
	}

	// Configuring a channel immediately works (no-channel error didn't consume rate limit).
	cfg.TelegramBotToken = "123456:SECRET_TG_TOKEN"
	cfg.TelegramChatID = "42"
	cfg.TelegramAPIBase = srv.URL
	cfg.WebhookURL = srv.URL + "/hook"
	d.Reconfigure(cfg)

	res, err := d.SendTest(context.Background())
	if err != nil {
		t.Fatalf("SendTest #1 failed: %v", err)
	}
	if len(res) != 2 || !res[0].OK || !res[1].OK {
		t.Fatalf("SendTest #1 results = %+v, want 2 ok channels", res)
	}

	// Second call within 5s is rate limited.
	if _, err := d.SendTest(context.Background()); !errors.Is(err, ErrTestRateLimited) {
		t.Fatalf("SendTest #2 within 5s err = %v, want ErrTestRateLimited", err)
	}

	// Advance clock by 5s -> succeeds again.
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	if _, err := d.SendTest(context.Background()); err != nil {
		t.Fatalf("SendTest #3 after 5s failed: %v", err)
	}
}

func TestMaskingAndOverlayClear(t *testing.T) {
	t.Parallel()

	if got := MaskTelegramToken("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"); !strings.HasPrefix(got, "123456789:••••••••") || !strings.HasSuffix(got, "Dsaw") || strings.Contains(got, "AAHdq") {
		t.Fatalf("unexpected MaskTelegramToken: %q", got)
	}
	if got := MaskWebhookURL("https://discord.com/api/webhooks/987654321/SuperSecretWebhookToken"); got != "https://discord.com/api/webhooks/987654321/••••••••" {
		t.Fatalf("unexpected Discord MaskWebhookURL: %q", got)
	}
	if got := MaskWebhookURL("https://hooks.example.com/v1/secret-token?key=abc"); got != "https://hooks.example.com/v1/••••••••" || strings.Contains(got, "secret-token") || strings.Contains(got, "abc") {
		t.Fatalf("unexpected generic MaskWebhookURL: %q", got)
	}
	if got := MaskSecret("super-secret-hmac-key"); strings.Contains(got, "super-secret") || !strings.HasSuffix(got, "-key") {
		t.Fatalf("unexpected MaskSecret: %q", got)
	}

	// Verify clearing a config.json-seeded secret persists as "" across OverlayJSON.
	base := DefaultRuntimeConfig()
	base.TelegramBotToken = "123:from-config-json"
	base.WebhookURL = "https://hooks.example.com/from-config"

	cleared := base
	cleared.TelegramBotToken = ""
	cleared.WebhookURL = ""
	blob, err := json.Marshal(cleared)
	if err != nil {
		t.Fatalf("marshal cleared: %v", err)
	}
	overlaid, err := OverlayJSON(base, string(blob))
	if err != nil {
		t.Fatalf("OverlayJSON: %v", err)
	}
	if overlaid.TelegramBotToken != "" || overlaid.WebhookURL != "" {
		t.Fatalf("cleared secrets resurrected from base: %+v", overlaid)
	}
}

func TestDailyDigestMonitorIdempotencyAcrossRestarts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "digest.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: "argon2id$stub", MaxDevices: 2}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.AddUsageBatch(ctx, []store.UsageDelta{{Username: "alice", UpBytes: 1024 * 1024, DownBytes: 2 * 1024 * 1024}}); err != nil {
		t.Fatalf("AddUsageBatch: %v", err)
	}

	var (
		mu     sync.Mutex
		events []Event
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev Event
		if json.Unmarshal(raw, &ev) == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	now := time.Date(2026, 12, 27, 8, 5, 0, 0, time.UTC)
	var clkMu sync.Mutex
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = whSrv.URL
	cfg.DailyDigestEnabled = true
	cfg.DailyDigestHourUTC = 8
	d := New(Options{Config: &cfg, HTTPClient: whSrv.Client(), Now: nowFn})

	mon1 := NewMonitor(MonitorOptions{
		Dispatcher:     d,
		Store:          st,
		Telemetry:      func() telemetry.Snapshot { return telemetry.Snapshot{Hostname: "edge-1", CPUAvailable: true, CPUPercent: 12.5, RAMAvailable: true, RAMUsedPct: 44.0, DiskAvailable: true, DiskUsedPct: 31.2} },
		ActiveSessions: func() int { return 3 },
		Now:            nowFn,
	})
	mon1.RunOnce(ctx)
	// Running again in the same hour must be idempotent.
	mon1.RunOnce(ctx)

	// Simulated daemon restart with a brand-new Monitor on the same UTC day must NOT re-send.
	mon2 := NewMonitor(MonitorOptions{
		Dispatcher:     d,
		Store:          st,
		Telemetry:      func() telemetry.Snapshot { return telemetry.Snapshot{Hostname: "edge-1"} },
		ActiveSessions: func() int { return 3 },
		Now:            nowFn,
	})
	mon2.RunOnce(ctx)

	// Next UTC day at hour 8 SHOULD send a second digest.
	clkMu.Lock()
	now = now.AddDate(0, 0, 1)
	clkMu.Unlock()
	mon2.RunOnce(ctx)

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := d.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("expected exactly 2 daily digests across 2 UTC days, got %d: %+v", len(events), events)
	}
	if events[0].Type != EventDailyDigest || !strings.Contains(events[0].Message, "Live sessions: 3") {
		t.Fatalf("unexpected digest payload: %+v", events[0])
	}
}

func TestResourceAlertHysteresisAndSixHourCooldown(t *testing.T) {
	t.Parallel()

	var (
		mu     sync.Mutex
		events []Event
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev Event
		if json.Unmarshal(raw, &ev) == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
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

	snap := telemetry.Snapshot{
		Hostname:      "node-1",
		DiskAvailable: true,
		DiskUsedPct:   90.0,
		DiskUsedGiB:   90,
		DiskTotalGiB:  100,
		RAMAvailable:  true,
		RAMUsedPct:    40.0,
	}
	var snapMu sync.Mutex

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = whSrv.URL
	cfg.CooldownSec = 10 // short global cooldown must NOT override 6h resource cooldown
	cfg.ResourceAlertEnabled = true
	cfg.DiskThresholdPct = 85
	cfg.RAMThresholdPct = 90
	d := New(Options{Config: &cfg, HTTPClient: whSrv.Client(), Now: nowFn})

	mon := NewMonitor(MonitorOptions{
		Dispatcher: d,
		Telemetry: func() telemetry.Snapshot {
			snapMu.Lock()
			defer snapMu.Unlock()
			return snap
		},
		Now: nowFn,
	})

	ctx := context.Background()
	// Sample 1 high, then drops below threshold -> hysteresis resets (0 alerts).
	mon.RunOnce(ctx)
	snapMu.Lock()
	snap.DiskUsedPct = 70.0
	snapMu.Unlock()
	mon.RunOnce(ctx)

	// Two consecutive high samples -> emits 1 disk alert.
	snapMu.Lock()
	snap.DiskUsedPct = 91.0
	snapMu.Unlock()
	mon.RunOnce(ctx)
	mon.RunOnce(ctx)

	// Advance 1 hour (< 6h cooldown) -> suppressed.
	clkMu.Lock()
	now = now.Add(time.Hour)
	clkMu.Unlock()
	mon.RunOnce(ctx)

	// Advance 5h + 1m (>= 6h total) -> emits 2nd disk alert.
	clkMu.Lock()
	now = now.Add(5*time.Hour + time.Minute)
	clkMu.Unlock()
	mon.RunOnce(ctx)

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := d.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("expected 2 disk alerts (with hysteresis & 6h cooldown), got %d: %+v", len(events), events)
	}
	if events[0].Type != EventResourceAlert || events[0].Key != "resource:disk" {
		t.Fatalf("unexpected resource alert: %+v", events[0])
	}
}
