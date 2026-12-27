package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestHooksDynamicLiveReloadAndQuotaFlagPreservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hooks.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: "argon2id$stub", QuotaBytes: 1000, MaxDevices: 1}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var (
		mu     sync.Mutex
		events []notify.Event
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev notify.Event
		if json.Unmarshal(raw, &ev) == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// Boot with notifications DISABLED.
	initCfg := notify.DefaultRuntimeConfig()
	disp := notify.New(notify.Options{
		Config:     &initCfg,
		HTTPClient: whSrv.Client(),
	})

	threshHook := buildQuotaThresholdHook(st, disp)
	exceedHook := buildQuotaExceededHook(st, disp)
	evictHook := buildSessionEvictedHook(disp)
	if threshHook == nil || exceedHook == nil || evictHook == nil {
		t.Fatal("expected non-nil dynamic hooks even when disabled at boot")
	}

	// Trigger quota threshold & exceeded while disabled -> must NOT burn alert_flags!
	threshHook("alice", 80, 800, 1000)
	exceedHook("alice")
	evictHook("alice", "1.1.1.1", "2.2.2.2", 1)

	u, err := st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if u.AlertFlags != 0 {
		t.Fatalf("AlertFlags = %d while QuotaAlerts disabled, want 0 (must not burn flags)", u.AlertFlags)
	}

	// Now live-enable notifications via Reconfigure (DeviceEvicted still default false per Decision 3A).
	liveCfg := notify.DefaultRuntimeConfig()
	liveCfg.Enabled = true
	liveCfg.WebhookURL = whSrv.URL
	liveCfg.CooldownSec = 300
	disp.Reconfigure(liveCfg)

	// Device eviction should STILL be suppressed while DeviceEvicted=false.
	evictHook("alice", "1.1.1.1", "2.2.2.2", 1)

	// Quota threshold & exceeded SHOULD now set flags and deliver.
	threshHook("alice", 80, 800, 1000)
	exceedHook("alice")

	// Enable DeviceEvicted and fire twice -> 1st enqueues, 2nd suppressed by 300s per-user cooldown.
	liveCfg.Events.DeviceEvicted = true
	disp.Reconfigure(liveCfg)
	evictHook("alice", "1.1.1.1", "2.2.2.2", 1)
	evictHook("alice", "2.2.2.2", "3.3.3.3", 1)

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := disp.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	u, err = st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser after enable: %v", err)
	}
	if (u.AlertFlags&store.AlertFlag80) == 0 || (u.AlertFlags&store.AlertFlag100) == 0 {
		t.Fatalf("expected AlertFlag80 and AlertFlag100 set after enabling, got %d", u.AlertFlags)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 3 {
		t.Fatalf("expected 3 events (quota_warning, quota_exceeded, 1x device_evicted), got %d: %+v", len(events), events)
	}
	if disp.Stats().Suppressed != 1 {
		t.Fatalf("expected 1 suppressed duplicate eviction event, got %+v", disp.Stats())
	}
}

func TestSeedNotifyRuntimeConfigOverlaysSQLite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "seed.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	fileCfg := config.NotifyConfig{
		Enabled:     false,
		WebhookURL:  "https://hooks.example.com/from-file",
		CooldownSec: 300,
		Events: config.NotifyEventsConfig{
			DaemonLifecycle: true,
			BruteForceBan:   true,
			QuotaAlerts:     true,
			UserExpired:     true,
		},
	}

	// Without SQLite override, fileCfg seeds base with BackupComplete=true, DeviceEvicted=false.
	seeded := seedNotifyRuntimeConfig(ctx, fileCfg, st, nil)
	if seeded.Enabled || seeded.WebhookURL != fileCfg.WebhookURL || !seeded.Events.BackupComplete || seeded.Events.DeviceEvicted {
		t.Fatalf("unexpected base seeded config: %+v", seeded)
	}

	// Store SQLite override enabling notifications and switching to Discord.
	override := seeded
	override.Enabled = true
	override.WebhookURL = "https://discord.com/api/webhooks/1234/token"
	override.DailyDigestEnabled = true
	override.DailyDigestHourUTC = 6
	blob, _ := json.Marshal(override)
	if err := st.UpsertSetting(ctx, notify.SettingNotifyConfig, string(blob)); err != nil {
		t.Fatalf("UpsertSetting: %v", err)
	}

	overlaid := seedNotifyRuntimeConfig(ctx, fileCfg, st, nil)
	if !overlaid.Enabled || overlaid.WebhookURL != override.WebhookURL || !overlaid.DailyDigestEnabled || overlaid.DailyDigestHourUTC != 6 {
		t.Fatalf("unexpected overlaid config: %+v", overlaid)
	}
}
