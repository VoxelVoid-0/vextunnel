package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type testNotifyHTTPClientKey struct{}

func withNotifyHTTPClient(ctx context.Context, client *http.Client) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, testNotifyHTTPClientKey{}, client)
}

func notifyHTTPClientFromContext(ctx context.Context) *http.Client {
	if ctx == nil {
		return nil
	}
	client, _ := ctx.Value(testNotifyHTTPClientKey{}).(*http.Client)
	return client
}

func seedNotifyRuntimeConfig(ctx context.Context, cfg config.NotifyConfig, st *store.Store, logger *slog.Logger) notify.RuntimeConfig {
	base := notify.RuntimeConfig{
		Enabled:            cfg.Enabled,
		TelegramBotToken:   cfg.TelegramBotToken,
		AdminChatID:        cfg.AdminChatID,
		TelegramChatID:     cfg.TelegramChatID,
		TelegramAPIBase:    cfg.TelegramAPIBase,
		BotEnabled:         cfg.BotEnabled,
		AutoBackupTelegram: cfg.AutoBackupTelegram,
		WebhookURL:         cfg.WebhookURL,
		WebhookSecret:      cfg.WebhookSecret,
		CooldownSec:        cfg.CooldownSec,
		Events: notify.EventsConfig{
			DaemonLifecycle: cfg.Events.DaemonLifecycle,
			BruteForceBan:   cfg.Events.BruteForceBan,
			QuotaAlerts:     cfg.Events.QuotaAlerts,
			UserExpired:     cfg.Events.UserExpired,
			BackupComplete:  true,
			DeviceEvicted:   false, // Decision 3A: opt-in by default
		},
		DailyDigestEnabled:   false,
		DailyDigestHourUTC:   0,
		ResourceAlertEnabled: false,
		DiskThresholdPct:     notify.DefaultDiskThresholdPct,
		RAMThresholdPct:      notify.DefaultRAMThresholdPct,
	}.Normalize()

	if st == nil {
		return base
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	raw, err := st.GetSetting(readCtx, notify.SettingNotifyConfig)
	if err != nil {
		if !errors.Is(err, store.ErrSettingNotFound) && logger != nil {
			logger.Warn("failed to read stored notify.config, falling back to config.json", "err", err)
		}
		return base
	}
	merged, err := notify.OverlayJSON(base, raw)
	if err != nil {
		if logger != nil {
			logger.Warn("invalid stored notify.config JSON, falling back to config.json", "err", err)
		}
		return base
	}
	return merged
}

func buildQuotaExceededHook(st *store.Store, n *notify.Dispatcher) func(string) {
	return func(username string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = st.RecordAudit(ctx, "quota_exceeded", username, "", "hard cap reached")
		if n == nil || !n.IsEventEnabled(notify.EventQuotaExceeded) {
			return
		}
		newlySet, err := st.MarkAlertFlag(ctx, username, store.AlertFlag100)
		if err == nil && !newlySet {
			return
		}
		meta := map[string]string{"username": username}
		if u, err := st.GetUser(ctx, username); err == nil && u != nil {
			meta = notify.PopulateUserMetadata(meta, *u)
		}
		n.Notify(notify.Event{
			Type:     notify.EventQuotaExceeded,
			Severity: "warn",
			Subject:  "User quota exhausted",
			Message:  fmt.Sprintf("User %s reached 100%% quota and was disconnected", username),
			Key:      username + ":100",
			Metadata: meta,
		})
	}
}

func buildUserExpiredHook(st *store.Store, n *notify.Dispatcher) func(string) {
	return func(username string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		now := time.Now().UTC()
		wantAlert := n != nil && n.IsEventEnabled(notify.EventUserExpired)
		u, newlyAlerted, err := st.ExpireUserNow(ctx, username, now, wantAlert)
		if err != nil {
			_ = st.RecordAudit(ctx, "user_expired", username, "", "account expired")
			return
		}
		if !wantAlert || !newlyAlerted || u == nil {
			return
		}
		var expUnix int64
		if !u.ExpiresAt.IsZero() {
			expUnix = u.ExpiresAt.UTC().Unix()
		}
		ev := notify.Event{
			Type:      notify.EventUserExpired,
			Severity:  "info",
			Subject:   "User account expired",
			Message:   fmt.Sprintf("User %s expired and active sessions were closed", username),
			Key:       fmt.Sprintf("%s:expired:%d", u.Username, expUnix),
			Timestamp: now,
			Metadata:  notify.PopulateUserMetadata(nil, *u),
		}
		if !n.Notify(ev) {
			_ = st.ClearAlertFlag(ctx, username, store.AlertFlagExpired)
		}
	}
}

func buildQuotaThresholdHook(st *store.Store, n *notify.Dispatcher) func(string, int, int64, int64) {
	if st == nil || n == nil {
		return nil
	}
	return func(username string, pct int, usedBytes, quotaBytes int64) {
		if !n.IsEventEnabled(notify.EventQuotaWarning) {
			return
		}
		flag := store.AlertFlag80
		if pct >= 90 {
			flag = store.AlertFlag90
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		newlySet, err := st.MarkAlertFlag(ctx, username, flag)
		if err != nil || !newlySet {
			return
		}
		meta := map[string]string{
			"username": username,
			"percent":  strconv.Itoa(pct),
		}
		if u, err := st.GetUser(ctx, username); err == nil && u != nil {
			meta = notify.PopulateUserMetadata(meta, *u)
		}
		meta["used_bytes"] = strconv.FormatInt(usedBytes, 10)
		meta["quota_bytes"] = strconv.FormatInt(quotaBytes, 10)
		n.Notify(notify.Event{
			Type:     notify.EventQuotaWarning,
			Severity: "warn",
			Subject:  fmt.Sprintf("User quota at %d%%", pct),
			Message:  fmt.Sprintf("User %s has consumed %d of %d bytes", username, usedBytes, quotaBytes),
			Key:      fmt.Sprintf("%s:%d", username, pct),
			Metadata: meta,
		})
	}
}

func buildIPBannedHook(st *store.Store, n *notify.Dispatcher) func(netip.Addr, int) {
	return func(ip netip.Addr, failures int) {
		if st != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = st.RecordAudit(ctx, "ssh_ip_banned", "", ip.String(), fmt.Sprintf("failures=%d", failures))
			cancel()
		}
		if n == nil || !n.IsEventEnabled(notify.EventBruteForceBan) {
			return
		}
		n.Notify(notify.Event{
			Type:     notify.EventBruteForceBan,
			Severity: "warn",
			Subject:  "SSH brute-force IP banned",
			Message:  fmt.Sprintf("IP %s temporarily banned after %d failed logins", ip.String(), failures),
			Key:      ip.String(),
			Metadata: map[string]string{"ip": ip.String(), "failures": fmt.Sprintf("%d", failures)},
		})
	}
}

func buildSessionEvictedHook(st *store.Store, n *notify.Dispatcher) func(username, oldIP, newIP string, count int) {
	if n == nil {
		return nil
	}
	return func(username, oldIP, newIP string, count int) {
		if !n.IsEventEnabled(notify.EventDeviceEvicted) {
			return
		}
		meta := map[string]string{
			"username":      username,
			"old_ip":        oldIP,
			"new_ip":        newIP,
			"evicted_count": strconv.Itoa(count),
		}
		if st != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if u, err := st.GetUser(ctx, username); err == nil && u != nil {
				meta = notify.PopulateUserMetadata(meta, *u)
			}
			cancel()
		}
		n.Notify(notify.Event{
			Type:     notify.EventDeviceEvicted,
			Severity: "warn",
			Subject:  fmt.Sprintf("Device evicted for %s", username),
			Message:  fmt.Sprintf("User %s exceeded max_devices: evicted %d session(s) from %s for new login from %s", username, count, oldIP, newIP),
			Key:      username,
			Metadata: meta,
		})
	}
}
