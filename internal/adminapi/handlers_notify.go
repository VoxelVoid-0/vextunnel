package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// BotController manages the optional interactive Telegram admin bot lifecycle
// and scheduled backup document push. Implemented by internal/tgbot.Bot.
type BotController interface {
	Reconfigure(cfg notify.RuntimeConfig)
	Status() notify.BotStatus
	SendAutoBackup(ctx context.Context, dbPath, filename string, sizeBytes int64) error
}

type flexAdminChatID int64

func (f *flexAdminChatID) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return errors.New("empty admin_chat_id")
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		if raw = strings.TrimSpace(s); raw == "" {
			*f = 0
			return nil
		}
	}
	v, err := parseStrictInt64(raw)
	if err != nil {
		return err
	}
	*f = flexAdminChatID(v)
	return nil
}

func parseStrictInt64(s string) (int64, error) {
	if s == "" || s == "-" {
		return 0, errors.New("invalid integer")
	}
	start := 0
	if s[0] == '-' {
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("invalid integer")
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

type notifySettingsResponse struct {
	Enabled                bool                `json:"enabled"`
	TelegramBotTokenSet    bool                `json:"telegram_bot_token_set"`
	TelegramBotTokenMasked string              `json:"telegram_bot_token_masked"`
	AdminChatID            int64               `json:"admin_chat_id"`
	TelegramChatID         string              `json:"telegram_chat_id"`
	EffectiveAlertChatID   string              `json:"effective_alert_chat_id"`
	BotEnabled             bool                `json:"bot_enabled"`
	AutoBackupTelegram     bool                `json:"auto_backup_telegram"`
	BotStatus              notify.BotStatus    `json:"bot_status"`
	WebhookURLSet          bool                `json:"webhook_url_set"`
	WebhookURLMasked       string              `json:"webhook_url_masked"`
	WebhookKind            string              `json:"webhook_kind"`
	WebhookSecretSet       bool                `json:"webhook_secret_set"`
	WebhookSecretMasked    string              `json:"webhook_secret_masked"`
	CooldownSec            int                 `json:"cooldown_sec"`
	Events                 notify.EventsConfig `json:"events"`
	DailyDigestEnabled     bool                `json:"daily_digest_enabled"`
	DailyDigestHourUTC     int                 `json:"daily_digest_hour_utc"`
	ResourceAlertEnabled   bool                `json:"resource_alert_enabled"`
	DiskThresholdPct       int                 `json:"disk_threshold_pct"`
	RAMThresholdPct        int                 `json:"ram_threshold_pct"`
	Stats                  notify.Stats        `json:"stats"`
}

type notifyEventsPatch struct {
	DaemonLifecycle *bool `json:"daemon_lifecycle"`
	BruteForceBan   *bool `json:"brute_force_ban"`
	QuotaAlerts     *bool `json:"quota_alerts"`
	UserExpired     *bool `json:"user_expired"`
	BackupComplete  *bool `json:"backup_complete"`
	DeviceEvicted   *bool `json:"device_evicted"`
}

type notifySettingsPutRequest struct {
	Enabled              *bool              `json:"enabled"`
	TelegramBotToken     *string            `json:"telegram_bot_token"`
	AdminChatID          *flexAdminChatID   `json:"admin_chat_id"`
	TelegramChatID       *string            `json:"telegram_chat_id"`
	TelegramAPIBase      *string            `json:"telegram_api_base"`
	BotEnabled           *bool              `json:"bot_enabled"`
	AutoBackupTelegram   *bool              `json:"auto_backup_telegram"`
	WebhookURL           *string            `json:"webhook_url"`
	WebhookSecret        *string            `json:"webhook_secret"`
	CooldownSec          *int               `json:"cooldown_sec"`
	Events               *notifyEventsPatch `json:"events"`
	DailyDigestEnabled   *bool              `json:"daily_digest_enabled"`
	DailyDigestHourUTC   *int               `json:"daily_digest_hour_utc"`
	ResourceAlertEnabled *bool              `json:"resource_alert_enabled"`
	DiskThresholdPct     *int               `json:"disk_threshold_pct"`
	RAMThresholdPct      *int               `json:"ram_threshold_pct"`
}

func (s *Server) loadNotifyConfig(ctx context.Context) (notify.RuntimeConfig, error) {
	base := notify.DefaultRuntimeConfig()
	if s.opts.Notifier != nil {
		base = s.opts.Notifier.ConfigSnapshot()
	}
	raw, err := s.opts.Store.GetSetting(ctx, notify.SettingNotifyConfig)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return base.Normalize(), nil
		}
		return base.Normalize(), err
	}
	merged, err := notify.OverlayJSON(base, raw)
	if err != nil {
		return base.Normalize(), err
	}
	return merged, nil
}

func (s *Server) buildNotifySettingsResponse(cfg notify.RuntimeConfig) notifySettingsResponse {
	var stats notify.Stats
	if s.opts.Notifier != nil {
		stats = s.opts.Notifier.Stats()
	}
	botStatus := notify.BotStatus{State: notify.BotStateOff}
	if s.opts.Bot != nil {
		botStatus = s.opts.Bot.Status()
		if botStatus.State == "" {
			botStatus.State = notify.BotStateOff
		}
	}
	return notifySettingsResponse{
		Enabled:                cfg.Enabled,
		TelegramBotTokenSet:    cfg.TelegramBotToken != "",
		TelegramBotTokenMasked: notify.MaskTelegramToken(cfg.TelegramBotToken),
		AdminChatID:            cfg.AdminChatID,
		TelegramChatID:         cfg.TelegramChatID,
		EffectiveAlertChatID:   cfg.EffectiveAlertChatID(),
		BotEnabled:             cfg.BotEnabled,
		AutoBackupTelegram:     cfg.AutoBackupTelegram,
		BotStatus:              botStatus,
		WebhookURLSet:          cfg.WebhookURL != "",
		WebhookURLMasked:       notify.MaskWebhookURL(cfg.WebhookURL),
		WebhookKind:            notify.DetectWebhookKind(cfg.WebhookURL),
		WebhookSecretSet:       cfg.WebhookSecret != "",
		WebhookSecretMasked:    notify.MaskSecret(cfg.WebhookSecret),
		CooldownSec:            cfg.CooldownSec,
		Events:                 cfg.Events,
		DailyDigestEnabled:     cfg.DailyDigestEnabled,
		DailyDigestHourUTC:     cfg.DailyDigestHourUTC,
		ResourceAlertEnabled:   cfg.ResourceAlertEnabled,
		DiskThresholdPct:       cfg.DiskThresholdPct,
		RAMThresholdPct:        cfg.RAMThresholdPct,
		Stats:                  stats,
	}
}

func (s *Server) handleGetNotifySettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadNotifyConfig(r.Context())
	if err != nil {
		s.handleStoreError(w, "load notify settings", err)
		return
	}
	writeJSON(w, http.StatusOK, s.buildNotifySettingsResponse(cfg))
}

func (s *Server) handlePutNotifySettings(w http.ResponseWriter, r *http.Request) {
	var req notifySettingsPutRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}

	ctx := r.Context()
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()

	next, err := s.loadNotifyConfig(ctx)
	if err != nil {
		s.handleStoreError(w, "load notify settings", err)
		return
	}

	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.TelegramBotToken != nil {
		next.TelegramBotToken = strings.TrimSpace(*req.TelegramBotToken)
	}
	if req.AdminChatID != nil {
		next.AdminChatID = int64(*req.AdminChatID)
	}
	if req.TelegramChatID != nil {
		next.TelegramChatID = strings.TrimSpace(*req.TelegramChatID)
	}
	if req.TelegramAPIBase != nil {
		next.TelegramAPIBase = strings.TrimRight(strings.TrimSpace(*req.TelegramAPIBase), "/")
	}
	if req.BotEnabled != nil {
		next.BotEnabled = *req.BotEnabled
	}
	if req.AutoBackupTelegram != nil {
		next.AutoBackupTelegram = *req.AutoBackupTelegram
	}
	if req.WebhookURL != nil {
		next.WebhookURL = strings.TrimSpace(*req.WebhookURL)
	}
	if req.WebhookSecret != nil {
		next.WebhookSecret = strings.TrimSpace(*req.WebhookSecret)
	}
	if req.CooldownSec != nil {
		next.CooldownSec = *req.CooldownSec
	}
	if req.Events != nil {
		if req.Events.DaemonLifecycle != nil {
			next.Events.DaemonLifecycle = *req.Events.DaemonLifecycle
		}
		if req.Events.BruteForceBan != nil {
			next.Events.BruteForceBan = *req.Events.BruteForceBan
		}
		if req.Events.QuotaAlerts != nil {
			next.Events.QuotaAlerts = *req.Events.QuotaAlerts
		}
		if req.Events.UserExpired != nil {
			next.Events.UserExpired = *req.Events.UserExpired
		}
		if req.Events.BackupComplete != nil {
			next.Events.BackupComplete = *req.Events.BackupComplete
		}
		if req.Events.DeviceEvicted != nil {
			next.Events.DeviceEvicted = *req.Events.DeviceEvicted
		}
	}
	if req.DailyDigestEnabled != nil {
		next.DailyDigestEnabled = *req.DailyDigestEnabled
	}
	if req.DailyDigestHourUTC != nil {
		next.DailyDigestHourUTC = *req.DailyDigestHourUTC
	}
	if req.ResourceAlertEnabled != nil {
		next.ResourceAlertEnabled = *req.ResourceAlertEnabled
	}
	if req.DiskThresholdPct != nil {
		next.DiskThresholdPct = *req.DiskThresholdPct
	}
	if req.RAMThresholdPct != nil {
		next.RAMThresholdPct = *req.RAMThresholdPct
	}

	if err := next.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "notify: invalid notification configuration: "))
		return
	}
	next = next.Normalize()

	encoded, err := json.Marshal(next)
	if err != nil {
		s.logger.Error("failed to marshal notify settings", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := s.opts.Store.UpsertSetting(ctx, notify.SettingNotifyConfig, string(encoded)); err != nil {
		s.handleStoreError(w, "save notify settings", err)
		return
	}
	if s.opts.Notifier != nil {
		s.opts.Notifier.Reconfigure(next)
	}
	if s.opts.Bot != nil {
		s.opts.Bot.Reconfigure(next)
	}

	detail := fmt.Sprintf(
		"enabled=%t telegram=%t bot=%t auto_backup_tg=%t webhook=%s cooldown=%ds digest=%t(%02d:00Z) resource=%t(disk=%d%%,ram=%d%%)",
		next.Enabled,
		next.HasTelegram(),
		next.BotEnabled,
		next.AutoBackupTelegram,
		notify.DetectWebhookKind(next.WebhookURL),
		next.CooldownSec,
		next.DailyDigestEnabled,
		next.DailyDigestHourUTC,
		next.ResourceAlertEnabled,
		next.DiskThresholdPct,
		next.RAMThresholdPct,
	)
	_ = s.opts.Store.RecordAudit(ctx, "admin_notify_settings_update", "", auditClientIP(ctx), detail)

	writeJSON(w, http.StatusOK, s.buildNotifySettingsResponse(next))
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if s.opts.Notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "notification dispatcher unavailable")
		return
	}
	results, err := s.opts.Notifier.SendTest(r.Context())
	if err != nil {
		switch {
		case errors.Is(err, notify.ErrNoChannelsConfigured):
			writeError(w, http.StatusBadRequest, "no notification channels configured")
		case errors.Is(err, notify.ErrTestRateLimited):
			writeError(w, http.StatusTooManyRequests, "test alert rate limited; please wait 5 seconds")
		default:
			writeError(w, http.StatusInternalServerError, "failed to send test notification")
		}
		return
	}

	allOK := len(results) > 0
	parts := make([]string, 0, len(results))
	for _, res := range results {
		if !res.OK {
			allOK = false
		}
		state := "ok"
		if !res.OK {
			state = "fail"
		}
		parts = append(parts, fmt.Sprintf("%s=%s(%d)", res.Channel, state, res.StatusCode))
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_notify_test", "", auditClientIP(r.Context()), strings.Join(parts, " "))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      allOK,
		"results": results,
		"stats":   s.opts.Notifier.Stats(),
	})
}
