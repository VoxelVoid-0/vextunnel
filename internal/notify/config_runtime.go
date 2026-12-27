package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// SettingNotifyConfig stores live-reloaded notification settings JSON in SQLite settings.
	SettingNotifyConfig = "notify.config"
	// SettingNotifyLastDigestDay stores the last UTC YYYY-MM-DD day a Daily Digest was sent.
	SettingNotifyLastDigestDay = "notify.last_digest_day"

	DefaultCooldownSec       = 300
	MaxCooldownSec           = 86400
	DefaultDiskThresholdPct  = 85
	DefaultRAMThresholdPct   = 90
	MinResourceThresholdPct  = 50
	MaxResourceThresholdPct  = 99
	ResourceAlertCooldownSec = 21600 // 6 hours
	TestAlertRateLimit       = 5 * time.Second
)

var (
	// ErrInvalidConfig indicates an invalid runtime notification configuration.
	ErrInvalidConfig = errors.New("notify: invalid notification configuration")
	// ErrTestRateLimited indicates SendTest was called more than once per 5 seconds.
	ErrTestRateLimited = errors.New("notify: test alert rate limited (1 request per 5 seconds)")
	// ErrNoChannelsConfigured indicates neither Telegram nor Webhook is configured.
	ErrNoChannelsConfigured = errors.New("notify: no notification channels configured")
	// ErrDispatcherClosed indicates the dispatcher is nil or closed.
	ErrDispatcherClosed = errors.New("notify: dispatcher is closed")
)

// EventsConfig controls which event categories emit notifications.
type EventsConfig struct {
	DaemonLifecycle bool `json:"daemon_lifecycle"`
	BruteForceBan   bool `json:"brute_force_ban"`
	QuotaAlerts     bool `json:"quota_alerts"`
	UserExpired     bool `json:"user_expired"`
	BackupComplete  bool `json:"backup_complete"`
	DeviceEvicted   bool `json:"device_evicted"`
}

// DefaultEventsConfig returns the default per-event toggles (Decision 3A:
// device_evicted defaults to false/opt-in; all others default to true).
func DefaultEventsConfig() EventsConfig {
	return EventsConfig{
		DaemonLifecycle: true,
		BruteForceBan:   true,
		QuotaAlerts:     true,
		UserExpired:     true,
		BackupComplete:  true,
		DeviceEvicted:   false,
	}
}

// RuntimeConfig holds the live-reloadable notification configuration overlaid
// from config.json and SQLite settings ("notify.config").
type RuntimeConfig struct {
	Enabled              bool         `json:"enabled"`
	TelegramBotToken     string       `json:"telegram_bot_token"`
	TelegramChatID       string       `json:"telegram_chat_id"`
	TelegramAPIBase      string       `json:"telegram_api_base"`
	WebhookURL           string       `json:"webhook_url"`
	WebhookSecret        string       `json:"webhook_secret"`
	CooldownSec          int          `json:"cooldown_sec"`
	Events               EventsConfig `json:"events"`
	DailyDigestEnabled   bool         `json:"daily_digest_enabled"`
	DailyDigestHourUTC   int          `json:"daily_digest_hour_utc"`
	ResourceAlertEnabled bool         `json:"resource_alert_enabled"`
	DiskThresholdPct     int          `json:"disk_threshold_pct"`
	RAMThresholdPct      int          `json:"ram_threshold_pct"`
}

// DefaultRuntimeConfig returns safe default notification settings.
func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		Enabled:              false,
		TelegramAPIBase:      defaultTelegramAPIBase,
		CooldownSec:          DefaultCooldownSec,
		Events:               DefaultEventsConfig(),
		DailyDigestEnabled:   false,
		DailyDigestHourUTC:   0,
		ResourceAlertEnabled: false,
		DiskThresholdPct:     DefaultDiskThresholdPct,
		RAMThresholdPct:      DefaultRAMThresholdPct,
	}
}

// Normalize trims strings and fills safe default values for unset fields.
func (c RuntimeConfig) Normalize() RuntimeConfig {
	c.TelegramBotToken = strings.TrimSpace(c.TelegramBotToken)
	c.TelegramChatID = strings.TrimSpace(c.TelegramChatID)
	c.TelegramAPIBase = strings.TrimRight(strings.TrimSpace(c.TelegramAPIBase), "/")
	if c.TelegramAPIBase == "" {
		c.TelegramAPIBase = defaultTelegramAPIBase
	}
	c.WebhookURL = strings.TrimSpace(c.WebhookURL)
	c.WebhookSecret = strings.TrimSpace(c.WebhookSecret)

	if c.CooldownSec < 0 {
		c.CooldownSec = 0
	} else if c.CooldownSec > MaxCooldownSec {
		c.CooldownSec = MaxCooldownSec
	}
	if c.DailyDigestHourUTC < 0 || c.DailyDigestHourUTC > 23 {
		c.DailyDigestHourUTC = 0
	}
	if c.DiskThresholdPct == 0 {
		c.DiskThresholdPct = DefaultDiskThresholdPct
	} else if c.DiskThresholdPct < MinResourceThresholdPct {
		c.DiskThresholdPct = MinResourceThresholdPct
	} else if c.DiskThresholdPct > MaxResourceThresholdPct {
		c.DiskThresholdPct = MaxResourceThresholdPct
	}
	if c.RAMThresholdPct == 0 {
		c.RAMThresholdPct = DefaultRAMThresholdPct
	} else if c.RAMThresholdPct < MinResourceThresholdPct {
		c.RAMThresholdPct = MinResourceThresholdPct
	} else if c.RAMThresholdPct > MaxResourceThresholdPct {
		c.RAMThresholdPct = MaxResourceThresholdPct
	}
	return c
}

// Validate checks bounds and URL/credential invariants for c.
func (c RuntimeConfig) Validate() error {
	if c.CooldownSec < 0 || c.CooldownSec > MaxCooldownSec {
		return fmt.Errorf("%w: cooldown_sec must be between 0 and %d", ErrInvalidConfig, MaxCooldownSec)
	}
	if c.DailyDigestHourUTC < 0 || c.DailyDigestHourUTC > 23 {
		return fmt.Errorf("%w: daily_digest_hour_utc must be between 0 and 23", ErrInvalidConfig)
	}
	if c.DiskThresholdPct < MinResourceThresholdPct || c.DiskThresholdPct > MaxResourceThresholdPct {
		return fmt.Errorf("%w: disk_threshold_pct must be between %d and %d", ErrInvalidConfig, MinResourceThresholdPct, MaxResourceThresholdPct)
	}
	if c.RAMThresholdPct < MinResourceThresholdPct || c.RAMThresholdPct > MaxResourceThresholdPct {
		return fmt.Errorf("%w: ram_threshold_pct must be between %d and %d", ErrInvalidConfig, MinResourceThresholdPct, MaxResourceThresholdPct)
	}

	token := strings.TrimSpace(c.TelegramBotToken)
	chatID := strings.TrimSpace(c.TelegramChatID)
	if (token == "") != (chatID == "") {
		return fmt.Errorf("%w: telegram_bot_token and telegram_chat_id must both be set together", ErrInvalidConfig)
	}
	if strings.ContainsAny(token, " \t\r\n/?#") {
		return fmt.Errorf("%w: telegram_bot_token contains invalid characters", ErrInvalidConfig)
	}
	if apiBase := strings.TrimSpace(c.TelegramAPIBase); apiBase != "" {
		if err := validateWebhookHTTPURL(apiBase, "telegram_api_base"); err != nil {
			return err
		}
	}
	whURL := strings.TrimSpace(c.WebhookURL)
	if whURL != "" {
		if err := validateWebhookHTTPURL(whURL, "webhook_url"); err != nil {
			return err
		}
	}
	if c.Enabled && token == "" && whURL == "" {
		return fmt.Errorf("%w: at least one channel (Telegram or Webhook) is required when notifications are enabled", ErrInvalidConfig)
	}
	return nil
}

// HasTelegram reports whether Telegram delivery credentials are configured.
func (c RuntimeConfig) HasTelegram() bool {
	return strings.TrimSpace(c.TelegramBotToken) != "" && strings.TrimSpace(c.TelegramChatID) != ""
}

// HasWebhook reports whether a webhook URL is configured.
func (c RuntimeConfig) HasWebhook() bool {
	return strings.TrimSpace(c.WebhookURL) != ""
}

// IsEventEnabled reports whether notifications are globally enabled and evType
// is allowed by the current runtime toggles.
func (c RuntimeConfig) IsEventEnabled(evType EventType) bool {
	if !c.Enabled {
		return false
	}
	switch evType {
	case EventDaemonStart, EventDaemonStop:
		return c.Events.DaemonLifecycle
	case EventBruteForceBan:
		return c.Events.BruteForceBan
	case EventQuotaWarning, EventQuotaExceeded:
		return c.Events.QuotaAlerts
	case EventUserExpired:
		return c.Events.UserExpired
	case EventBackupComplete:
		return c.Events.BackupComplete
	case EventDeviceEvicted:
		return c.Events.DeviceEvicted
	case EventDailyDigest:
		return c.DailyDigestEnabled
	case EventResourceAlert:
		return c.ResourceAlertEnabled
	default:
		return true
	}
}

// OverlayJSON unmarshals a persisted SQLite "notify.config" JSON blob over base,
// preserving default values for any fields omitted from the stored JSON.
func OverlayJSON(base RuntimeConfig, raw string) (RuntimeConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return base.Normalize(), nil
	}
	merged := base.Normalize()
	if err := json.Unmarshal([]byte(trimmed), &merged); err != nil {
		return base.Normalize(), fmt.Errorf("notify: decode stored config: %w", err)
	}
	return merged.Normalize(), nil
}

func validateWebhookHTTPURL(raw, field string) error {
	if strings.ContainsAny(raw, "\r\n\t ") {
		return fmt.Errorf("%w: %s must not contain whitespace", ErrInvalidConfig, field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s invalid url: %v", ErrInvalidConfig, field, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" || u.Opaque != "" {
		return fmt.Errorf("%w: %s must be an http or https URL with a host", ErrInvalidConfig, field)
	}
	return nil
}

// MaskTelegramToken returns a masked preview of a Telegram bot token
// (e.g. "123456:••••••••wxyz") without ever exposing the full secret.
func MaskTelegramToken(token string) string {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return ""
	}
	if idx := strings.IndexByte(tok, ':'); idx > 0 {
		prefix := tok[:idx]
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		secret := tok[idx+1:]
		if len(secret) >= 8 {
			return prefix + ":••••••••" + secret[len(secret)-4:]
		}
		return prefix + ":••••••••"
	}
	if len(tok) >= 8 {
		return "••••••••" + tok[len(tok)-4:]
	}
	return "••••••••"
}

// MaskSecret returns a masked preview for an HMAC secret.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) >= 8 {
		return "••••••••" + s[len(s)-4:]
	}
	return "••••••••"
}

// MaskWebhookURL hides webhook secret path segments, userinfo, and query strings.
func MaskWebhookURL(rawURL string) string {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "••••••••"
	}
	base := u.Scheme + "://" + u.Host

	if m := discordWebhookPathRe.FindStringSubmatch(u.Path); len(m) == 3 && IsDiscordWebhookURL(raw) {
		// m[1] = "/api/webhooks/" (or "/api/v10/webhooks/"), m[2] = numeric/id segment
		return base + m[1] + m[2] + "/••••••••"
	}

	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) == 0 || (len(segs) == 1 && segs[0] == "") {
		if u.RawQuery != "" {
			return base + "/?••••••••"
		}
		return base + "/"
	}
	if len(segs) == 1 {
		return base + "/••••••••"
	}
	return base + "/" + segs[0] + "/••••••••"
}
