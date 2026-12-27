package config

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	defaultAdminSocketPath = "/run/vextunnel/admin.sock"
	defaultAdminSocketMode = "0660"
	defaultAdminBackupDir  = "/var/lib/vextunnel/backups"

	defaultPortalListenAddr      = "127.0.0.1:8088"
	defaultPortalTitle           = "VexTunnel"
	defaultPortalRateLimitPerMin = 30
	maxPortalRateLimitPerMin     = 6000
	defaultPortalPublicPort      = 80

	defaultNotifyTimeoutSec  = 10
	maxNotifyTimeoutSec      = 10
	defaultNotifyCooldownSec = 300
	maxNotifyCooldownSec     = 86400
	defaultNotifyQueueSize   = 64
	maxNotifyQueueSize       = 4096
)

// AdminAPIConfig configures the local Admin HTTP API (Unix socket by default
// or optional TCP4 loopback/token-authenticated listener).
type AdminAPIConfig struct {
	Enabled    bool   `json:"enabled"`
	SocketPath string `json:"socket_path"`
	SocketMode string `json:"socket_mode"`
	ListenAddr string `json:"listen_addr,omitempty"`
	AuthToken  string `json:"auth_token,omitempty"`
	BackupDir  string `json:"backup_dir,omitempty"`
}

// ParsedSocketMode parses SocketMode as an octal Unix permission mode,
// restricting it to 0600 or 0660.
func (a AdminAPIConfig) ParsedSocketMode() (fs.FileMode, error) {
	raw := strings.TrimSpace(a.SocketMode)
	if raw == "" {
		return 0o660, nil
	}
	v, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: admin_api.socket_mode %q is not valid octal", ErrInvalidConfig, a.SocketMode)
	}
	mode := fs.FileMode(v)
	if mode != 0o600 && mode != 0o660 {
		return 0, fmt.Errorf("%w: admin_api.socket_mode %q must be 0600 or 0660", ErrInvalidConfig, a.SocketMode)
	}
	return mode, nil
}

// PortalConfig configures the loopback-only Zero Trust subscription portal.
type PortalConfig struct {
	Enabled          bool   `json:"enabled"`
	ListenAddr       string `json:"listen_addr"`
	Title            string `json:"title"`
	RateLimitPerMin  int    `json:"rate_limit_per_min"`
	PublicHost       string `json:"public_host,omitempty"`
	PublicPort       int    `json:"public_port,omitempty"`
	PublicBaseURL    string `json:"public_base_url,omitempty"`
	ExposeViaIngress bool   `json:"expose_via_ingress,omitempty"`
}

// SubURL builds the public subscription portal URL for token.
// When PublicBaseURL is set it takes precedence over PublicHost/PublicPort.
func (p PortalConfig) SubURL(token string) string {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return ""
	}
	if base := strings.TrimRight(strings.TrimSpace(p.PublicBaseURL), "/"); base != "" {
		return base + "/sub/" + tok
	}
	if host := strings.TrimSpace(p.PublicHost); host != "" {
		switch p.PublicPort {
		case 0, 443:
			return fmt.Sprintf("https://%s/sub/%s", host, tok)
		case 80:
			return fmt.Sprintf("http://%s/sub/%s", host, tok)
		default:
			return fmt.Sprintf("https://%s:%d/sub/%s", host, p.PublicPort, tok)
		}
	}
	if addr := strings.TrimSpace(p.ListenAddr); addr != "" {
		return fmt.Sprintf("http://%s/sub/%s", addr, tok)
	}
	return "/sub/" + tok
}

// NotifyEventsConfig toggles which lifecycle and security events trigger alerts.
type NotifyEventsConfig struct {
	DaemonLifecycle bool `json:"daemon_lifecycle"`
	BruteForceBan   bool `json:"brute_force_ban"`
	QuotaAlerts     bool `json:"quota_alerts"`
	UserExpired     bool `json:"user_expired"`
}

// NotifyConfig configures the asynchronous Telegram and Webhook dispatcher.
type NotifyConfig struct {
	Enabled            bool               `json:"enabled"`
	TelegramBotToken   string             `json:"telegram_bot_token,omitempty"`
	AdminChatID        int64              `json:"admin_chat_id,omitempty"`
	TelegramChatID     string             `json:"telegram_chat_id,omitempty"`
	TelegramAPIBase    string             `json:"telegram_api_base,omitempty"`
	BotEnabled         bool               `json:"bot_enabled,omitempty"`
	AutoBackupTelegram bool               `json:"auto_backup_telegram,omitempty"`
	WebhookURL         string             `json:"webhook_url,omitempty"`
	WebhookSecret      string             `json:"webhook_secret,omitempty"`
	TimeoutSec         int                `json:"timeout_sec"`
	CooldownSec        int                `json:"cooldown_sec"`
	QueueSize          int                `json:"queue_size"`
	Events             NotifyEventsConfig `json:"events"`
}

func defaultAdminAPIConfig() AdminAPIConfig {
	return AdminAPIConfig{
		Enabled:    false,
		SocketPath: defaultAdminSocketPath,
		SocketMode: defaultAdminSocketMode,
		BackupDir:  defaultAdminBackupDir,
	}
}

func defaultPortalConfig() PortalConfig {
	return PortalConfig{
		Enabled:         false,
		ListenAddr:      defaultPortalListenAddr,
		Title:           defaultPortalTitle,
		RateLimitPerMin: defaultPortalRateLimitPerMin,
		PublicPort:      defaultPortalPublicPort,
	}
}

func defaultNotifyConfig() NotifyConfig {
	return NotifyConfig{
		Enabled:     false,
		TimeoutSec:  defaultNotifyTimeoutSec,
		CooldownSec: defaultNotifyCooldownSec,
		QueueSize:   defaultNotifyQueueSize,
		Events: NotifyEventsConfig{
			DaemonLifecycle: true,
			BruteForceBan:   true,
			QuotaAlerts:     true,
			UserExpired:     true,
		},
	}
}

func (c Config) validatePhase4() error {
	if err := c.AdminAPI.validate(); err != nil {
		return err
	}
	if err := c.Portal.validate(); err != nil {
		return err
	}
	if err := c.Notify.validate(); err != nil {
		return err
	}
	return nil
}

func (a AdminAPIConfig) validate() error {
	if a.AuthToken != "" && strings.TrimSpace(a.AuthToken) == "" {
		return fmt.Errorf("%w: admin_api.auth_token must not be whitespace", ErrInvalidConfig)
	}
	if _, err := a.ParsedSocketMode(); err != nil {
		return err
	}
	if !a.Enabled {
		return nil
	}

	listenAddr := strings.TrimSpace(a.ListenAddr)
	socketPath := strings.TrimSpace(a.SocketPath)
	if listenAddr != "" {
		if _, err := validateHostPort(listenAddr, "admin_api.listen_addr"); err != nil {
			return err
		}
		if strings.TrimSpace(a.AuthToken) == "" {
			return fmt.Errorf("%w: admin_api.auth_token is required when listen_addr %q is set", ErrInvalidConfig, a.ListenAddr)
		}
		return nil
	}
	if socketPath == "" {
		return fmt.Errorf("%w: admin_api requires socket_path or listen_addr when enabled", ErrInvalidConfig)
	}
	return nil
}

func (p PortalConfig) validate() error {
	if p.PublicPort < 0 || p.PublicPort > 65535 {
		return fmt.Errorf("%w: portal.public_port %d must be between 0 and 65535", ErrInvalidConfig, p.PublicPort)
	}
	if _, err := validatePublicBaseURL(p.PublicBaseURL); err != nil {
		return err
	}
	if p.Enabled {
		if p.RateLimitPerMin < 1 || p.RateLimitPerMin > maxPortalRateLimitPerMin {
			return fmt.Errorf("%w: portal.rate_limit_per_min %d must be between 1 and %d", ErrInvalidConfig, p.RateLimitPerMin, maxPortalRateLimitPerMin)
		}
		host, err := validateHostPort(p.ListenAddr, "portal.listen_addr")
		if err != nil {
			return err
		}
		if !isIPv4LoopbackHost(host) {
			return fmt.Errorf("%w: portal.listen_addr %q must bind strictly to IPv4 loopback", ErrInvalidConfig, p.ListenAddr)
		}
		return nil
	}
	if p.RateLimitPerMin < 0 || p.RateLimitPerMin > maxPortalRateLimitPerMin {
		return fmt.Errorf("%w: portal.rate_limit_per_min %d must be between 0 and %d", ErrInvalidConfig, p.RateLimitPerMin, maxPortalRateLimitPerMin)
	}
	return nil
}

func (n NotifyConfig) validate() error {
	if n.CooldownSec < 0 || n.CooldownSec > maxNotifyCooldownSec {
		return fmt.Errorf("%w: notify.cooldown_sec %d must be between 0 and %d", ErrInvalidConfig, n.CooldownSec, maxNotifyCooldownSec)
	}
	if n.Enabled {
		if n.TimeoutSec < 1 || n.TimeoutSec > maxNotifyTimeoutSec {
			return fmt.Errorf("%w: notify.timeout_sec %d must be between 1 and %d", ErrInvalidConfig, n.TimeoutSec, maxNotifyTimeoutSec)
		}
		if n.QueueSize < 1 || n.QueueSize > maxNotifyQueueSize {
			return fmt.Errorf("%w: notify.queue_size %d must be between 1 and %d", ErrInvalidConfig, n.QueueSize, maxNotifyQueueSize)
		}
	} else {
		if n.TimeoutSec < 0 || n.TimeoutSec > maxNotifyTimeoutSec {
			return fmt.Errorf("%w: notify.timeout_sec %d must be between 0 and %d", ErrInvalidConfig, n.TimeoutSec, maxNotifyTimeoutSec)
		}
		if n.QueueSize < 0 || n.QueueSize > maxNotifyQueueSize {
			return fmt.Errorf("%w: notify.queue_size %d must be between 0 and %d", ErrInvalidConfig, n.QueueSize, maxNotifyQueueSize)
		}
	}

	token := strings.TrimSpace(n.TelegramBotToken)
	chatID := strings.TrimSpace(n.TelegramChatID)
	if n.AdminChatID < 0 {
		return fmt.Errorf("%w: notify.admin_chat_id must be a positive private user ID", ErrInvalidConfig)
	}
	if chatID != "" {
		v, err := strconv.ParseInt(chatID, 10, 64)
		if err != nil || v == 0 {
			return fmt.Errorf("%w: notify.telegram_chat_id must be a valid non-zero numeric chat ID", ErrInvalidConfig)
		}
	}
	hasAnyChat := n.AdminChatID > 0 || chatID != ""
	if (token == "") != (!hasAnyChat) {
		return fmt.Errorf("%w: notify telegram_bot_token requires admin_chat_id (or telegram_chat_id), and vice versa", ErrInvalidConfig)
	}
	if n.BotEnabled && (token == "" || n.AdminChatID <= 0) {
		return fmt.Errorf("%w: notify.bot_enabled requires telegram_bot_token and a positive admin_chat_id", ErrInvalidConfig)
	}
	if n.AutoBackupTelegram && (token == "" || n.AdminChatID <= 0) {
		return fmt.Errorf("%w: notify.auto_backup_telegram requires telegram_bot_token and a positive admin_chat_id", ErrInvalidConfig)
	}
	if strings.TrimSpace(n.TelegramAPIBase) != "" {
		if err := validateHTTPURL(n.TelegramAPIBase, "notify.telegram_api_base"); err != nil {
			return err
		}
	}
	webhookURL := strings.TrimSpace(n.WebhookURL)
	if webhookURL != "" {
		if err := validateHTTPURL(webhookURL, "notify.webhook_url"); err != nil {
			return err
		}
	}
	if n.Enabled && token == "" && webhookURL == "" {
		return fmt.Errorf("%w: notify requires telegram credentials or webhook_url when enabled", ErrInvalidConfig)
	}
	return nil
}

func validateHostPort(addr, field string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s must not be empty", ErrInvalidConfig, field)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %s %q: %v", ErrInvalidConfig, field, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("%w: %s has invalid port %q", ErrInvalidConfig, field, portStr)
	}
	return host, nil
}

func isIPv4LoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSpace(host), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.Is4() && ip.IsLoopback()
}

func validateHTTPURL(raw, field string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: %s invalid url: %v", ErrInvalidConfig, field, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%w: %s must be an http or https URL with a host", ErrInvalidConfig, field)
	}
	return nil
}

func validatePublicBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: portal.public_base_url must not be whitespace", ErrInvalidConfig)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: portal.public_base_url invalid url: %v", ErrInvalidConfig, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" || u.Opaque != "" {
		return "", fmt.Errorf("%w: portal.public_base_url must be an http or https URL with a host", ErrInvalidConfig)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("%w: portal.public_base_url must not include a query string", ErrInvalidConfig)
	}
	if u.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("%w: portal.public_base_url must not include a fragment", ErrInvalidConfig)
	}
	return strings.TrimRight(trimmed, "/"), nil
}
