package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPhase4DefaultsAndBackwardCompatibility(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.AdminAPI.Enabled || cfg.Portal.Enabled || cfg.Notify.Enabled {
		t.Fatal("expected Phase 4 components to default to disabled")
	}
	if cfg.AdminAPI.SocketPath != defaultAdminSocketPath || cfg.AdminAPI.SocketMode != defaultAdminSocketMode {
		t.Fatalf("unexpected AdminAPI defaults: %+v", cfg.AdminAPI)
	}
	if cfg.Portal.ListenAddr != defaultPortalListenAddr || cfg.Portal.RateLimitPerMin != defaultPortalRateLimitPerMin {
		t.Fatalf("unexpected Portal defaults: %+v", cfg.Portal)
	}
	if cfg.Notify.TimeoutSec != defaultNotifyTimeoutSec || cfg.Notify.CooldownSec != defaultNotifyCooldownSec || cfg.Notify.QueueSize != defaultNotifyQueueSize {
		t.Fatalf("unexpected Notify defaults: %+v", cfg.Notify)
	}

	path := filepath.Join(t.TempDir(), "legacy.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"users": {"alice": "secret123"}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if loaded.AdminAPI.SocketPath != defaultAdminSocketPath || loaded.Portal.ListenAddr != defaultPortalListenAddr || loaded.Notify.TimeoutSec != defaultNotifyTimeoutSec {
		t.Fatalf("legacy config did not inherit Phase 4 defaults: %+v", loaded)
	}

	// Unix socket mode for AdminAPI must remain valid without auth_token.
	unixCfg := Default()
	unixCfg.HostKeyDir = "/tmp/hk"
	unixCfg.AdminAPI.Enabled = true
	if err := unixCfg.Validate(); err != nil {
		t.Fatalf("unix socket AdminAPI without auth_token unexpected error: %v", err)
	}
	if !loaded.Notify.Events.DaemonLifecycle || !loaded.Notify.Events.QuotaAlerts {
		t.Fatalf("legacy config did not inherit notify event defaults: %+v", loaded.Notify.Events)
	}
}

func TestLoadPhase4ValidOverrides(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "phase4.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"admin_api": {
			"enabled": true,
			"listen_addr": "0.0.0.0:9090",
			"auth_token": "super-secret-token"
		},
		"portal": {
			"enabled": true,
			"listen_addr": "127.0.0.1:8088",
			"title": "EdgePortal",
			"rate_limit_per_min": 45,
			"public_host": "vpn.example.com",
			"public_port": 443
		},
		"notify": {
			"enabled": true,
			"telegram_bot_token": "123:abc",
			"telegram_chat_id": "99999",
			"webhook_url": "https://hooks.example.com/vextunnel",
			"webhook_secret": "hmac-secret",
			"timeout_sec": 5,
			"cooldown_sec": 60,
			"queue_size": 128
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write phase4 config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if !cfg.AdminAPI.Enabled || cfg.AdminAPI.AuthToken != "super-secret-token" {
		t.Fatalf("unexpected AdminAPI config: %+v", cfg.AdminAPI)
	}
	if !cfg.Portal.Enabled || cfg.Portal.Title != "EdgePortal" || cfg.Portal.PublicPort != 443 {
		t.Fatalf("unexpected Portal config: %+v", cfg.Portal)
	}
	if !cfg.Notify.Enabled || cfg.Notify.TimeoutSec != 5 || cfg.Notify.QueueSize != 128 {
		t.Fatalf("unexpected Notify config: %+v", cfg.Notify)
	}
}

func TestValidatePhase4Failures(t *testing.T) {
	t.Parallel()

	base := func() Config {
		cfg := Default()
		cfg.HostKeyDir = "/tmp/hk"
		return cfg
	}

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "admin non-loopback without auth_token",
			mutate: func(c *Config) {
				c.AdminAPI.Enabled = true
				c.AdminAPI.ListenAddr = "0.0.0.0:9090"
				c.AdminAPI.AuthToken = ""
			},
		},
		{
			name: "admin loopback tcp without auth_token",
			mutate: func(c *Config) {
				c.AdminAPI.Enabled = true
				c.AdminAPI.ListenAddr = "127.0.0.1:9090"
				c.AdminAPI.AuthToken = ""
			},
		},
		{
			name: "admin localhost tcp without auth_token",
			mutate: func(c *Config) {
				c.AdminAPI.Enabled = true
				c.AdminAPI.ListenAddr = "localhost:9090"
				c.AdminAPI.AuthToken = ""
			},
		},
		{
			name: "admin unix socket missing path",
			mutate: func(c *Config) {
				c.AdminAPI.Enabled = true
				c.AdminAPI.SocketPath = "   "
			},
		},
		{
			name: "admin unsafe socket mode",
			mutate: func(c *Config) {
				c.AdminAPI.SocketMode = "0666"
			},
		},
		{
			name: "admin whitespace auth_token",
			mutate: func(c *Config) {
				c.AdminAPI.AuthToken = "   "
			},
		},
		{
			name: "portal non-loopback bind rejected",
			mutate: func(c *Config) {
				c.Portal.Enabled = true
				c.Portal.ListenAddr = "0.0.0.0:8088"
			},
		},
		{
			name: "portal ipv6 loopback rejected for af_inet",
			mutate: func(c *Config) {
				c.Portal.Enabled = true
				c.Portal.ListenAddr = "[::1]:8088"
			},
		},
		{
			name: "portal zero rate limit when enabled",
			mutate: func(c *Config) {
				c.Portal.Enabled = true
				c.Portal.RateLimitPerMin = 0
			},
		},
		{
			name: "notify enabled without destination",
			mutate: func(c *Config) {
				c.Notify.Enabled = true
			},
		},
		{
			name: "notify partial telegram config",
			mutate: func(c *Config) {
				c.Notify.Enabled = true
				c.Notify.TelegramBotToken = "123:abc"
			},
		},
		{
			name: "notify timeout exceeds 10s cap",
			mutate: func(c *Config) {
				c.Notify.Enabled = true
				c.Notify.WebhookURL = "https://hooks.example.com/v1"
				c.Notify.TimeoutSec = 11
			},
		},
		{
			name: "notify invalid webhook url",
			mutate: func(c *Config) {
				c.Notify.Enabled = true
				c.Notify.WebhookURL = "ftp://invalid.local/hook"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			tt.mutate(&cfg)
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestPortalPublicBaseURLValidationAndSubURL(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "portal-base.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"portal": {
			"enabled": true,
			"listen_addr": "127.0.0.1:8088",
			"public_host": "vpn.example.com",
			"public_port": 443,
			"public_base_url": "https://sub.example.com///",
			"expose_via_ingress": true
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Portal.PublicBaseURL != "https://sub.example.com" {
		t.Fatalf("PublicBaseURL = %q, want trailing slash trimmed", cfg.Portal.PublicBaseURL)
	}
	if !cfg.Portal.ExposeViaIngress {
		t.Fatal("expected ExposeViaIngress = true")
	}
	if got := cfg.Portal.SubURL("abc123"); got != "https://sub.example.com/sub/abc123" {
		t.Fatalf("SubURL() = %q, want https://sub.example.com/sub/abc123", got)
	}

	// Default ExposeViaIngress must remain false when omitted.
	if Default().Portal.ExposeViaIngress {
		t.Fatal("expected Default().Portal.ExposeViaIngress = false")
	}

	// Invalid public_base_url inputs must fail validation.
	for _, bad := range []string{
		"   ",
		"ftp://sub.example.com",
		"https://",
		"sub.example.com",
		"https://sub.example.com?a=1",
		"https://sub.example.com?",
		"https://sub.example.com#frag",
		"https://sub.example.com#",
	} {
		c := Default()
		c.HostKeyDir = "/tmp/hk"
		c.Portal.PublicBaseURL = bad
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Validate(%q) = %v, want ErrInvalidConfig", bad, err)
		}
	}

	// SubURL precedence & fallbacks.
	subCases := []struct {
		name string
		cfg  PortalConfig
		tok  string
		want string
	}{
		{
			name: "empty token",
			cfg:  PortalConfig{PublicBaseURL: "https://sub.example.com"},
			tok:  "   ",
			want: "",
		},
		{
			name: "public_base_url wins and trims trailing slash",
			cfg:  PortalConfig{PublicBaseURL: "https://sub.example.com/", PublicHost: "vpn.example.com", PublicPort: 80},
			tok:  "tok1",
			want: "https://sub.example.com/sub/tok1",
		},
		{
			name: "public_host port 443",
			cfg:  PortalConfig{PublicHost: "vpn.example.com", PublicPort: 443},
			tok:  "tok2",
			want: "https://vpn.example.com/sub/tok2",
		},
		{
			name: "public_host port 0",
			cfg:  PortalConfig{PublicHost: "vpn.example.com", PublicPort: 0},
			tok:  "tok3",
			want: "https://vpn.example.com/sub/tok3",
		},
		{
			name: "public_host port 80",
			cfg:  PortalConfig{PublicHost: "vpn.example.com", PublicPort: 80},
			tok:  "tok4",
			want: "http://vpn.example.com/sub/tok4",
		},
		{
			name: "public_host custom port",
			cfg:  PortalConfig{PublicHost: "vpn.example.com", PublicPort: 8443},
			tok:  "tok5",
			want: "https://vpn.example.com:8443/sub/tok5",
		},
		{
			name: "loopback fallback",
			cfg:  PortalConfig{ListenAddr: "127.0.0.1:8088"},
			tok:  "tok6",
			want: "http://127.0.0.1:8088/sub/tok6",
		},
		{
			name: "bare relative fallback",
			cfg:  PortalConfig{},
			tok:  "tok7",
			want: "/sub/tok7",
		},
	}
	for _, tc := range subCases {
		if got := tc.cfg.SubURL(tc.tok); got != tc.want {
			t.Errorf("%s: SubURL() = %q, want %q", tc.name, got, tc.want)
		}
	}
}
