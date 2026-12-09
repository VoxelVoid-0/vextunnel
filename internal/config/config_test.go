package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultValidates(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() unexpected error: %v", err)
	}
	if len(cfg.Listeners) != 1 || cfg.Listeners[0].Addr != ":80" || cfg.Listeners[0].Mode != ModeWS || !cfg.Listeners[0].Enabled {
		t.Fatalf("unexpected default listeners: %+v", cfg.Listeners)
	}
	if !cfg.AllowNonWSPayloads || !cfg.Send100Continue || cfg.LegacySSHCompat {
		t.Fatalf("unexpected default toggles: %+v", cfg)
	}
	if cfg.MaxConcurrentConns != defaultMaxConcurrentConns || cfg.MaxConnsPerIP != defaultMaxConnsPerIP {
		t.Fatalf("unexpected default admission limits: max_concurrent=%d max_per_ip=%d", cfg.MaxConcurrentConns, cfg.MaxConnsPerIP)
	}
	if cfg.HostKeyDir != defaultHostKeyDir {
		t.Fatalf("HostKeyDir = %q, want %q", cfg.HostKeyDir, defaultHostKeyDir)
	}
	if !cfg.UDPGWEnabled || cfg.UDPGWPort != defaultUDPGWPort ||
		cfg.UDPGWMaxConnsPerClient != defaultUDPGWMaxConnsPerClient ||
		cfg.UDPGWIdleTimeoutSec != defaultUDPGWIdleTimeoutSec ||
		cfg.UDPGWDNSTimeoutSec != defaultUDPGWDNSTimeoutSec {
		t.Fatalf("unexpected UDPGW defaults: %+v", cfg)
	}
}

func TestLoadOverridesAndBooleans(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := `{
		"listeners": [
			{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true},
			{"addr": "127.0.0.1:8443", "mode": "wss", "enabled": true, "tls_cert_file": "cert.pem", "tls_key_file": "key.pem"},
			{"addr": "127.0.0.1:2222", "mode": "direct_ssh", "enabled": false}
		],
		"allow_non_ws_payloads": false,
		"send_100_continue": false,
		"legacy_ssh_compat": true,
		"hostkey_dir": "/tmp/hostkeys",
		"users": {"alice": "secret123"}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(cfg.Listeners) != 3 {
		t.Fatalf("len(Listeners) = %d, want 3", len(cfg.Listeners))
	}
	if cfg.AllowNonWSPayloads {
		t.Error("AllowNonWSPayloads = true, want false")
	}
	if cfg.Send100Continue {
		t.Error("Send100Continue = true, want false")
	}
	if !cfg.LegacySSHCompat {
		t.Error("LegacySSHCompat = false, want true")
	}
	if cfg.HostKeyDir != "/tmp/hostkeys" {
		t.Errorf("HostKeyDir = %q, want /tmp/hostkeys", cfg.HostKeyDir)
	}
	if cfg.Users["alice"] != "secret123" {
		t.Errorf("Users[alice] = %q, want secret123", cfg.Users["alice"])
	}
	// Phase 1 JSON without udpgw_* or admission fields must inherit defaults.
	if cfg.MaxConcurrentConns != defaultMaxConcurrentConns || cfg.MaxConnsPerIP != defaultMaxConnsPerIP {
		t.Errorf("expected default admission caps on legacy config, got max_concurrent=%d max_per_ip=%d", cfg.MaxConcurrentConns, cfg.MaxConnsPerIP)
	}
	if !cfg.UDPGWEnabled || cfg.UDPGWPort != defaultUDPGWPort ||
		cfg.UDPGWMaxConnsPerClient != defaultUDPGWMaxConnsPerClient ||
		cfg.UDPGWIdleTimeoutSec != defaultUDPGWIdleTimeoutSec ||
		cfg.UDPGWDNSTimeoutSec != defaultUDPGWDNSTimeoutSec {
		t.Errorf("expected UDPGW defaults on Phase 1 config, got %+v", cfg)
	}
}

func TestLoadUDPGWOverrides(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"udpgw_enabled": false,
		"udpgw_port": 7200,
		"udpgw_max_conns_per_client": 256,
		"udpgw_idle_timeout_sec": 60,
		"udpgw_dns_timeout_sec": 10
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.UDPGWEnabled {
		t.Error("UDPGWEnabled = true, want false")
	}
	if cfg.UDPGWPort != 7200 || cfg.UDPGWMaxConnsPerClient != 256 ||
		cfg.UDPGWIdleTimeoutSec != 60 || cfg.UDPGWDNSTimeoutSec != 10 {
		t.Errorf("unexpected UDPGW overrides: %+v", cfg)
	}
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()

	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("Load(missing) succeeded, want error")
	}

	badJSON := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{invalid`), 0o600); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	if _, err := Load(badJSON); err == nil {
		t.Fatal("Load(badJSON) succeeded, want error")
	}
}

func TestValidateFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "no listeners",
			cfg: Config{
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "no enabled listeners",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: false}},
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "empty listener addr",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: " ", Mode: ModeWS, Enabled: true}},
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "invalid mode",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":80", Mode: "socks5", Enabled: true}},
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "wss missing cert",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":443", Mode: ModeWSS, Enabled: true, TLSKeyFile: "k.pem"}},
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "wss missing key",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":443", Mode: ModeWSS, Enabled: true, TLSCertFile: "c.pem"}},
				HostKeyDir: "/tmp/hk",
			},
		},
		{
			name: "empty hostkey dir",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir: "",
			},
		},
		{
			name: "empty username",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir: "/tmp/hk",
				Users:      map[string]string{" ": "pass"},
			},
		},
		{
			name: "empty password",
			cfg: Config{
				Listeners:  []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir: "/tmp/hk",
				Users:      map[string]string{"alice": ""},
			},
		},
		{
			name: "udpgw enabled port zero",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              0,
				UDPGWMaxConnsPerClient: 512,
				UDPGWIdleTimeoutSec:    90,
				UDPGWDNSTimeoutSec:     15,
			},
		},
		{
			name: "udpgw enabled port too high",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              65536,
				UDPGWMaxConnsPerClient: 512,
				UDPGWIdleTimeoutSec:    90,
				UDPGWDNSTimeoutSec:     15,
			},
		},
		{
			name: "udpgw max conns zero",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              7300,
				UDPGWMaxConnsPerClient: 0,
				UDPGWIdleTimeoutSec:    90,
				UDPGWDNSTimeoutSec:     15,
			},
		},
		{
			name: "udpgw max conns too high",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              7300,
				UDPGWMaxConnsPerClient: 5000,
				UDPGWIdleTimeoutSec:    90,
				UDPGWDNSTimeoutSec:     15,
			},
		},
		{
			name: "udpgw idle timeout zero",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              7300,
				UDPGWMaxConnsPerClient: 512,
				UDPGWIdleTimeoutSec:    0,
				UDPGWDNSTimeoutSec:     15,
			},
		},
		{
			name: "udpgw dns timeout zero",
			cfg: Config{
				Listeners:              []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:             "/tmp/hk",
				UDPGWEnabled:           true,
				UDPGWPort:              7300,
				UDPGWMaxConnsPerClient: 512,
				UDPGWIdleTimeoutSec:    90,
				UDPGWDNSTimeoutSec:     0,
			},
		},
		{
			name: "udpgw disabled negative port",
			cfg: Config{
				Listeners:          []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:         "/tmp/hk",
				MaxConcurrentConns: defaultMaxConcurrentConns,
				MaxConnsPerIP:      defaultMaxConnsPerIP,
				UDPGWEnabled:       false,
				UDPGWPort:          -1,
			},
		},
		{
			name: "max_concurrent_conns zero",
			cfg: Config{
				Listeners:          []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:         "/tmp/hk",
				MaxConcurrentConns: 0,
				MaxConnsPerIP:      defaultMaxConnsPerIP,
			},
		},
		{
			name: "max_concurrent_conns exceeds cap",
			cfg: Config{
				Listeners:          []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:         "/tmp/hk",
				MaxConcurrentConns: maxConcurrentConnsLimit + 1,
				MaxConnsPerIP:      defaultMaxConnsPerIP,
			},
		},
		{
			name: "max_conns_per_ip zero",
			cfg: Config{
				Listeners:          []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:         "/tmp/hk",
				MaxConcurrentConns: defaultMaxConcurrentConns,
				MaxConnsPerIP:      0,
			},
		},
		{
			name: "max_conns_per_ip exceeds cap",
			cfg: Config{
				Listeners:          []ListenerConfig{{Addr: ":80", Mode: ModeWS, Enabled: true}},
				HostKeyDir:         "/tmp/hk",
				MaxConcurrentConns: defaultMaxConcurrentConns,
				MaxConnsPerIP:      maxConnsPerIPLimit + 1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
