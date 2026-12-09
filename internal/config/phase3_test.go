package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPhase3Defaults(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.DBPath != defaultDBPath {
		t.Fatalf("DBPath = %q, want %q", cfg.DBPath, defaultDBPath)
	}
	if cfg.AccountingFlushSec != defaultAccountingFlushSec {
		t.Fatalf("AccountingFlushSec = %d, want %d", cfg.AccountingFlushSec, defaultAccountingFlushSec)
	}
	if cfg.AuthMaxFailures != defaultAuthMaxFailures {
		t.Fatalf("AuthMaxFailures = %d, want %d", cfg.AuthMaxFailures, defaultAuthMaxFailures)
	}
	if cfg.AuthBanSec != defaultAuthBanSec {
		t.Fatalf("AuthBanSec = %d, want %d", cfg.AuthBanSec, defaultAuthBanSec)
	}
	if !cfg.BlockTorrent {
		t.Fatal("BlockTorrent = false, want true")
	}
}

func TestLoadPhase1ConfigInheritsPhase3Defaults(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "phase1.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"users": {"alice": "secret123"}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.DBPath != defaultDBPath ||
		cfg.AccountingFlushSec != defaultAccountingFlushSec ||
		cfg.AuthMaxFailures != defaultAuthMaxFailures ||
		cfg.AuthBanSec != defaultAuthBanSec ||
		!cfg.BlockTorrent {
		t.Fatalf("expected Phase 3 defaults, got %+v", cfg)
	}
}

func TestLoadPhase3OverridesAndEmptyDBPath(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "phase3.json")
	raw := `{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hostkeys",
		"db_path": "",
		"accounting_flush_sec": 30,
		"auth_max_failures": 5,
		"auth_ban_sec": 600,
		"block_torrent": false,
		"users": {"alice": "secret123"}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.DBPath != "" {
		t.Errorf("DBPath = %q, want empty", cfg.DBPath)
	}
	if cfg.AccountingFlushSec != 30 || cfg.AuthMaxFailures != 5 || cfg.AuthBanSec != 600 {
		t.Errorf("unexpected Phase 3 numeric overrides: %+v", cfg)
	}
	if cfg.BlockTorrent {
		t.Error("BlockTorrent = true, want false")
	}
}

func TestValidatePhase3Failures(t *testing.T) {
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
			name:   "whitespace db_path",
			mutate: func(c *Config) { c.DBPath = "   " },
		},
		{
			name:   "accounting_flush_sec zero",
			mutate: func(c *Config) { c.AccountingFlushSec = 0 },
		},
		{
			name:   "accounting_flush_sec too high",
			mutate: func(c *Config) { c.AccountingFlushSec = maxAccountingFlushSec + 1 },
		},
		{
			name:   "auth_max_failures zero",
			mutate: func(c *Config) { c.AuthMaxFailures = 0 },
		},
		{
			name:   "auth_max_failures too high",
			mutate: func(c *Config) { c.AuthMaxFailures = maxAuthFailures + 1 },
		},
		{
			name:   "auth_ban_sec zero",
			mutate: func(c *Config) { c.AuthBanSec = 0 },
		},
		{
			name:   "auth_ban_sec too high",
			mutate: func(c *Config) { c.AuthBanSec = maxAuthBanSec + 1 },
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
