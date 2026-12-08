package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	// ModeWS accepts HTTP/WebSocket payloads and raw SSH over plain TCP4.
	ModeWS = "ws"
	// ModeWSS terminates TLS and accepts WebSocket payloads or direct SSL->SSH.
	ModeWSS = "wss"
	// ModeDirectSSH accepts raw SSH-2 connections directly on TCP4.
	ModeDirectSSH = "direct_ssh"

	defaultHostKeyDir = "/var/lib/vextunnel/hostkeys"
)

var (
	// ErrInvalidConfig indicates a malformed or invalid configuration value.
	ErrInvalidConfig = errors.New("config: invalid configuration")
)

// ListenerConfig describes a single ingress TCP4 listener endpoint.
type ListenerConfig struct {
	Addr        string `json:"addr"`
	Mode        string `json:"mode"`
	Enabled     bool   `json:"enabled"`
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
}

// Config holds the Phase 1 PoC runtime configuration for VexTunnel v2.
type Config struct {
	Listeners          []ListenerConfig  `json:"listeners"`
	AllowNonWSPayloads bool              `json:"allow_non_ws_payloads"`
	Send100Continue    bool              `json:"send_100_continue"`
	LegacySSHCompat    bool              `json:"legacy_ssh_compat"`
	HostKeyDir         string            `json:"hostkey_dir"`
	Users              map[string]string `json:"users"`
}

// Default returns sane defaults for the Phase 1 wire PoC.
func Default() Config {
	return Config{
		Listeners: []ListenerConfig{
			{
				Addr:    ":80",
				Mode:    ModeWS,
				Enabled: true,
			},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		LegacySSHCompat:    false,
		HostKeyDir:         defaultHostKeyDir,
		Users:              map[string]string{},
	}
}

// Load reads a JSON configuration file from path, applies defaults for omitted
// fields, and validates the resulting configuration.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg := Default()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if cfg.Users == nil {
		cfg.Users = map[string]string{}
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that the configuration satisfies all Phase 1 invariants.
func (c Config) Validate() error {
	enabledCount := 0
	for i, ln := range c.Listeners {
		if !ln.Enabled {
			continue
		}
		enabledCount++
		if strings.TrimSpace(ln.Addr) == "" {
			return fmt.Errorf("%w: listener[%d] addr must not be empty", ErrInvalidConfig, i)
		}
		switch ln.Mode {
		case ModeWS, ModeDirectSSH:
		case ModeWSS:
			if strings.TrimSpace(ln.TLSCertFile) == "" || strings.TrimSpace(ln.TLSKeyFile) == "" {
				return fmt.Errorf("%w: listener[%d] mode %q requires tls_cert_file and tls_key_file", ErrInvalidConfig, i, ln.Mode)
			}
		default:
			return fmt.Errorf("%w: listener[%d] unsupported mode %q", ErrInvalidConfig, i, ln.Mode)
		}
	}
	if enabledCount == 0 {
		return fmt.Errorf("%w: at least one listener must be enabled", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.HostKeyDir) == "" {
		return fmt.Errorf("%w: hostkey_dir must not be empty", ErrInvalidConfig)
	}
	for user, pass := range c.Users {
		if strings.TrimSpace(user) == "" {
			return fmt.Errorf("%w: username must not be empty", ErrInvalidConfig)
		}
		if pass == "" {
			return fmt.Errorf("%w: password for user %q must not be empty", ErrInvalidConfig, user)
		}
	}
	return nil
}
