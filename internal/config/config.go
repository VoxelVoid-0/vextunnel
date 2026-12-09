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

	defaultUDPGWPort              = 7300
	defaultUDPGWMaxConnsPerClient = 512
	defaultUDPGWIdleTimeoutSec    = 90
	defaultUDPGWDNSTimeoutSec     = 15
	maxUDPGWConnsPerClient        = 4096
	maxUDPGWTimeoutSec            = 3600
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

// Config holds the runtime configuration for VexTunnel v2.
type Config struct {
	Listeners              []ListenerConfig  `json:"listeners"`
	AllowNonWSPayloads     bool              `json:"allow_non_ws_payloads"`
	Send100Continue        bool              `json:"send_100_continue"`
	LegacySSHCompat        bool              `json:"legacy_ssh_compat"`
	HostKeyDir             string            `json:"hostkey_dir"`
	Users                  map[string]string `json:"users"`
	UDPGWEnabled           bool              `json:"udpgw_enabled"`
	UDPGWPort              int               `json:"udpgw_port"`
	UDPGWMaxConnsPerClient int               `json:"udpgw_max_conns_per_client"`
	UDPGWIdleTimeoutSec    int               `json:"udpgw_idle_timeout_sec"`
	UDPGWDNSTimeoutSec     int               `json:"udpgw_dns_timeout_sec"`
}

// Default returns sane defaults for VexTunnel v2.
func Default() Config {
	return Config{
		Listeners: []ListenerConfig{
			{
				Addr:    ":80",
				Mode:    ModeWS,
				Enabled: true,
			},
		},
		AllowNonWSPayloads:     true,
		Send100Continue:        true,
		LegacySSHCompat:        false,
		HostKeyDir:             defaultHostKeyDir,
		Users:                  map[string]string{},
		UDPGWEnabled:           true,
		UDPGWPort:              defaultUDPGWPort,
		UDPGWMaxConnsPerClient: defaultUDPGWMaxConnsPerClient,
		UDPGWIdleTimeoutSec:    defaultUDPGWIdleTimeoutSec,
		UDPGWDNSTimeoutSec:     defaultUDPGWDNSTimeoutSec,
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
	if err := c.validateUDPGW(); err != nil {
		return err
	}
	return nil
}

func (c Config) validateUDPGW() error {
	if c.UDPGWEnabled {
		if c.UDPGWPort < 1 || c.UDPGWPort > 65535 {
			return fmt.Errorf("%w: udpgw_port %d must be between 1 and 65535", ErrInvalidConfig, c.UDPGWPort)
		}
		if c.UDPGWMaxConnsPerClient < 1 || c.UDPGWMaxConnsPerClient > maxUDPGWConnsPerClient {
			return fmt.Errorf("%w: udpgw_max_conns_per_client %d must be between 1 and %d", ErrInvalidConfig, c.UDPGWMaxConnsPerClient, maxUDPGWConnsPerClient)
		}
		if c.UDPGWIdleTimeoutSec < 1 || c.UDPGWIdleTimeoutSec > maxUDPGWTimeoutSec {
			return fmt.Errorf("%w: udpgw_idle_timeout_sec %d must be between 1 and %d", ErrInvalidConfig, c.UDPGWIdleTimeoutSec, maxUDPGWTimeoutSec)
		}
		if c.UDPGWDNSTimeoutSec < 1 || c.UDPGWDNSTimeoutSec > maxUDPGWTimeoutSec {
			return fmt.Errorf("%w: udpgw_dns_timeout_sec %d must be between 1 and %d", ErrInvalidConfig, c.UDPGWDNSTimeoutSec, maxUDPGWTimeoutSec)
		}
		return nil
	}
	if c.UDPGWPort < 0 || c.UDPGWPort > 65535 {
		return fmt.Errorf("%w: udpgw_port %d must be between 0 and 65535", ErrInvalidConfig, c.UDPGWPort)
	}
	if c.UDPGWMaxConnsPerClient < 0 || c.UDPGWMaxConnsPerClient > maxUDPGWConnsPerClient {
		return fmt.Errorf("%w: udpgw_max_conns_per_client %d must be between 0 and %d", ErrInvalidConfig, c.UDPGWMaxConnsPerClient, maxUDPGWConnsPerClient)
	}
	if c.UDPGWIdleTimeoutSec < 0 || c.UDPGWIdleTimeoutSec > maxUDPGWTimeoutSec {
		return fmt.Errorf("%w: udpgw_idle_timeout_sec %d must be between 0 and %d", ErrInvalidConfig, c.UDPGWIdleTimeoutSec, maxUDPGWTimeoutSec)
	}
	if c.UDPGWDNSTimeoutSec < 0 || c.UDPGWDNSTimeoutSec > maxUDPGWTimeoutSec {
		return fmt.Errorf("%w: udpgw_dns_timeout_sec %d must be between 0 and %d", ErrInvalidConfig, c.UDPGWDNSTimeoutSec, maxUDPGWTimeoutSec)
	}
	return nil
}
