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

	// MultiLoginPolicyKickOldest evicts the oldest active session when max_devices is reached.
	MultiLoginPolicyKickOldest = "kick_oldest"
	// MultiLoginPolicyStrictReject rejects new logins when max_devices is reached.
	MultiLoginPolicyStrictReject = "strict_reject"

	defaultHostKeyDir = "/var/lib/vextunnel/hostkeys"
	defaultDBPath     = "/var/lib/vextunnel/vextunnel.db"

	defaultAccountingFlushSec = 15
	defaultAuthMaxFailures    = 10
	defaultAuthBanSec         = 300
	maxAccountingFlushSec     = 3600
	maxAuthFailures           = 1000
	maxAuthBanSec             = 86400

	defaultUDPGWPort              = 7300
	defaultUDPGWMaxConnsPerClient = 512
	defaultUDPGWIdleTimeoutSec    = 90
	defaultUDPGWDNSTimeoutSec     = 15
	maxUDPGWConnsPerClient        = 4096
	maxUDPGWTimeoutSec            = 3600

	defaultMaxConcurrentConns = 8192
	defaultMaxConnsPerIP      = 512
	maxConcurrentConnsLimit   = 1000000
	maxConnsPerIPLimit        = 65535
	maxExtraBlockedPorts      = 256
)

var (
	// ErrInvalidConfig indicates a malformed or invalid configuration value.
	ErrInvalidConfig = errors.New("config: invalid configuration")
	// ErrNoEnabledListeners indicates a configuration with zero enabled ingress listeners.
	ErrNoEnabledListeners = errors.New("at least one listener must be enabled")
)

// ListenerConfig describes a single named ingress TCP4 listener endpoint.
type ListenerConfig struct {
	ID             string   `json:"id,omitempty"`
	Label          string   `json:"label,omitempty"`
	Addr           string   `json:"addr"`
	Mode           string   `json:"mode"`
	Enabled        bool     `json:"enabled"`
	Protocols      []string `json:"protocols,omitempty"`
	WSPath         string   `json:"ws_path,omitempty"`
	PublicHost     string   `json:"public_host,omitempty"`
	SNI            string   `json:"sni,omitempty"`
	TLSCertFile    string   `json:"tls_cert_file,omitempty"`
	TLSKeyFile     string   `json:"tls_key_file,omitempty"`
	ExposePortal   *bool    `json:"expose_portal,omitempty"`
	ExposeWebAdmin *bool    `json:"expose_web_admin,omitempty"`
	Egress         string   `json:"egress,omitempty"`
}

// Config holds the runtime configuration for VexTunnel v2.
type Config struct {
	Listeners              []ListenerConfig  `json:"listeners"`
	MaxConcurrentConns     int               `json:"max_concurrent_conns"`
	MaxConnsPerIP          int               `json:"max_conns_per_ip"`
	AllowNonWSPayloads     bool              `json:"allow_non_ws_payloads"`
	Send100Continue        bool              `json:"send_100_continue"`
	LegacySSHCompat        bool              `json:"legacy_ssh_compat"`
	HostKeyDir             string            `json:"hostkey_dir"`
	Users                  map[string]string `json:"users"`
	DBPath                 string            `json:"db_path"`
	AccountingFlushSec     int               `json:"accounting_flush_sec"`
	MultiLoginPolicy       string            `json:"multi_login_policy,omitempty"`
	AuthMaxFailures        int               `json:"auth_max_failures"`
	AuthBanSec             int               `json:"auth_ban_sec"`
	BlockTorrent           bool              `json:"block_torrent"`
	ExtraBlockedPorts      []int             `json:"extra_blocked_ports,omitempty"`
	UDPGWEnabled           bool              `json:"udpgw_enabled"`
	UDPGWPort              int               `json:"udpgw_port"`
	UDPGWMaxConnsPerClient int               `json:"udpgw_max_conns_per_client"`
	UDPGWIdleTimeoutSec    int               `json:"udpgw_idle_timeout_sec"`
	UDPGWDNSTimeoutSec     int               `json:"udpgw_dns_timeout_sec"`
	AdminAPI               AdminAPIConfig    `json:"admin_api"`
	Portal                 PortalConfig      `json:"portal"`
	Notify                 NotifyConfig      `json:"notify"`
	VLESS                  VLESSConfig       `json:"vless"`
	WebAdmin               WebAdminConfig    `json:"web_admin"`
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
		MaxConcurrentConns:     defaultMaxConcurrentConns,
		MaxConnsPerIP:          defaultMaxConnsPerIP,
		Send100Continue:        true,
		LegacySSHCompat:        false,
		HostKeyDir:             defaultHostKeyDir,
		Users:                  map[string]string{},
		DBPath:                 defaultDBPath,
		AccountingFlushSec:     defaultAccountingFlushSec,
		MultiLoginPolicy:       MultiLoginPolicyKickOldest,
		AuthMaxFailures:        defaultAuthMaxFailures,
		AuthBanSec:             defaultAuthBanSec,
		BlockTorrent:           true,
		UDPGWEnabled:           true,
		UDPGWPort:              defaultUDPGWPort,
		UDPGWMaxConnsPerClient: defaultUDPGWMaxConnsPerClient,
		UDPGWIdleTimeoutSec:    defaultUDPGWIdleTimeoutSec,
		UDPGWDNSTimeoutSec:     defaultUDPGWDNSTimeoutSec,
		AdminAPI:               defaultAdminAPIConfig(),
		Portal:                 defaultPortalConfig(),
		Notify:                 defaultNotifyConfig(),
		VLESS:                  defaultVLESSConfig(),
		WebAdmin:               defaultWebAdminConfig(),
	}
}

// LoadRaw reads a JSON configuration file from path and applies defaults for
// omitted fields without running full validation. Intended strictly for CLI
// recovery when repairing an invalid configuration (e.g., 0 enabled listeners).
func LoadRaw(path string) (Config, error) {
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
	if cfg.MultiLoginPolicy == "" {
		cfg.MultiLoginPolicy = MultiLoginPolicyKickOldest
	}
	cfg.Portal.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.Portal.PublicBaseURL), "/")
	return cfg, nil
}

// Load reads a JSON configuration file from path, applies defaults for omitted
// fields, and validates the resulting configuration.
func Load(path string) (Config, error) {
	cfg, err := LoadRaw(path)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that the configuration satisfies all invariants.
func (c Config) Validate() error {
	if err := c.validateInbounds(); err != nil {
		return err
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
	if err := c.validatePhase3(); err != nil {
		return err
	}
	if err := c.validateExtraBlockedPorts(); err != nil {
		return err
	}
	if err := c.validateIngressLimits(); err != nil {
		return err
	}
	if err := c.validateUDPGW(); err != nil {
		return err
	}
	if err := c.validatePhase4(); err != nil {
		return err
	}
	if err := c.validateVLESS(); err != nil {
		return err
	}
	if err := c.validateWebAdmin(); err != nil {
		return err
	}
	return nil
}

func (c Config) validateIngressLimits() error {
	if c.MaxConcurrentConns < 1 || c.MaxConcurrentConns > maxConcurrentConnsLimit {
		return fmt.Errorf("%w: max_concurrent_conns %d must be between 1 and %d", ErrInvalidConfig, c.MaxConcurrentConns, maxConcurrentConnsLimit)
	}
	if c.MaxConnsPerIP < 1 || c.MaxConnsPerIP > maxConnsPerIPLimit {
		return fmt.Errorf("%w: max_conns_per_ip %d must be between 1 and %d", ErrInvalidConfig, c.MaxConnsPerIP, maxConnsPerIPLimit)
	}
	return nil
}

func (c Config) validateExtraBlockedPorts() error {
	if len(c.ExtraBlockedPorts) > maxExtraBlockedPorts {
		return fmt.Errorf("%w: extra_blocked_ports count %d exceeds maximum %d", ErrInvalidConfig, len(c.ExtraBlockedPorts), maxExtraBlockedPorts)
	}
	for i, port := range c.ExtraBlockedPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("%w: extra_blocked_ports[%d] port %d must be between 1 and 65535", ErrInvalidConfig, i, port)
		}
	}
	return nil
}

func (c Config) validatePhase3() error {
	if c.DBPath != "" && strings.TrimSpace(c.DBPath) == "" {
		return fmt.Errorf("%w: db_path must not be whitespace", ErrInvalidConfig)
	}
	if c.AccountingFlushSec < 1 || c.AccountingFlushSec > maxAccountingFlushSec {
		return fmt.Errorf("%w: accounting_flush_sec %d must be between 1 and %d", ErrInvalidConfig, c.AccountingFlushSec, maxAccountingFlushSec)
	}
	switch c.MultiLoginPolicy {
	case "", MultiLoginPolicyKickOldest, MultiLoginPolicyStrictReject:
	default:
		return fmt.Errorf("%w: unsupported multi_login_policy %q", ErrInvalidConfig, c.MultiLoginPolicy)
	}
	if c.AuthMaxFailures < 1 || c.AuthMaxFailures > maxAuthFailures {
		return fmt.Errorf("%w: auth_max_failures %d must be between 1 and %d", ErrInvalidConfig, c.AuthMaxFailures, maxAuthFailures)
	}
	if c.AuthBanSec < 1 || c.AuthBanSec > maxAuthBanSec {
		return fmt.Errorf("%w: auth_ban_sec %d must be between 1 and %d", ErrInvalidConfig, c.AuthBanSec, maxAuthBanSec)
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
