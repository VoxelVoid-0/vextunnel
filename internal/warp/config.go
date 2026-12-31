package warp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	SettingKey                = "warp.config"
	DefaultEndpoint           = "engage.cloudflareclient.com:2408"
	DefaultEndpointFallbackIP = "162.159.192.1"
	DefaultPeerPublicKey      = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	DefaultLocalIPv4          = "172.16.0.2"
	DefaultMTU                = 1280
	MinMTU                    = 1280
	MaxMTU                    = 1420

	SourceManaged = "managed"
	SourceManual  = "manual"

	StateNotConfigured = "not_configured"
	StateDisabled      = "disabled"
	StateActive        = "active"
	StateError         = "error"
)

// RoutingMode controls which traffic upgrades to WARP egress when enabled.
type RoutingMode string

const (
	RoutingModeInbounds    RoutingMode = "inbounds"
	RoutingModeAll         RoutingMode = "all"
	RoutingModeAIStreaming RoutingMode = "ai_streaming"
)

var (
	// ErrUnavailable is returned fail-closed when WARP is disabled or unhealthy.
	ErrUnavailable   = errors.New("warp: tunnel unavailable")
	ErrInvalidConfig = errors.New("warp: invalid configuration")
	ErrNotConfigured = errors.New("warp: account not configured")
)

// Config is persisted as JSON in SQLite settings under SettingKey.
type Config struct {
	Enabled       bool        `json:"enabled"`
	RoutingMode   RoutingMode `json:"routing_mode"`
	Source        string      `json:"source,omitempty"`
	APIBase       string      `json:"api_base,omitempty"`
	DeviceID      string      `json:"device_id,omitempty"`
	AccessToken   string      `json:"access_token,omitempty"`
	LicenseKey    string      `json:"license_key,omitempty"`
	AccountType   string      `json:"account_type,omitempty"`
	WARPPlus      bool        `json:"warp_plus"`
	PrivateKey    string      `json:"private_key,omitempty"`
	PublicKey     string      `json:"public_key,omitempty"`
	PeerPublicKey string      `json:"peer_public_key,omitempty"`
	Endpoint      string      `json:"endpoint,omitempty"`
	IPv4          string      `json:"ipv4,omitempty"`
	Reserved      [3]uint8    `json:"reserved"`
	ClientID      string      `json:"client_id,omitempty"`
	MTU           int         `json:"mtu,omitempty"`
	UpdatedAt     string      `json:"updated_at,omitempty"`
}

// Status is the secret-safe diagnostic snapshot returned by APIs and CLI.
type Status struct {
	State            string           `json:"state"`
	Enabled          bool             `json:"enabled"`
	Configured       bool             `json:"configured"`
	RoutingMode      RoutingMode      `json:"routing_mode"`
	Source           string           `json:"source"`
	AccountType      string           `json:"account_type,omitempty"`
	WARPPlus         bool             `json:"warp_plus"`
	DeviceIDMasked   string           `json:"device_id_masked,omitempty"`
	LicenseKeySet    bool             `json:"license_key_set"`
	LicenseKeyMasked string           `json:"license_key_masked,omitempty"`
	PrivateKeySet    bool             `json:"private_key_set"`
	AccessTokenSet   bool             `json:"access_token_set"`
	PublicKey        string           `json:"public_key,omitempty"`
	PeerPublicKey    string           `json:"peer_public_key,omitempty"`
	Endpoint         string           `json:"endpoint,omitempty"`
	ResolvedEndpoint string           `json:"resolved_endpoint,omitempty"`
	IPv4             string           `json:"ipv4,omitempty"`
	Reserved         [3]uint8         `json:"reserved"`
	ClientID         string           `json:"client_id,omitempty"`
	MTU              int              `json:"mtu"`
	WARPInbounds     []string         `json:"warp_inbounds,omitempty"`
	UpdatedAt        string           `json:"updated_at,omitempty"`
	LastError        string           `json:"last_error,omitempty"`
	LastTest         *DualTraceResult `json:"last_test,omitempty"`
}

// ManualImportRequest carries user-supplied WireGuard credentials for offline import.
type ManualImportRequest struct {
	PrivateKey    string  `json:"private_key"`
	IPv4          string  `json:"ipv4,omitempty"`
	Reserved      []uint8 `json:"reserved,omitempty"`
	ClientID      string  `json:"client_id,omitempty"`
	ReservedRaw   string  `json:"reserved_raw,omitempty"`
	Endpoint      string  `json:"endpoint,omitempty"`
	PeerPublicKey string  `json:"peer_public_key,omitempty"`
	MTU           int     `json:"mtu,omitempty"`
	Enable        *bool   `json:"enable,omitempty"`
}

// TraceResult represents a single /cdn-cgi/trace probe outcome.
type TraceResult struct {
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Colo      string `json:"colo,omitempty"`
	WARP      string `json:"warp,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// DualTraceResult compares direct VPS egress against WARP tunnel egress.
type DualTraceResult struct {
	TestedAt  string      `json:"tested_at,omitempty"`
	Direct    TraceResult `json:"direct"`
	WARP      TraceResult `json:"warp"`
	IPChanged bool        `json:"ip_changed"`
}

var _ slog.LogValuer = Config{}

// LogValue implements slog.LogValuer so private_key, access_token, and raw
// license_key can never leak into structured logs.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("enabled", c.Enabled),
		slog.String("routing_mode", string(c.RoutingMode)),
		slog.String("source", c.Source),
		slog.String("account_type", c.AccountType),
		slog.Bool("warp_plus", c.WARPPlus),
		slog.String("device_id_masked", MaskDeviceID(c.DeviceID)),
		slog.Bool("private_key_set", strings.TrimSpace(c.PrivateKey) != ""),
		slog.Bool("access_token_set", strings.TrimSpace(c.AccessToken) != ""),
		slog.Bool("license_key_set", strings.TrimSpace(c.LicenseKey) != ""),
		slog.String("license_key_masked", MaskLicenseKey(c.LicenseKey)),
		slog.String("endpoint", c.Endpoint),
		slog.String("ipv4", c.IPv4),
		slog.Int("mtu", c.MTU),
	)
}

// NormalizeRoutingMode trims, lowercases, and validates routing_mode input.
func NormalizeRoutingMode(raw string) (RoutingMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "inbounds", "off":
		return RoutingModeInbounds, nil
	case "all":
		return RoutingModeAll, nil
	case "ai_streaming":
		return RoutingModeAIStreaming, nil
	default:
		return "", fmt.Errorf("%w: unsupported routing_mode %q", ErrInvalidConfig, raw)
	}
}

// HasCredentials reports whether c contains a valid non-zero private key.
func (c Config) HasCredentials() bool {
	_, err := DecodeKey32(c.PrivateKey)
	return err == nil
}

// Normalize trims strings, applies defaults, derives public_key, and syncs reserved/client_id.
func (c *Config) Normalize() {
	if c == nil {
		return
	}
	c.Source = strings.ToLower(strings.TrimSpace(c.Source))
	c.APIBase = strings.TrimSpace(c.APIBase)
	c.DeviceID = strings.TrimSpace(c.DeviceID)
	c.AccessToken = strings.TrimSpace(c.AccessToken)
	c.LicenseKey = strings.TrimSpace(c.LicenseKey)
	c.AccountType = strings.ToLower(strings.TrimSpace(c.AccountType))
	c.PrivateKey = strings.TrimSpace(c.PrivateKey)
	c.PublicKey = strings.TrimSpace(c.PublicKey)
	c.PeerPublicKey = strings.TrimSpace(c.PeerPublicKey)
	c.Endpoint = strings.TrimSpace(c.Endpoint)
	c.IPv4 = stripCIDRHost(strings.TrimSpace(c.IPv4))
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.UpdatedAt = strings.TrimSpace(c.UpdatedAt)

	if mode, err := NormalizeRoutingMode(string(c.RoutingMode)); err == nil {
		c.RoutingMode = mode
	}
	if c.PrivateKey != "" && c.PublicKey == "" {
		if pub, err := PublicKeyFromPrivate(c.PrivateKey); err == nil {
			c.PublicKey = pub
		}
	}
	if c.ClientID != "" && c.Reserved == ([3]uint8{}) {
		if r, err := DecodeReserved(c.ClientID); err == nil {
			c.Reserved = r
		}
	} else if c.Reserved != ([3]uint8{}) && c.ClientID == "" {
		c.ClientID = EncodeReserved(c.Reserved)
	}
	if c.HasCredentials() {
		if c.PeerPublicKey == "" {
			c.PeerPublicKey = DefaultPeerPublicKey
		}
		if c.Endpoint == "" {
			c.Endpoint = DefaultEndpoint
		}
		if c.IPv4 == "" {
			c.IPv4 = DefaultLocalIPv4
		}
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
}

// Validate checks routing_mode, credential integrity, endpoint syntax, IPv4, and MTU.
func (c Config) Validate() error {
	if _, err := NormalizeRoutingMode(string(c.RoutingMode)); err != nil {
		return err
	}
	if c.Source != "" && c.Source != SourceManaged && c.Source != SourceManual {
		return fmt.Errorf("%w: unsupported source %q", ErrInvalidConfig, c.Source)
	}
	if c.MTU != 0 && (c.MTU < MinMTU || c.MTU > MaxMTU) {
		return fmt.Errorf("%w: mtu %d out of range [%d,%d]", ErrInvalidConfig, c.MTU, MinMTU, MaxMTU)
	}
	if c.Endpoint != "" {
		if err := validateEndpointSyntax(c.Endpoint); err != nil {
			return err
		}
	}
	hasPriv := strings.TrimSpace(c.PrivateKey) != ""
	if c.Enabled && !hasPriv {
		return fmt.Errorf("%w: cannot enable warp without credentials", ErrInvalidConfig)
	}
	if !hasPriv {
		return nil
	}
	if _, err := DecodeKey32(c.PrivateKey); err != nil {
		return fmt.Errorf("%w: private_key: %v", ErrInvalidConfig, err)
	}
	peerKey := strings.TrimSpace(c.PeerPublicKey)
	if peerKey == "" {
		peerKey = DefaultPeerPublicKey
	}
	if _, err := DecodeKey32(peerKey); err != nil {
		return fmt.Errorf("%w: peer_public_key: %v", ErrInvalidConfig, err)
	}
	ipv4Str := stripCIDRHost(strings.TrimSpace(c.IPv4))
	if ipv4Str == "" {
		ipv4Str = DefaultLocalIPv4
	}
	if ip, err := netip.ParseAddr(ipv4Str); err != nil || !ip.Is4() {
		return fmt.Errorf("%w: invalid ipv4 address %q", ErrInvalidConfig, c.IPv4)
	}
	if c.ClientID != "" {
		if _, err := DecodeReserved(c.ClientID); err != nil {
			return fmt.Errorf("%w: client_id: %v", ErrInvalidConfig, err)
		}
	}
	return nil
}

// ToStatus returns a secret-safe Status view of c combined with runtime fields.
func (c Config) ToStatus(state, resolvedEndpoint, lastError string, lastTest *DualTraceResult, warpInbounds []string) Status {
	var inboundsCopy []string
	if len(warpInbounds) > 0 {
		inboundsCopy = append([]string(nil), warpInbounds...)
	}
	var testCopy *DualTraceResult
	if lastTest != nil {
		cp := *lastTest
		testCopy = &cp
	}
	mtu, mode := c.MTU, c.RoutingMode
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mode == "" {
		mode = RoutingModeInbounds
	}
	return Status{
		State: state, Enabled: c.Enabled, Configured: c.HasCredentials(),
		RoutingMode: mode, Source: c.Source, AccountType: c.AccountType, WARPPlus: c.WARPPlus,
		DeviceIDMasked: MaskDeviceID(c.DeviceID), LicenseKeySet: strings.TrimSpace(c.LicenseKey) != "",
		LicenseKeyMasked: MaskLicenseKey(c.LicenseKey), PrivateKeySet: strings.TrimSpace(c.PrivateKey) != "",
		AccessTokenSet: strings.TrimSpace(c.AccessToken) != "", PublicKey: c.PublicKey,
		PeerPublicKey: c.PeerPublicKey, Endpoint: c.Endpoint, ResolvedEndpoint: resolvedEndpoint,
		IPv4: c.IPv4, Reserved: c.Reserved, ClientID: c.ClientID, MTU: mtu,
		WARPInbounds: inboundsCopy, UpdatedAt: c.UpdatedAt, LastError: lastError, LastTest: testCopy,
	}
}

func stripCIDRHost(s string) string {
	if idx := strings.IndexByte(s, '/'); idx != -1 {
		return s[:idx]
	}
	return s
}

func validateEndpointSyntax(endpoint string) error {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("%w: invalid endpoint %q", ErrInvalidConfig, endpoint)
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil && !ip.Unmap().Is4() {
		return fmt.Errorf("%w: endpoint must be IPv4 or hostname, got %q", ErrInvalidConfig, host)
	}
	if port, err := strconv.ParseUint(portStr, 10, 16); err != nil || port == 0 {
		return fmt.Errorf("%w: invalid endpoint port %q", ErrInvalidConfig, portStr)
	}
	return nil
}
