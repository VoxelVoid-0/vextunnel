package warp

import "strings"

// Status is the secret-safe diagnostic snapshot returned by APIs and CLI.
type Status struct {
	State            string           `json:"state"`
	Enabled          bool             `json:"enabled"`
	Configured       bool             `json:"configured"`
	RoutingMode      RoutingMode      `json:"routing_mode"`
	CustomDomains    []string         `json:"custom_domains,omitempty"`
	ExcludeDomains   []string         `json:"exclude_domains,omitempty"`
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
	WARPUsersCount   int              `json:"warp_users_count"`
	WARPUsersPreview []string         `json:"warp_users_preview,omitempty"`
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

// ToStatus returns a secret-safe Status view of c combined with runtime fields.
func (c Config) ToStatus(state, resolvedEndpoint, lastError string, lastTest *DualTraceResult, warpInbounds []string) Status {
	var inboundsCopy []string
	if len(warpInbounds) > 0 {
		inboundsCopy = append([]string(nil), warpInbounds...)
	}
	var customCopy []string
	if len(c.CustomDomains) > 0 {
		customCopy = append([]string(nil), c.CustomDomains...)
	}
	var excludeCopy []string
	if len(c.ExcludeDomains) > 0 {
		excludeCopy = append([]string(nil), c.ExcludeDomains...)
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
		RoutingMode: mode, CustomDomains: customCopy, ExcludeDomains: excludeCopy,
		Source: c.Source, AccountType: c.AccountType, WARPPlus: c.WARPPlus,
		DeviceIDMasked: MaskDeviceID(c.DeviceID), LicenseKeySet: strings.TrimSpace(c.LicenseKey) != "",
		LicenseKeyMasked: MaskLicenseKey(c.LicenseKey), PrivateKeySet: strings.TrimSpace(c.PrivateKey) != "",
		AccessTokenSet: strings.TrimSpace(c.AccessToken) != "", PublicKey: c.PublicKey,
		PeerPublicKey: c.PeerPublicKey, Endpoint: c.Endpoint, ResolvedEndpoint: resolvedEndpoint,
		IPv4: c.IPv4, Reserved: c.Reserved, ClientID: c.ClientID, MTU: mtu,
		WARPInbounds: inboundsCopy, UpdatedAt: c.UpdatedAt, LastError: lastError, LastTest: testCopy,
	}
}
