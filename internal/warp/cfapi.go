package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	PrimaryAPIBase      = "https://api.devices.cloudflare.com/v0a2158"
	FallbackAPIBase     = "https://api.cloudflareclient.com/v0a2158"
	cfAPIUserAgent      = "okhttp/3.12.1"
	cfAPIClientVersion  = "a-6.30-3596"
	cfAPIMaxBodyBytes   = 64 * 1024
	cfAPIPerHostTimeout = 10 * time.Second
)

// CFClient performs SSRF-safe IPv4-only Cloudflare WARP registration,
// WARP+ license binding, and rotation with dual-host fallback.
type CFClient struct {
	bases      []string
	httpClient *http.Client
}

// NewCFClient constructs a CFClient using SafeDialer (tcp4, no redirects,
// TLS SNI == Host, 64 KiB response cap).
func NewCFClient(dialer *security.SafeDialer) *CFClient {
	if dialer == nil {
		dialer = security.NewSafeDialer(8 * time.Second)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		ForceAttemptHTTP2:   false,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 6 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &CFClient{
		bases: []string{PrimaryAPIBase, FallbackAPIBase},
		httpClient: &http.Client{
			Transport:     tr,
			Timeout:       cfAPIPerHostTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type cfRegRequest struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	Type         string `json:"type"`
	Locale       string `json:"locale"`
}

type cfRegResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		AccountType string `json:"account_type"`
		WARPPlus    bool   `json:"warp_plus"`
		PremiumData int64  `json:"premium_data"`
		Quota       int64  `json:"quota"`
		License     string `json:"license"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// Register generates a fresh Curve25519 keypair, registers a device (POST /reg),
// and enables WARP on the device (PATCH /reg/{id}).
func (c *CFClient) Register(ctx context.Context) (Config, error) {
	privB64, pubB64, err := GenerateKeypair()
	if err != nil {
		return Config{}, err
	}
	reqBody := cfRegRequest{
		Key:    pubB64,
		TOS:    time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:  "PC",
		Type:   "Android",
		Locale: "en_US",
	}
	raw, usedBase, err := c.doWithFallback(ctx, c.orderedBases(""), http.MethodPost, "/reg", "", reqBody)
	if err != nil {
		return Config{}, fmt.Errorf("warp: register device: %w", err)
	}
	var resp cfRegResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Config{}, fmt.Errorf("warp: decode register response: %w", err)
	}
	if strings.TrimSpace(resp.ID) == "" || strings.TrimSpace(resp.Token) == "" {
		return Config{}, errors.New("warp: register response missing device id or token")
	}
	patchPath := "/reg/" + url.PathEscape(resp.ID)
	if _, _, err := c.doWithFallback(ctx, c.orderedBases(usedBase), http.MethodPatch, patchPath, resp.Token, map[string]bool{"warp_enabled": true}); err != nil {
		return Config{}, fmt.Errorf("warp: enable registered device: %w", err)
	}
	cfg := Config{
		RoutingMode: RoutingModeInbounds, Source: SourceManaged, APIBase: usedBase,
		DeviceID: strings.TrimSpace(resp.ID), AccessToken: strings.TrimSpace(resp.Token),
		PrivateKey: privB64, PublicKey: pubB64, MTU: DefaultMTU,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	applyRegFields(&cfg, resp)
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ApplyLicense binds a WARP+ license key via PUT /reg/{id}/account and refreshes via GET /reg/{id}.
func (c *CFClient) ApplyLicense(ctx context.Context, cfg Config, licenseKey string) (Config, error) {
	licenseKey = strings.TrimSpace(licenseKey)
	if licenseKey == "" {
		return Config{}, fmt.Errorf("%w: license key is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.DeviceID) == "" || strings.TrimSpace(cfg.AccessToken) == "" {
		return Config{}, fmt.Errorf("%w: managed registration required for license", ErrNotConfigured)
	}
	devPath := "/reg/" + url.PathEscape(cfg.DeviceID)
	_, usedBase, err := c.doWithFallback(ctx, c.orderedBases(cfg.APIBase), http.MethodPut, devPath+"/account", cfg.AccessToken, map[string]string{"license": licenseKey})
	if err != nil {
		return Config{}, fmt.Errorf("warp: apply license: %w", err)
	}
	raw, usedBase, err := c.doWithFallback(ctx, c.orderedBases(usedBase), http.MethodGet, devPath, cfg.AccessToken, nil)
	if err != nil {
		return Config{}, fmt.Errorf("warp: refresh account after license: %w", err)
	}
	var resp cfRegResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Config{}, fmt.Errorf("warp: decode refreshed account: %w", err)
	}
	updated := cfg
	updated.APIBase = usedBase
	updated.LicenseKey = licenseKey
	updated.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	applyRegFields(&updated, resp)
	updated.Normalize()
	if err := updated.Validate(); err != nil {
		return Config{}, err
	}
	return updated, nil
}

// Rotate registers a fresh keypair and device, preserving preferences and
// best-effort re-applying any stored WARP+ license key.
func (c *CFClient) Rotate(ctx context.Context, current Config) (cfg Config, licenseWarning string, err error) {
	fresh, err := c.Register(ctx)
	if err != nil {
		return Config{}, "", err
	}
	fresh.Enabled = current.Enabled
	if mode, mErr := NormalizeRoutingMode(string(current.RoutingMode)); mErr == nil {
		fresh.RoutingMode = mode
	}
	if current.MTU >= MinMTU && current.MTU <= MaxMTU {
		fresh.MTU = current.MTU
	}
	if len(current.CustomDomains) > 0 {
		fresh.CustomDomains = append([]string(nil), current.CustomDomains...)
	}
	if len(current.ExcludeDomains) > 0 {
		fresh.ExcludeDomains = append([]string(nil), current.ExcludeDomains...)
	}
	if strings.TrimSpace(current.LicenseKey) != "" {
		if licensed, licErr := c.ApplyLicense(ctx, fresh, current.LicenseKey); licErr != nil {
			licenseWarning = fmt.Sprintf("rotated to free account (license re-apply failed: %v)", licErr)
		} else {
			fresh = licensed
		}
	}
	fresh.Normalize()
	return fresh, licenseWarning, nil
}

func applyRegFields(cfg *Config, resp cfRegResponse) {
	if t := strings.TrimSpace(resp.Account.AccountType); t != "" {
		cfg.AccountType = strings.ToLower(t)
	}
	// Cloudflare's /v0a2158/reg sets warp_plus:true as a client feature flag even
	// on unlicensed "free" accounts; only mark WARPPlus when entitled beyond free.
	cfg.WARPPlus = resp.Account.WARPPlus && (cfg.AccountType != "free" || resp.Account.PremiumData > 0 || resp.Account.Quota > 0)
	if cid := strings.TrimSpace(resp.Config.ClientID); cid != "" {
		cfg.ClientID = cid
		if r, err := DecodeReserved(cid); err == nil {
			cfg.Reserved = r
		}
	}
	if v4 := stripCIDRHost(strings.TrimSpace(resp.Config.Interface.Addresses.V4)); v4 != "" {
		cfg.IPv4 = v4
	}
	if len(resp.Config.Peers) > 0 {
		peer := resp.Config.Peers[0]
		if pk := strings.TrimSpace(peer.PublicKey); pk != "" {
			cfg.PeerPublicKey = pk
		}
		if host := strings.TrimSpace(peer.Endpoint.Host); host != "" && validateEndpointSyntax(host) == nil {
			cfg.Endpoint = host
		}
	}
}

func (c *CFClient) orderedBases(preferred string) []string {
	preferred = strings.TrimRight(strings.TrimSpace(preferred), "/")
	if preferred == "" {
		return c.bases
	}
	out := make([]string, 0, len(c.bases))
	for _, b := range c.bases {
		if strings.TrimRight(b, "/") == preferred {
			out = append(out, b)
		}
	}
	for _, b := range c.bases {
		if strings.TrimRight(b, "/") != preferred {
			out = append(out, b)
		}
	}
	return out
}

func (c *CFClient) doWithFallback(ctx context.Context, bases []string, method, path, bearer string, body any) ([]byte, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, "", fmt.Errorf("encode request: %w", err)
		}
	}
	var lastErr error
	for _, base := range bases {
		base = strings.TrimRight(base, "/")
		raw, status, retryable, err := c.doSingle(ctx, base+path, method, bearer, payload)
		if err == nil {
			return raw, base, nil
		}
		lastErr = fmt.Errorf("%s (%d): %w", base, status, err)
		if !retryable || ctx.Err() != nil {
			return nil, base, lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no API hosts configured")
	}
	return nil, "", lastErr
}

func (c *CFClient) doSingle(ctx context.Context, fullURL, method, bearer string, payload []byte) ([]byte, int, bool, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("User-Agent", cfAPIUserAgent)
	req.Header.Set("CF-Client-Version", cfAPIClientVersion)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, true, err
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, cfAPIMaxBodyBytes+1))
	if readErr != nil {
		return nil, resp.StatusCode, true, readErr
	}
	if len(raw) > cfAPIMaxBodyBytes {
		return nil, resp.StatusCode, false, errors.New("response exceeds 64 KiB cap")
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, resp.StatusCode, false, nil
	}
	retryable := resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return nil, resp.StatusCode, retryable, fmt.Errorf("unexpected status %d", resp.StatusCode)
}
