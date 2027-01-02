package adminapi

import (
	"context"
	"net/http"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

const warpLongTimeout = 25 * time.Second

// WARPRegisterRequest optionally controls whether registration activates immediately.
type WARPRegisterRequest struct {
	Enable *bool `json:"enable,omitempty"`
}

// WARPLicenseRequest binds a Cloudflare WARP+ license key to the managed device.
type WARPLicenseRequest struct {
	LicenseKey string `json:"license_key"`
}

// WARPConfigPatchRequest updates live WARP settings without replacing credentials.
type WARPConfigPatchRequest struct {
	Enabled        *bool     `json:"enabled,omitempty"`
	RoutingMode    *string   `json:"routing_mode,omitempty"`
	CustomDomains  *[]string `json:"custom_domains,omitempty"`
	ExcludeDomains *[]string `json:"exclude_domains,omitempty"`
	Endpoint       *string   `json:"endpoint,omitempty"`
	MTU            *int      `json:"mtu,omitempty"`
}

// WARPRotateResponse returns updated masked status plus any best-effort license warning.
type WARPRotateResponse struct {
	warp.Status
	Warning string `json:"warning,omitempty"`
}

// WARPDeleteResponse reports deletion outcome and any fail-closed WARP inbounds/users affected.
type WARPDeleteResponse struct {
	Deleted              bool        `json:"deleted"`
	WARPInboundsAffected []string    `json:"warp_inbounds_affected,omitempty"`
	WARPUsersAffected    int         `json:"warp_users_affected"`
	Status               warp.Status `json:"status"`
}

func (c *Client) warpTimeout() time.Duration {
	if c.timeout > warpLongTimeout {
		return c.timeout
	}
	return warpLongTimeout
}

// WARPStatus fetches the masked Cloudflare WARP status via GET /v1/warp/status.
func (c *Client) WARPStatus(ctx context.Context) (*warp.Status, error) {
	var out warp.Status
	if err := c.doJSON(ctx, http.MethodGet, "/v1/warp/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPRegister registers a managed Cloudflare WARP device via POST /v1/warp/register.
func (c *Client) WARPRegister(ctx context.Context, enable *bool) (*warp.Status, error) {
	var req any
	if enable != nil {
		req = WARPRegisterRequest{Enable: enable}
	}
	var out warp.Status
	if err := c.doJSONWithTimeout(ctx, c.warpTimeout(), http.MethodPost, "/v1/warp/register", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPApplyLicense binds a WARP+ license key via POST /v1/warp/license.
func (c *Client) WARPApplyLicense(ctx context.Context, licenseKey string) (*warp.Status, error) {
	var out warp.Status
	req := WARPLicenseRequest{LicenseKey: licenseKey}
	if err := c.doJSONWithTimeout(ctx, c.warpTimeout(), http.MethodPost, "/v1/warp/license", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPRotate rotates keys and device registration via POST /v1/warp/rotate.
func (c *Client) WARPRotate(ctx context.Context) (*WARPRotateResponse, error) {
	var out WARPRotateResponse
	if err := c.doJSONWithTimeout(ctx, c.warpTimeout(), http.MethodPost, "/v1/warp/rotate", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPManualImport imports manual WireGuard credentials via POST /v1/warp/manual.
func (c *Client) WARPManualImport(ctx context.Context, req warp.ManualImportRequest) (*warp.Status, error) {
	var out warp.Status
	if err := c.doJSON(ctx, http.MethodPost, "/v1/warp/manual", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPUpdateConfig patches enabled, routing_mode, endpoint, or mtu via PATCH /v1/warp/config.
func (c *Client) WARPUpdateConfig(ctx context.Context, req WARPConfigPatchRequest) (*warp.Status, error) {
	var out warp.Status
	if err := c.doJSON(ctx, http.MethodPatch, "/v1/warp/config", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPDeleteAccount tears down WARP and removes stored credentials via DELETE /v1/warp/account.
func (c *Client) WARPDeleteAccount(ctx context.Context) (*WARPDeleteResponse, error) {
	var out WARPDeleteResponse
	if err := c.doJSON(ctx, http.MethodDelete, "/v1/warp/account", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WARPTest executes a live parallel Direct vs WARP trace probe via POST /v1/warp/test.
func (c *Client) WARPTest(ctx context.Context) (*warp.DualTraceResult, error) {
	var out warp.DualTraceResult
	if err := c.doJSONWithTimeout(ctx, c.warpTimeout(), http.MethodPost, "/v1/warp/test", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
