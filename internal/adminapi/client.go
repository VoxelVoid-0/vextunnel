package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// HealthResponse represents the typed payload returned by GET /v1/health.
type HealthResponse struct {
	Status           string        `json:"status"`
	Version          string        `json:"version"`
	UptimeSec        int64         `json:"uptime_sec"`
	ActiveSessions   int           `json:"active_sessions"`
	PendingUpBytes   int64         `json:"pending_up_bytes"`
	PendingDownBytes int64         `json:"pending_down_bytes"`
	DB               store.DBStats `json:"db"`
}

// SessionResponse represents an active VPN session returned by GET /v1/sessions.
type SessionResponse struct {
	ID          uint64    `json:"id"`
	Username    string    `json:"username"`
	ClientIP    string    `json:"client_ip"`
	Proto       string    `json:"proto,omitempty"`
	InboundID   string    `json:"inbound_id,omitempty"`
	ConnectedAt time.Time `json:"connected_at"`
	UpBytes     int64     `json:"up_bytes"`
	DownBytes   int64     `json:"down_bytes"`
}

// Client is a lightweight stdlib HTTP client for communicating with the local
// Admin API over a Unix domain socket or TCP4 endpoint.
type Client struct {
	baseURL   string
	authToken string
	timeout   time.Duration
	httpCli   *http.Client
}

// ClientOptions configures an Admin API Client.
type ClientOptions struct {
	SocketPath string
	BaseURL    string
	AuthToken  string
	Timeout    time.Duration
}

// NewClient constructs a Client targeting either BaseURL (tcp4) or SocketPath (unix).
func NewClient(opts ClientOptions) (*Client, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: min(timeout, 5*time.Second)}

	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	var transport *http.Transport
	if baseURL != "" {
		transport = &http.Transport{
			DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		}
	} else {
		sockPath := strings.TrimSpace(opts.SocketPath)
		if sockPath == "" {
			return nil, errors.New("adminapi: SocketPath or BaseURL is required")
		}
		baseURL = "http://unix"
		transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		}
	}

	return &Client{
		baseURL:   baseURL,
		authToken: opts.AuthToken,
		timeout:   timeout,
		httpCli: &http.Client{
			Transport: transport,
		},
	}, nil
}

// Health fetches server health and runtime statistics.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListUsers returns all users from the Admin API.
func (c *Client) ListUsers(ctx context.Context) ([]UserResponse, error) {
	var resp struct {
		Users []UserResponse `json:"users"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/users", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Users, nil
}

// GetUser fetches a single user by username.
func (c *Client) GetUser(ctx context.Context, username string) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/users/"+url.PathEscape(username), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// KickUser disconnects all active sessions for username.
func (c *Client) KickUser(ctx context.Context, username string) (int, error) {
	var resp struct {
		Kicked int `json:"kicked"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(username)+"/kick", nil, &resp); err != nil {
		return 0, err
	}
	return resp.Kicked, nil
}

// HealthStatus fetches typed server health and runtime statistics.
func (c *Client) HealthStatus(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateUser provisions a new VPN user via POST /v1/users.
func (c *Client) CreateUser(ctx context.Context, req CreateUserRequest) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateUser updates an existing VPN user via PATCH /v1/users/{name}.
func (c *Client) UpdateUser(ctx context.Context, username string, req UpdateUserRequest) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPatch, "/v1/users/"+url.PathEscape(username), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteUser removes a VPN user and kicks active sessions via DELETE /v1/users/{name}.
func (c *Client) DeleteUser(ctx context.Context, username string) (int, error) {
	var resp struct {
		Kicked int `json:"kicked"`
	}
	if err := c.doJSON(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(username), nil, &resp); err != nil {
		return 0, err
	}
	return resp.Kicked, nil
}

// ListSessions returns active VPN sessions from GET /v1/sessions.
func (c *Client) ListSessions(ctx context.Context) ([]SessionResponse, error) {
	var resp struct {
		Sessions []SessionResponse `json:"sessions"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sessions", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

// ListDailyUsage returns per-day traffic totals from GET /v1/usage/daily.
func (c *Client) ListDailyUsage(ctx context.Context, username string, days int) ([]store.DailyUsage, error) {
	q := url.Values{}
	if strings.TrimSpace(username) != "" {
		q.Set("username", strings.TrimSpace(username))
	}
	if days > 0 {
		q.Set("days", strconv.Itoa(days))
	}
	path := "/v1/usage/daily"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var resp struct {
		DailyUsage []store.DailyUsage `json:"daily_usage"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return resp.DailyUsage, nil
}

// ListAuditLogs returns recent audit log entries from GET /v1/audit.
func (c *Client) ListAuditLogs(ctx context.Context, username string, limit int) ([]store.AuditLog, error) {
	q := url.Values{}
	if strings.TrimSpace(username) != "" {
		q.Set("username", strings.TrimSpace(username))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/audit"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var resp struct {
		AuditLogs []store.AuditLog `json:"audit_logs"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return resp.AuditLogs, nil
}

// ListLogs returns recent structured daemon logs in chronological order via GET /v1/logs.
func (c *Client) ListLogs(ctx context.Context, limit int) ([]LogEntry, error) {
	path := "/v1/logs"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var resp struct {
		Logs []LogEntry `json:"logs"`
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Logs, nil
}

// Backup triggers an online SQLite VACUUM INTO snapshot via POST /v1/backup.
func (c *Client) Backup(ctx context.Context, filename string) (string, error) {
	var reqBody any
	if strings.TrimSpace(filename) != "" {
		reqBody = struct {
			Filename string `json:"filename"`
		}{Filename: strings.TrimSpace(filename)}
	}
	var resp struct {
		File string `json:"file"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/backup", reqBody, &resp); err != nil {
		return "", err
	}
	return resp.File, nil
}

// ResetQuota resets persisted and in-memory byte counters for username.
func (c *Client) ResetQuota(ctx context.Context, username string) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(username)+"/reset-quota", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, dst any) error {
	return c.doJSONWithTimeout(ctx, c.timeout, method, path, reqBody, dst)
}

func (c *Client) doJSONWithTimeout(ctx context.Context, timeout time.Duration, method, path string, reqBody, dst any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &errResp)
		if errResp.Error != "" {
			return fmt.Errorf("adminapi http %d: %s", resp.StatusCode, errResp.Error)
		}
		return fmt.Errorf("adminapi http %d", resp.StatusCode)
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}
