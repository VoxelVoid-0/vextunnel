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
	"strings"
	"time"
)

// Client is a lightweight stdlib HTTP client for communicating with the local
// Admin API over a Unix domain socket or TCP4 endpoint.
type Client struct {
	baseURL   string
	authToken string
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
		httpCli: &http.Client{
			Timeout:   timeout,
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

// ResetQuota resets persisted and in-memory byte counters for username.
func (c *Client) ResetQuota(ctx context.Context, username string) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(username)+"/reset-quota", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, dst any) error {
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
