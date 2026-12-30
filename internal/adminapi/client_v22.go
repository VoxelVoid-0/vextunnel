package adminapi

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// UserListOptions filters and paginates GET /v1/users queries.
type UserListOptions struct {
	Query    string
	Group    string
	Status   string
	Protocol string
	Inbound  string
	Limit    int
	Offset   int
}

// UserListResponse holds a paginated list of users and total matching count.
type UserListResponse struct {
	Users []UserResponse `json:"users"`
	Total int            `json:"total"`
}

// ListUsersFiltered queries GET /v1/users with optional search, filter, and pagination params.
func (c *Client) ListUsersFiltered(ctx context.Context, opts UserListOptions) (*UserListResponse, error) {
	q := url.Values{}
	if v := strings.TrimSpace(opts.Query); v != "" {
		q.Set("q", v)
	}
	if v := strings.TrimSpace(opts.Group); v != "" {
		q.Set("group", v)
	}
	if v := strings.TrimSpace(opts.Status); v != "" {
		q.Set("status", v)
	}
	if v := strings.TrimSpace(opts.Protocol); v != "" {
		q.Set("protocol", v)
	}
	if v := strings.TrimSpace(opts.Inbound); v != "" {
		q.Set("inbound", v)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Offset > 0 {
		q.Set("offset", strconv.Itoa(opts.Offset))
	}
	path := "/v1/users"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out UserListResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// System fetches host telemetry, live throughput, VLESS config summary, and DB stats via GET /v1/system.
func (c *Client) System(ctx context.Context) (*SystemResponse, error) {
	var out SystemResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/system", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateToken rotates username's subscription token via POST /v1/users/{name}/rotate-token.
func (c *Client) RotateToken(ctx context.Context, username string) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(username)+"/rotate-token", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateUUID rotates username's VLESS UUID and kicks active sessions via POST /v1/users/{name}/rotate-uuid.
func (c *Client) RotateUUID(ctx context.Context, username string) (*UserResponse, error) {
	var out UserResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(username)+"/rotate-uuid", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// KickSession disconnects a single active session or VLESS stream via DELETE /v1/sessions/{id}.
func (c *Client) KickSession(ctx context.Context, sessionID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/sessions/"+url.PathEscape(strings.TrimSpace(sessionID)), nil, nil)
}

// ListInbounds fetches configured named inbounds enriched with live telemetry via GET /v1/inbounds.
func (c *Client) ListInbounds(ctx context.Context) ([]InboundSummary, error) {
	var resp struct {
		Inbounds []InboundSummary `json:"inbounds"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/inbounds", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Inbounds, nil
}

// BulkUsers executes a transactional bulk user action via POST /v1/users/bulk.
func (c *Client) BulkUsers(ctx context.Context, req BulkUsersRequest) (*BulkUsersResponse, error) {
	var out BulkUsersResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/users/bulk", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPlans fetches all saved user plan presets via GET /v1/plans.
func (c *Client) ListPlans(ctx context.Context) ([]PlanResponse, error) {
	var resp struct {
		Plans []PlanResponse `json:"plans"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/plans", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Plans, nil
}

// CreatePlan creates a new user plan preset via POST /v1/plans.
func (c *Client) CreatePlan(ctx context.Context, req CreatePlanRequest) (*PlanResponse, error) {
	var out PlanResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/plans", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReplacePlan replaces an existing user plan preset via PUT /v1/plans/{id}.
func (c *Client) ReplacePlan(ctx context.Context, id int64, req CreatePlanRequest) (*PlanResponse, error) {
	var out PlanResponse
	if err := c.doJSON(ctx, http.MethodPut, "/v1/plans/"+strconv.FormatInt(id, 10), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PatchPlan partially updates a user plan preset via PATCH /v1/plans/{id}.
func (c *Client) PatchPlan(ctx context.Context, id int64, req PatchPlanRequest) (*PlanResponse, error) {
	var out PlanResponse
	if err := c.doJSON(ctx, http.MethodPatch, "/v1/plans/"+strconv.FormatInt(id, 10), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletePlan deletes a user plan preset via DELETE /v1/plans/{id}.
func (c *Client) DeletePlan(ctx context.Context, id int64) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/plans/"+strconv.FormatInt(id, 10), nil, nil)
}
