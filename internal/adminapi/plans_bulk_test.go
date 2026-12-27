package adminapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestPlansCRUDAPIAndAuditLogs(t *testing.T) {
	t.Parallel()
	srv, st, _, _, tok := newBackupTestServer(t, "", nil)

	// 1. Initial list is empty array.
	rec := doAuthedReq(t, srv.Handler(), http.MethodGet, "/v1/plans", nil, tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/plans = %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Plans []PlanResponse `json:"plans"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode plans: %v", err)
	}
	if len(listResp.Plans) != 0 {
		t.Fatalf("expected 0 plans, got %d", len(listResp.Plans))
	}

	// 2. Invalid plan rejected (start_after_first_use without expiry_days).
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/plans",
		[]byte(`{"name":"Bad","quota_bytes":0,"expiry_days":0,"start_after_first_use":true,"max_devices":1,"protocols":["ssh"]}`), tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid POST /v1/plans = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Create valid plan -> 201
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/plans",
		[]byte(`{"name":"Monthly 50G","quota_bytes":53687091200,"expiry_days":30,"start_after_first_use":true,"max_devices":2,"protocols":["vless_ws","vless_tcp"],"group_name":"vip","note":"promo"}`),
		tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/plans = %d %s", rec.Code, rec.Body.String())
	}
	var created PlanResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created plan: %v", err)
	}
	if created.ID <= 0 || created.Name != "Monthly 50G" || len(created.Protocols) != 2 || created.Protocols[0] != "vless_tcp" {
		t.Fatalf("unexpected created plan: %+v", created)
	}

	// 4. Case-insensitive duplicate -> 409
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/plans",
		[]byte(`{"name":"monthly 50g","quota_bytes":0,"expiry_days":0,"start_after_first_use":false,"max_devices":1,"protocols":["ssh"]}`),
		tok, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /v1/plans = %d, want 409", rec.Code)
	}

	// 5. PATCH partial update keeps untouched fields
	rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/v1/plans/%d", created.ID),
		[]byte(`{"max_devices":4,"note":"patched"}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/plans/%d = %d %s", created.ID, rec.Code, rec.Body.String())
	}
	var patched PlanResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &patched)
	if patched.MaxDevices != 4 || patched.Note != "patched" || patched.Name != "Monthly 50G" || patched.ExpiryDays != 30 {
		t.Fatalf("unexpected patched plan: %+v", patched)
	}

	// 6. PUT full replace
	rec = doAuthedReq(t, srv.Handler(), http.MethodPut, fmt.Sprintf("/v1/plans/%d", created.ID),
		[]byte(`{"name":"Quarterly 200G","quota_bytes":214748364800,"expiry_days":90,"start_after_first_use":false,"max_devices":5,"protocols":["ssh"],"group_name":"pro","note":"qtr"}`),
		tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/plans/%d = %d %s", created.ID, rec.Code, rec.Body.String())
	}
	var replaced PlanResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &replaced)
	if replaced.Name != "Quarterly 200G" || replaced.StartAfterFirstUse || replaced.MaxDevices != 5 {
		t.Fatalf("unexpected replaced plan: %+v", replaced)
	}

	// 7. DELETE plan -> 200, then 404 on second delete
	rec = doAuthedReq(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/v1/plans/%d", created.ID), nil, tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/plans/%d = %d %s", created.ID, rec.Code, rec.Body.String())
	}
	rec = doAuthedReq(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/v1/plans/%d", created.ID), nil, tok, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second DELETE /v1/plans/%d = %d, want 404", created.ID, rec.Code)
	}

	// 8. Verify audit logs recorded create, update (x2), delete.
	logs, err := st.ListAuditLogs(context.Background(), "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	seen := map[string]int{}
	for _, l := range logs {
		seen[l.Event]++
	}
	if seen["admin_plan_create"] != 1 || seen["admin_plan_update"] != 2 || seen["admin_plan_delete"] != 1 {
		t.Fatalf("unexpected plan audit counts: %+v", seen)
	}
}

func TestBulkUsersAPIAllActionsValidationAndSessionSync(t *testing.T) {
	t.Parallel()
	srv, st, acct, _, tok := newBackupTestServer(t, "", nil)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	mkUser := func(u store.User) *store.User {
		t.Helper()
		u.PasswordHash = "pbkdf2$dummy"
		if u.MaxDevices == 0 {
			u.MaxDevices = 3
		}
		created, err := st.CreateUser(ctx, u)
		if err != nil {
			t.Fatalf("CreateUser %s: %v", u.Username, err)
		}
		return created
	}

	u1 := mkUser(store.User{Username: "bulk1", ExpiresAt: now.Add(48 * time.Hour), QuotaBytes: 10000})
	u2 := mkUser(store.User{Username: "bulk2", StartAfterFirstUse: true, ExpiryDays: 10, QuotaBytes: 10000})
	u3 := mkUser(store.User{Username: "bulk3", QuotaBytes: 10000}) // unlimited

	var closed1, closed2 atomic.Int32
	s1, err := acct.RegisterSession(u1, netip.MustParseAddr("203.0.113.1"), func() {}, func() { closed1.Add(1) })
	if err != nil {
		t.Fatalf("RegisterSession bulk1: %v", err)
	}
	s2, err := acct.RegisterSession(u2, netip.MustParseAddr("203.0.113.2"), func() {}, func() { closed2.Add(1) })
	if err != nil {
		t.Fatalf("RegisterSession bulk2: %v", err)
	}
	_ = s1.AddBytes(1500, 2500)
	_ = s2.AddBytes(0, 1000)

	// Validation checks: invalid username, >200 unique users, invalid days
	rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"enable","usernames":["good1","bad;user"]}`), tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid username bulk = %d, want 400", rec.Code)
	}
	tooMany := make([]string, 201)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("u%03d", i)
	}
	overBody, _ := json.Marshal(map[string]any{"action": "enable", "usernames": tooMany})
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk", overBody, tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("201 unique users = %d, want 400", rec.Code)
	}

	// 1. reset_traffic zeroes both SQLite and active RAM/session counters.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"reset_traffic","usernames":["bulk1","bulk2","bulk1"]}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk reset_traffic = %d %s", rec.Code, rec.Body.String())
	}
	if acct.PendingBytes("bulk1") != 0 || s1.UpBytes.Load() != 0 || s1.DownBytes.Load() != 0 {
		t.Fatalf("bulk1 RAM/session counters not zeroed after reset_traffic")
	}

	// 2. extend_expiry returns skipped_unlimited=1 for u3.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"extend_expiry","usernames":["bulk1","bulk2","bulk3"],"days":7}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk extend_expiry = %d %s", rec.Code, rec.Body.String())
	}
	var extResp BulkUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &extResp)
	if extResp.Affected != 2 || extResp.SkippedUnlimited == nil || *extResp.SkippedUnlimited != 1 {
		t.Fatalf("unexpected extend_expiry response: %+v", extResp)
	}

	// 3. change_group
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"change_group","usernames":["bulk1","bulk3"],"group_name":"eu-fast"}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk change_group = %d %s", rec.Code, rec.Body.String())
	}
	gotU3, _ := st.GetUser(ctx, u3.Username)
	if gotU3.GroupName != "eu-fast" {
		t.Fatalf("bulk3 group = %q, want eu-fast", gotU3.GroupName)
	}

	// 4. disable kicks active sessions post-commit & reports kicked_sessions.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"disable","usernames":["bulk1"]}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk disable = %d %s", rec.Code, rec.Body.String())
	}
	var disResp BulkUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &disResp)
	if disResp.Affected != 1 || disResp.KickedSessions != 1 || closed1.Load() != 1 {
		t.Fatalf("bulk disable response=%+v closed1=%d", disResp, closed1.Load())
	}

	// 5. enable restores bulk1
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"enable","usernames":["bulk1"]}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk enable = %d %s", rec.Code, rec.Body.String())
	}

	// 6. kick disconnects bulk2 session post-commit
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"kick","usernames":["bulk2"]}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk kick = %d %s", rec.Code, rec.Body.String())
	}
	var kickResp BulkUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &kickResp)
	if kickResp.Affected != 1 || kickResp.KickedSessions != 1 || closed2.Load() != 1 {
		t.Fatalf("bulk kick response=%+v closed2=%d", kickResp, closed2.Load())
	}

	// 7. delete removes bulk1, bulk2, bulk3
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users/bulk",
		[]byte(`{"action":"delete","usernames":["bulk1","bulk2","bulk3"]}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk delete = %d %s", rec.Code, rec.Body.String())
	}
	var delResp BulkUsersResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &delResp)
	if delResp.Affected != 3 {
		t.Fatalf("bulk delete affected = %d, want 3", delResp.Affected)
	}
}
