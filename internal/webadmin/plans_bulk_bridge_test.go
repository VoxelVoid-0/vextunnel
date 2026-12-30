package webadmin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func setupPlansBridgeTestServer(t *testing.T, base string) (*Server, *http.Cookie, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(tmp, "webadmin-plans-bulk.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{Username: "u_one", PasswordHash: "pbkdf2$dummy"}); err != nil {
		t.Fatalf("CreateUser u_one: %v", err)
	}

	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: filepath.Join(tmp, "backups"),
		Store:     st,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	webSrv, err := New(Options{
		ListenAddr:       "127.0.0.1:0",
		BasePath:         base,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}

	loginRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/auth/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginOut); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || loginOut.CSRFToken == "" {
		t.Fatal("missing session cookie or CSRF token")
	}
	return webSrv, sessCookie, loginOut.CSRFToken
}

func TestWebAdminPlansAndBulkBridgeAndStrictCSP(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-plans-2b9e"
	webSrv, sessCookie, csrfToken := setupPlansBridgeTestServer(t, base)

	// Verify SPA HTML renders all Part 2 Plans & Bulk Actions UI elements under strict CSP.
	spaReq := httptest.NewRequest(http.MethodGet, base+"/", nil)
	spaReq.AddCookie(sessCookie)
	spaRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK {
		t.Fatalf("GET SPA = %d", spaRec.Code)
	}
	spaHTML := spaRec.Body.String()
	assertStrictCSPAndNoInlineViolations(t, spaRec.Header(), spaHTML)
	for _, marker := range []string{
		`id="open-plans-btn"`,
		`id="cu-plan-bar"`,
		`id="cu-save-plan-toggle-btn"`,
		`id="modal-plans"`,
		`id="users-bulk-bar"`,
		`id="bulk-extend-toggle-btn"`,
		`id="bulk-group-toggle-btn"`,
		`id="modal-bulk-delete"`,
		`id="bulk-delete-pills"`,
		`id="bulk-delete-confirm-input"`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("authenticated SPA missing Part 2 marker %s", marker)
		}
	}

	// Verify Plans & Bulk endpoints work end-to-end through the CSRF-protected /api/v1/ bridge.
	createPlanRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/plans",
		`{"name":"Starter","quota_bytes":10737418240,"expiry_days":30,"start_after_first_use":true,"max_devices":2,"protocols":["vless_tcp","vless_ws"]}`,
		sessCookie, csrfToken)
	if createPlanRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/plans via bridge = %d %s", createPlanRec.Code, createPlanRec.Body.String())
	}

	bulkRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users/bulk",
		`{"action":"change_group","usernames":["u_one"],"group_name":"vip-1"}`,
		sessCookie, csrfToken)
	if bulkRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/users/bulk via bridge = %d %s", bulkRec.Code, bulkRec.Body.String())
	}
}

func TestPlansAndUsersSpeedCapQuotaResetBridgeAndCSP(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-v211-8c3d"
	webSrv, sessCookie, csrfToken := setupPlansBridgeTestServer(t, base)

	// 1. Verify Part 3 UI markers & strict CSP on authenticated SPA.
	spaReq := httptest.NewRequest(http.MethodGet, base+"/", nil)
	spaReq.AddCookie(sessCookie)
	spaRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK {
		t.Fatalf("GET SPA = %d", spaRec.Code)
	}
	spaHTML := spaRec.Body.String()
	assertStrictCSPAndNoInlineViolations(t, spaRec.Header(), spaHTML)
	for _, marker := range []string{
		`id="cu-speed-mbps"`,
		`id="cu-reset-cycle"`,
		`data-cu-speed="50"`,
		`id="eu-speed-mbps"`,
		`id="eu-reset-cycle"`,
		`id="eu-next-reset-hint"`,
		`data-eu-speed="50"`,
		`id="plan-speed-mbps"`,
		`id="plan-reset-cycle"`,
		`data-plan-speed="50"`,
		`.cap-pill`,
		`.cycle-pill`,
		`.speed-stack`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("authenticated SPA missing v2.11.0 Part 3 marker %s", marker)
		}
	}

	// 2. Create Plan with max_speed_mbps & quota_reset_cycle via WebAdmin bridge.
	createPlanRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/plans",
		`{"name":"Pro 50M Monthly","quota_bytes":53687091200,"quota_reset_cycle":"monthly","expiry_days":30,"start_after_first_use":true,"max_devices":3,"max_speed_mbps":50,"protocols":["vless_tcp","vless_ws"]}`,
		sessCookie, csrfToken)
	if createPlanRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/plans = %d %s", createPlanRec.Code, createPlanRec.Body.String())
	}
	var planOut adminapi.PlanResponse
	if err := json.Unmarshal(createPlanRec.Body.Bytes(), &planOut); err != nil {
		t.Fatalf("decode create plan: %v", err)
	}
	if planOut.ID <= 0 || planOut.MaxSpeedMbps != 50 || planOut.QuotaResetCycle != store.QuotaResetMonthly {
		t.Fatalf("unexpected created plan: %+v", planOut)
	}

	// 3. Patch Plan with updated max_speed_mbps & quota_reset_cycle via bridge.
	patchPlanRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, fmt.Sprintf("%s/api/v1/plans/%d", base, planOut.ID),
		`{"max_speed_mbps":25,"quota_reset_cycle":"weekly"}`,
		sessCookie, csrfToken)
	if patchPlanRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/plans/%d = %d %s", planOut.ID, patchPlanRec.Code, patchPlanRec.Body.String())
	}
	var patchedPlan adminapi.PlanResponse
	if err := json.Unmarshal(patchPlanRec.Body.Bytes(), &patchedPlan); err != nil {
		t.Fatalf("decode patch plan: %v", err)
	}
	if patchedPlan.MaxSpeedMbps != 25 || patchedPlan.QuotaResetCycle != store.QuotaResetWeekly {
		t.Fatalf("unexpected patched plan: %+v", patchedPlan)
	}

	// 4. Create active User with max_speed_mbps & quota_reset_cycle via bridge.
	beforeCreate := time.Now().UTC()
	createUserRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users",
		`{"username":"speedy01","protocols":["vless_tcp","vless_ws"],"max_devices":2,"max_speed_mbps":25,"quota_bytes":53687091200,"quota_reset_cycle":"weekly","start_after_first_use":false}`,
		sessCookie, csrfToken)
	if createUserRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users = %d %s", createUserRec.Code, createUserRec.Body.String())
	}
	var userOut adminapi.UserResponse
	if err := json.Unmarshal(createUserRec.Body.Bytes(), &userOut); err != nil {
		t.Fatalf("decode create user: %v", err)
	}
	if userOut.MaxSpeedMbps != 25 || userOut.QuotaResetCycle != store.QuotaResetWeekly {
		t.Fatalf("unexpected created user speed/cycle: %+v", userOut)
	}
	if userOut.NextQuotaResetAt == nil {
		t.Fatalf("expected non-nil next_quota_reset_at for active weekly user")
	}
	wantWeeklyMin := beforeCreate.Add(6*24*time.Hour + 23*time.Hour)
	if userOut.NextQuotaResetAt.Before(wantWeeklyMin) {
		t.Fatalf("next_quota_reset_at = %v, expected ~7d after %v", userOut.NextQuotaResetAt, beforeCreate)
	}

	// 5. Create first-use User: next_quota_reset_at stays nil until first connection.
	firstUseRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users",
		`{"username":"firstuse01","protocols":["vless_tcp"],"max_devices":1,"max_speed_mbps":10,"quota_bytes":10737418240,"quota_reset_cycle":"monthly","start_after_first_use":true,"expiry_days":30}`,
		sessCookie, csrfToken)
	if firstUseRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users (first-use) = %d %s", firstUseRec.Code, firstUseRec.Body.String())
	}
	var firstUseOut adminapi.UserResponse
	if err := json.Unmarshal(firstUseRec.Body.Bytes(), &firstUseOut); err != nil {
		t.Fatalf("decode first-use user: %v", err)
	}
	if firstUseOut.MaxSpeedMbps != 10 || firstUseOut.QuotaResetCycle != store.QuotaResetMonthly || firstUseOut.NextQuotaResetAt != nil {
		t.Fatalf("unexpected first-use user: max_speed=%d cycle=%q next=%v",
			firstUseOut.MaxSpeedMbps, firstUseOut.QuotaResetCycle, firstUseOut.NextQuotaResetAt)
	}

	// 6. Update User via PATCH through bridge: switch to 100 Mbps + monthly, then clear to 0 + none.
	patchUserRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/users/speedy01",
		`{"max_speed_mbps":100,"quota_reset_cycle":"monthly"}`,
		sessCookie, csrfToken)
	if patchUserRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/users/speedy01 = %d %s", patchUserRec.Code, patchUserRec.Body.String())
	}
	var patchedUser adminapi.UserResponse
	if err := json.Unmarshal(patchUserRec.Body.Bytes(), &patchedUser); err != nil {
		t.Fatalf("decode patched user: %v", err)
	}
	if patchedUser.MaxSpeedMbps != 100 || patchedUser.QuotaResetCycle != store.QuotaResetMonthly || patchedUser.NextQuotaResetAt == nil {
		t.Fatalf("unexpected patched user: max_speed=%d cycle=%q next=%v",
			patchedUser.MaxSpeedMbps, patchedUser.QuotaResetCycle, patchedUser.NextQuotaResetAt)
	}
	wantMonthlyMin := beforeCreate.Add(29*24*time.Hour + 23*time.Hour)
	if patchedUser.NextQuotaResetAt.Before(wantMonthlyMin) {
		t.Fatalf("monthly next_quota_reset_at = %v, expected ~30d after %v", patchedUser.NextQuotaResetAt, beforeCreate)
	}

	clearUserRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/users/speedy01",
		`{"max_speed_mbps":0,"quota_reset_cycle":"none"}`,
		sessCookie, csrfToken)
	if clearUserRec.Code != http.StatusOK {
		t.Fatalf("PATCH clear /api/v1/users/speedy01 = %d %s", clearUserRec.Code, clearUserRec.Body.String())
	}
	var clearedUser adminapi.UserResponse
	if err := json.Unmarshal(clearUserRec.Body.Bytes(), &clearedUser); err != nil {
		t.Fatalf("decode cleared user: %v", err)
	}
	if clearedUser.MaxSpeedMbps != 0 || clearedUser.QuotaResetCycle != store.QuotaResetNone || clearedUser.NextQuotaResetAt != nil {
		t.Fatalf("unexpected cleared user: max_speed=%d cycle=%q next=%v",
			clearedUser.MaxSpeedMbps, clearedUser.QuotaResetCycle, clearedUser.NextQuotaResetAt)
	}

	// 7. Invalid values rejected with 400 Bad Request through the bridge.
	badSpeedRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/users/speedy01",
		`{"max_speed_mbps":10001}`, sessCookie, csrfToken)
	if badSpeedRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid max_speed_mbps status = %d, want 400", badSpeedRec.Code)
	}
	badCycleRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/users/speedy01",
		`{"quota_reset_cycle":"daily"}`, sessCookie, csrfToken)
	if badCycleRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid quota_reset_cycle status = %d, want 400", badCycleRec.Code)
	}
}
