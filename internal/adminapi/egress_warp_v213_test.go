package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func TestUserAndPlanEgressModeCRUDValidationAndLiveUpdate(t *testing.T) {
	t.Parallel()
	srv, st, acct, _, tok := newBackupTestServer(t, "", nil)
	ctx := context.Background()

	// 1. User creation: invalid egress_mode returns 400.
	rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"bad_eg","password":"pw","egress_mode":"tor"}`), tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/users invalid egress_mode = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 2. Default user receives egress_mode="inherit".
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"eg_default","password":"pw","max_devices":1}`), tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users default = %d %s", rec.Code, rec.Body.String())
	}
	var defResp UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &defResp); err != nil {
		t.Fatalf("decode default user: %v", err)
	}
	if defResp.EgressMode != store.EgressModeInherit {
		t.Fatalf("default egress_mode = %q, want %q", defResp.EgressMode, store.EgressModeInherit)
	}

	// 3. Create user with explicit egress_mode="warp".
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"eg_warp","password":"pw","max_devices":2,"egress_mode":"warp"}`), tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users warp = %d %s", rec.Code, rec.Body.String())
	}
	var warpResp UserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &warpResp)
	if warpResp.EgressMode != store.EgressModeWARP {
		t.Fatalf("created egress_mode = %q, want warp", warpResp.EgressMode)
	}

	// 4. PATCH invalid egress_mode returns 400.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/eg_warp",
		[]byte(`{"egress_mode":"bogus"}`), tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH /v1/users/eg_warp invalid egress_mode = %d, want 400", rec.Code)
	}

	// 5. Register live session for eg_warp, then PATCH egress_mode -> ai_streaming -> direct.
	// Active session must NOT be kicked and must immediately see live egress mode in RAM.
	dbUser, err := st.GetUser(ctx, "eg_warp")
	if err != nil {
		t.Fatalf("GetUser eg_warp: %v", err)
	}
	var kicked atomic.Int32
	sess, err := acct.RegisterSession(dbUser, netip.MustParseAddr("198.51.100.77"), func() {}, func() {
		kicked.Add(1)
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	if sess.EgressMode() != store.EgressModeWARP {
		t.Fatalf("initial sess.EgressMode() = %q, want warp", sess.EgressMode())
	}

	for _, nextMode := range []string{store.EgressModeAIStreaming, store.EgressModeDirect, store.EgressModeInherit} {
		rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/eg_warp",
			[]byte(fmt.Sprintf(`{"egress_mode":%q}`, nextMode)), tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("PATCH egress_mode=%s -> %d %s", nextMode, rec.Code, rec.Body.String())
		}
		var upd UserResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &upd)
		if upd.EgressMode != nextMode {
			t.Fatalf("PATCH response egress_mode = %q, want %q", upd.EgressMode, nextMode)
		}
		if kicked.Load() != 0 {
			t.Fatalf("PATCH egress_mode=%s unexpectedly kicked active session", nextMode)
		}
		if got := sess.EgressMode(); got != nextMode {
			t.Fatalf("live sess.EgressMode() = %q, want %q", got, nextMode)
		}
	}

	// 6. Plan egress_mode CRUD (POST, PUT, PATCH, GET) + 400 validation.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/plans",
		[]byte(`{"name":"BadEgress","max_devices":1,"protocols":["ssh"],"egress_mode":"invalid"}`), tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/plans invalid egress_mode = %d, want 400", rec.Code)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli, err := NewClient(ClientOptions{BaseURL: ts.URL, AuthToken: tok})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	plan, err := cli.CreatePlan(ctx, CreatePlanRequest{
		Name:       "AI Unlock Plan",
		MaxDevices: 2,
		Protocols:  []string{store.ProtoSSH, store.ProtoVLESSTCP},
		EgressMode: store.EgressModeAIStreaming,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if plan.EgressMode != store.EgressModeAIStreaming {
		t.Fatalf("plan.EgressMode = %q, want ai_streaming", plan.EgressMode)
	}

	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodPatch, `{"egress_mode":"bad"}`},
		{http.MethodPut, `{"name":"AI Unlock Plan","max_devices":2,"protocols":["ssh"],"egress_mode":"bad"}`},
	} {
		rec = doAuthedReq(t, srv.Handler(), tc.method, fmt.Sprintf("/v1/plans/%d", plan.ID), []byte(tc.body), tok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s /v1/plans/%d invalid egress_mode = %d, want 400", tc.method, plan.ID, rec.Code)
		}
	}

	warpMode := store.EgressModeWARP
	patchedPlan, err := cli.PatchPlan(ctx, plan.ID, PatchPlanRequest{EgressMode: &warpMode})
	if err != nil {
		t.Fatalf("PatchPlan: %v", err)
	}
	if patchedPlan.EgressMode != store.EgressModeWARP {
		t.Fatalf("patched plan.EgressMode = %q, want warp", patchedPlan.EgressMode)
	}

	replacedPlan, err := cli.ReplacePlan(ctx, plan.ID, CreatePlanRequest{
		Name:       "Gaming Direct Plan",
		MaxDevices: 1,
		Protocols:  []string{store.ProtoSSH},
		EgressMode: store.EgressModeDirect,
	})
	if err != nil {
		t.Fatalf("ReplacePlan: %v", err)
	}
	if replacedPlan.EgressMode != store.EgressModeDirect {
		t.Fatalf("replaced plan.EgressMode = %q, want direct", replacedPlan.EgressMode)
	}
}

func TestWARPDomainsPreservationUserImpactAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, cli, st, _, mockCF := newWARPTestServer(t)
	now := srv.now().UTC()

	// Seed 6 active warp users (preview must cap at 5 alphabetical), 1 locked warp user,
	// 1 expired warp user, 1 exhausted warp user, and 1 ai_streaming user.
	seedUser := func(name, egress string, locked bool, exp time.Time, quota, used int64) {
		t.Helper()
		if _, err := st.CreateUser(ctx, store.User{
			Username:     name,
			PasswordHash: "pbkdf2$dummy",
			MaxDevices:   1,
			EgressMode:   egress,
			Locked:       locked,
			ExpiresAt:    exp,
			QuotaBytes:   quota,
			UsedBytes:    used,
		}); err != nil {
			t.Fatalf("CreateUser %s: %v", name, err)
		}
	}
	for _, name := range []string{"u_f", "u_b", "u_d", "u_a", "u_e", "u_c"} {
		seedUser(name, store.EgressModeWARP, false, now.Add(24*time.Hour), 0, 0)
	}
	seedUser("u_locked", store.EgressModeWARP, true, time.Time{}, 0, 0)
	seedUser("u_expired", store.EgressModeWARP, false, now.Add(-time.Hour), 0, 0)
	seedUser("u_exhausted", store.EgressModeWARP, false, time.Time{}, 100, 100)
	seedUser("u_ai", store.EgressModeAIStreaming, false, time.Time{}, 0, 0)

	// 1. Register WARP account, then patch custom_domains + exclude_domains + routing_mode="custom".
	if _, err := cli.WARPRegister(ctx, nil); err != nil {
		t.Fatalf("WARPRegister: %v", err)
	}
	modeCustom := string(warp.RoutingModeCustom)
	customIn := []string{"OpenAI.com.", "claude.ai", "openai.com"}
	excludeIn := []string{"Drive.Google.com", "mail.google.com"}
	stPatched, err := cli.WARPUpdateConfig(ctx, WARPConfigPatchRequest{
		RoutingMode:    &modeCustom,
		CustomDomains:  &customIn,
		ExcludeDomains: &excludeIn,
	})
	if err != nil {
		t.Fatalf("WARPUpdateConfig domains: %v", err)
	}
	if stPatched.RoutingMode != warp.RoutingModeCustom {
		t.Fatalf("routing_mode = %q, want custom", stPatched.RoutingMode)
	}
	if !slices.Equal(stPatched.CustomDomains, []string{"openai.com", "claude.ai"}) {
		t.Fatalf("custom_domains = %v, want [openai.com claude.ai]", stPatched.CustomDomains)
	}
	if !slices.Equal(stPatched.ExcludeDomains, []string{"drive.google.com", "mail.google.com"}) {
		t.Fatalf("exclude_domains = %v, want [drive.google.com mail.google.com]", stPatched.ExcludeDomains)
	}
	wantPreview := []string{"u_a", "u_b", "u_c", "u_d", "u_e"}
	if stPatched.WARPUsersCount != 6 || !slices.Equal(stPatched.WARPUsersPreview, wantPreview) {
		t.Fatalf("warp users impact = (%d, %v), want (6, %v)", stPatched.WARPUsersCount, stPatched.WARPUsersPreview, wantPreview)
	}

	// 2. Invalid domain entries return 400 naming the exact offending token.
	for _, tc := range []struct {
		field string
		token string
	}{
		{"custom_domains", "https://openai.com"},
		{"custom_domains", "*.netflix.com"},
		{"exclude_domains", "192.168.1.1"},
		{"exclude_domains", "com"},
		{"custom_domains", "printer.local"},
	} {
		body := fmt.Sprintf(`{%q:["valid.example.com",%q]}`, tc.field, tc.token)
		req := httptest.NewRequest(http.MethodPatch, "/v1/warp/config", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH %s=%q status = %d, want 400 (body=%s)", tc.field, tc.token, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.token) {
			t.Fatalf("400 error body %q missing exact offending domain %q", rec.Body.String(), tc.token)
		}
	}

	// 3. Re-register and manual import both preserve stored custom_domains & exclude_domains.
	stReReg, err := cli.WARPRegister(ctx, nil)
	if err != nil {
		t.Fatalf("second WARPRegister: %v", err)
	}
	if !slices.Equal(stReReg.CustomDomains, []string{"openai.com", "claude.ai"}) ||
		!slices.Equal(stReReg.ExcludeDomains, []string{"drive.google.com", "mail.google.com"}) {
		t.Fatalf("WARPRegister lost domain lists: custom=%v exclude=%v", stReReg.CustomDomains, stReReg.ExcludeDomains)
	}

	manPriv, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	enFalse := false
	stMan, err := cli.WARPManualImport(ctx, warp.ManualImportRequest{
		PrivateKey: manPriv,
		Endpoint:   warp.DefaultEndpointFallbackIP + ":2408",
		Enable:     &enFalse,
	})
	if err != nil {
		t.Fatalf("WARPManualImport: %v", err)
	}
	if !slices.Equal(stMan.CustomDomains, []string{"openai.com", "claude.ai"}) ||
		!slices.Equal(stMan.ExcludeDomains, []string{"drive.google.com", "mail.google.com"}) {
		t.Fatalf("WARPManualImport lost domain lists: custom=%v exclude=%v", stMan.CustomDomains, stMan.ExcludeDomains)
	}

	// 4. Verify GET /v1/warp/status raw JSON leaks zero secrets and carries user counts.
	req := httptest.NewRequest(http.MethodGet, "/v1/warp/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	rawStatus := rec.Body.String()
	mockCF.mu.Lock()
	secrets := []string{mockCF.lastPrivKey, mockCF.lastToken, manPriv}
	mockCF.mu.Unlock()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(rawStatus, sec) {
			t.Fatalf("secret %q leaked in GET /v1/warp/status", sec)
		}
	}
	if !strings.Contains(rawStatus, `"warp_users_count":6`) {
		t.Fatalf("GET /v1/warp/status missing warp_users_count=6: %s", rawStatus)
	}

	// 5. DELETE /v1/warp/account returns warp_users_affected=6 and records audit detail.
	delResp, err := cli.WARPDeleteAccount(ctx)
	if err != nil {
		t.Fatalf("WARPDeleteAccount: %v", err)
	}
	if delResp.WARPUsersAffected != 6 || len(delResp.WARPInboundsAffected) != 1 {
		t.Fatalf("unexpected delete impact: inbounds=%v users=%d", delResp.WARPInboundsAffected, delResp.WARPUsersAffected)
	}
	audits, err := st.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundDeleteAudit := false
	for _, a := range audits {
		if a.Event == "admin_warp_delete" && strings.Contains(a.Detail, "affected_inbounds=1 affected_users=6") {
			foundDeleteAudit = true
			break
		}
	}
	if !foundDeleteAudit {
		t.Fatalf("missing affected_inbounds=1 affected_users=6 in admin_warp_delete audit: %+v", audits)
	}
}
