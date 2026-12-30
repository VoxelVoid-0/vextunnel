package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestUserSpeedCapAndQuotaResetAPIValidationAndRoundTrip(t *testing.T) {
	t.Parallel()
	srv, _, _, _, tok := newBackupTestServer(t, "", nil)

	// 1. Validation rejections on POST /v1/users.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"negative speed", `{"username":"bad1","password":"pw","max_speed_mbps":-1}`},
		{"excessive speed", `{"username":"bad2","password":"pw","max_speed_mbps":10001}`},
		{"invalid reset cycle", `{"username":"bad3","password":"pw","quota_reset_cycle":"daily"}`},
	} {
		rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users", []byte(tc.body), tok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /v1/users (%s) = %d, want 400 (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. Default create omits next_quota_reset_at and sets max_speed_mbps=0, quota_reset_cycle="none".
	rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"plain_u","password":"pw","max_devices":1}`), tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users plain = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"next_quota_reset_at"`) {
		t.Fatalf("plain user JSON should omit next_quota_reset_at: %s", rec.Body.String())
	}
	var plainResp UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &plainResp); err != nil {
		t.Fatalf("decode plain user: %v", err)
	}
	if plainResp.MaxSpeedMbps != 0 || plainResp.QuotaResetCycle != store.QuotaResetNone || plainResp.NextQuotaResetAt != nil {
		t.Fatalf("unexpected plain user defaults: %+v", plainResp)
	}

	// 3. Configured create sets speed cap, monthly cycle, and non-nil next_quota_reset_at.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"capped_u","password":"pw","max_devices":2,"quota_bytes":1073741824,"max_speed_mbps":25,"quota_reset_cycle":"monthly"}`),
		tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users capped = %d %s", rec.Code, rec.Body.String())
	}
	var cappedResp UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cappedResp); err != nil {
		t.Fatalf("decode capped user: %v", err)
	}
	if cappedResp.MaxSpeedMbps != 25 || cappedResp.QuotaResetCycle != store.QuotaResetMonthly || cappedResp.NextQuotaResetAt == nil {
		t.Fatalf("unexpected capped user: %+v", cappedResp)
	}
	origNextReset := *cappedResp.NextQuotaResetAt

	// 4. PATCH validation rejections.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"negative speed", `{"max_speed_mbps":-1}`},
		{"excessive speed", `{"max_speed_mbps":10001}`},
		{"invalid reset cycle", `{"quota_reset_cycle":"daily"}`},
	} {
		rec := doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/capped_u", []byte(tc.body), tok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH /v1/users/capped_u (%s) = %d, want 400 (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 5. Unrelated PATCH (note only) preserves speed cap, reset cycle, and next_quota_reset_at.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/capped_u", []byte(`{"note":"keep-cadence"}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH note = %d %s", rec.Code, rec.Body.String())
	}
	var afterNote UserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &afterNote)
	if afterNote.MaxSpeedMbps != 25 || afterNote.QuotaResetCycle != store.QuotaResetMonthly ||
		afterNote.NextQuotaResetAt == nil || !afterNote.NextQuotaResetAt.Equal(origNextReset) {
		t.Fatalf("unrelated PATCH altered speed/reset state: %+v (want next=%v)", afterNote, origNextReset)
	}

	// 6. PATCH speed -> 0 and cycle -> none clears next_quota_reset_at.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/capped_u",
		[]byte(`{"max_speed_mbps":0,"quota_reset_cycle":"none"}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH clear speed/cycle = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"next_quota_reset_at"`) {
		t.Fatalf("cleared cycle should omit next_quota_reset_at: %s", rec.Body.String())
	}
	var cleared UserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cleared)
	if cleared.MaxSpeedMbps != 0 || cleared.QuotaResetCycle != store.QuotaResetNone || cleared.NextQuotaResetAt != nil {
		t.Fatalf("unexpected cleared state: %+v", cleared)
	}

	// 7. Start-after-first-use user with weekly reset stays disarmed until first connect.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/users",
		[]byte(`{"username":"flex_u","password":"pw","max_devices":1,"start_after_first_use":true,"expiry_days":14,"quota_reset_cycle":"weekly"}`),
		tok, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users flex = %d %s", rec.Code, rec.Body.String())
	}
	var flexResp UserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &flexResp)
	if flexResp.QuotaResetCycle != store.QuotaResetWeekly || flexResp.NextQuotaResetAt != nil {
		t.Fatalf("first-use user should have disarmed next_quota_reset_at: %+v", flexResp)
	}
}

func TestPatchUserSpeedLimitAppliesLiveWithoutKickingActiveSession(t *testing.T) {
	t.Parallel()
	srv, st, acct, _, tok := newBackupTestServer(t, "", nil)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{
		Username:     "live_speed_u",
		PasswordHash: "pbkdf2$dummy",
		MaxDevices:   2,
		MaxSpeedMbps: 0,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	clientSide, serverSide := net.Pipe()
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
	})
	drainDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, clientSide)
		close(drainDone)
	}()

	var closedCount atomic.Int32
	sess, err := acct.RegisterSession(u, netip.MustParseAddr("198.51.100.42"), func() {}, func() {
		closedCount.Add(1)
		_ = serverSide.Close()
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	counted := accounting.NewCountingConn(serverSide)
	counted.Attach(sess)

	// 1. Live PATCH to 2 Mbps (250 KB/s) must NOT kick active session and must pace writes.
	rec := doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/live_speed_u",
		[]byte(`{"max_speed_mbps":2}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH max_speed_mbps=2 -> %d %s", rec.Code, rec.Body.String())
	}
	if closedCount.Load() != 0 {
		t.Fatalf("expected active session to remain connected, closedCount=%d", closedCount.Load())
	}
	if m := acct.UserLiveMetrics("live_speed_u"); m.ActiveSessions != 1 {
		t.Fatalf("ActiveSessions = %d, want 1", m.ActiveSessions)
	}

	payload := bytes.Repeat([]byte("a"), 96*1024) // 96 KiB @ 250 KB/s (~393ms minus 50ms burst => ~340ms)
	start := time.Now()
	n, err := counted.Write(payload)
	elapsedCapped := time.Since(start)
	if err != nil || n != len(payload) {
		t.Fatalf("capped Write = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if elapsedCapped < 180*time.Millisecond {
		t.Fatalf("expected live 2 Mbps speed cap to pace 96 KiB write, elapsed=%v", elapsedCapped)
	}

	// 2. Live PATCH back to 0 (unlimited) must NOT kick session and immediately removes pacing.
	rec = doAuthedReq(t, srv.Handler(), http.MethodPatch, "/v1/users/live_speed_u",
		[]byte(`{"max_speed_mbps":0}`), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH max_speed_mbps=0 -> %d %s", rec.Code, rec.Body.String())
	}
	if closedCount.Load() != 0 {
		t.Fatalf("expected active session to remain connected after uncap, closedCount=%d", closedCount.Load())
	}
	start = time.Now()
	n, err = counted.Write(payload)
	elapsedUncapped := time.Since(start)
	if err != nil || n != len(payload) {
		t.Fatalf("uncapped Write = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if elapsedUncapped >= 150*time.Millisecond {
		t.Fatalf("expected uncapped Write to run without pacing, elapsed=%v", elapsedUncapped)
	}

	_ = clientSide.Close()
	_ = serverSide.Close()
	<-drainDone
}

func TestPlansSpeedResetValidationAndTypedClientCRUD(t *testing.T) {
	t.Parallel()
	srv, _, _, _, tok := newBackupTestServer(t, "", nil)

	// 1. Validation rejections on POST /v1/plans.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"negative speed", `{"name":"P1","max_devices":1,"protocols":["ssh"],"max_speed_mbps":-1}`},
		{"excessive speed", `{"name":"P2","max_devices":1,"protocols":["ssh"],"max_speed_mbps":10001}`},
		{"invalid cycle", `{"name":"P3","max_devices":1,"protocols":["ssh"],"quota_reset_cycle":"daily"}`},
	} {
		rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/plans", []byte(tc.body), tok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /v1/plans (%s) = %d, want 400 (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. Typed *Client Plan CRUD round-trip over httptest.Server.
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	cli, err := NewClient(ClientOptions{BaseURL: ts.URL, AuthToken: tok})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	created, err := cli.CreatePlan(ctx, CreatePlanRequest{
		Name:            "Pro 50M Monthly",
		QuotaBytes:      50 << 30,
		QuotaResetCycle: store.QuotaResetMonthly,
		ExpiryDays:      30,
		MaxDevices:      3,
		MaxSpeedMbps:    50,
		Protocols:       []string{store.ProtoSSH, store.ProtoVLESSTCP},
		GroupName:       "pro",
		Note:            "speed+reset",
	})
	if err != nil {
		t.Fatalf("Client.CreatePlan: %v", err)
	}
	if created.MaxSpeedMbps != 50 || created.QuotaResetCycle != store.QuotaResetMonthly {
		t.Fatalf("unexpected created plan: %+v", created)
	}

	// Validation rejections on PATCH /v1/plans/{id} and PUT /v1/plans/{id}.
	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodPatch, `{"max_speed_mbps":-1}`},
		{http.MethodPatch, `{"max_speed_mbps":10001}`},
		{http.MethodPatch, `{"quota_reset_cycle":"daily"}`},
		{http.MethodPut, `{"name":"BadPut","max_devices":1,"protocols":["ssh"],"max_speed_mbps":10001}`},
		{http.MethodPut, `{"name":"BadPut2","max_devices":1,"protocols":["ssh"],"quota_reset_cycle":"daily"}`},
	} {
		rec := doAuthedReq(t, srv.Handler(), tc.method, fmt.Sprintf("/v1/plans/%d", created.ID), []byte(tc.body), tok, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s /v1/plans/%d (%s) = %d, want 400 (%s)", tc.method, created.ID, tc.body, rec.Code, rec.Body.String())
		}
	}

	list, err := cli.ListPlans(ctx)
	if err != nil {
		t.Fatalf("Client.ListPlans: %v", err)
	}
	if len(list) != 1 || list[0].ID != created.ID || list[0].MaxSpeedMbps != 50 || list[0].QuotaResetCycle != store.QuotaResetMonthly {
		t.Fatalf("unexpected ListPlans: %+v", list)
	}

	newSpeed := 100
	newCycle := store.QuotaResetWeekly
	patched, err := cli.PatchPlan(ctx, created.ID, PatchPlanRequest{
		MaxSpeedMbps:    &newSpeed,
		QuotaResetCycle: &newCycle,
	})
	if err != nil {
		t.Fatalf("Client.PatchPlan: %v", err)
	}
	if patched.MaxSpeedMbps != 100 || patched.QuotaResetCycle != store.QuotaResetWeekly || patched.Name != "Pro 50M Monthly" {
		t.Fatalf("unexpected PatchPlan: %+v", patched)
	}

	replaced, err := cli.ReplacePlan(ctx, created.ID, CreatePlanRequest{
		Name:            "Base Unlimited",
		QuotaBytes:      10 << 30,
		QuotaResetCycle: store.QuotaResetNone,
		ExpiryDays:      7,
		MaxDevices:      1,
		MaxSpeedMbps:    0,
		Protocols:       []string{store.ProtoSSH},
	})
	if err != nil {
		t.Fatalf("Client.ReplacePlan: %v", err)
	}
	if replaced.Name != "Base Unlimited" || replaced.MaxSpeedMbps != 0 || replaced.QuotaResetCycle != store.QuotaResetNone {
		t.Fatalf("unexpected ReplacePlan: %+v", replaced)
	}

	if err := cli.DeletePlan(ctx, created.ID); err != nil {
		t.Fatalf("Client.DeletePlan: %v", err)
	}
	listAfter, err := cli.ListPlans(ctx)
	if err != nil {
		t.Fatalf("Client.ListPlans after delete: %v", err)
	}
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 plans after delete, got %d", len(listAfter))
	}
}
