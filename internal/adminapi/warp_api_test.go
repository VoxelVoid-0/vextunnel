package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type mockWARPCF struct {
	mu          sync.Mutex
	regCount    atomic.Int32
	rotateWarn  string
	lastLicense string
	lastPrivKey string
	lastToken   string
}

func (m *mockWARPCF) Register(_ context.Context) (warp.Config, error) {
	n := m.regCount.Add(1)
	priv, pub, err := warp.GenerateKeypair()
	if err != nil {
		return warp.Config{}, err
	}
	tok := fmt.Sprintf("cf-secret-access-token-%d-99887766", n)
	m.mu.Lock()
	m.lastPrivKey = priv
	m.lastToken = tok
	m.mu.Unlock()
	return warp.Config{
		RoutingMode:   warp.RoutingModeInbounds,
		Source:        warp.SourceManaged,
		APIBase:       warp.PrimaryAPIBase,
		DeviceID:      fmt.Sprintf("dev-abcdef123456789%d", n),
		AccessToken:   tok,
		AccountType:   "free",
		WARPPlus:      false,
		PrivateKey:    priv,
		PublicKey:     pub,
		PeerPublicKey: warp.DefaultPeerPublicKey,
		Endpoint:      warp.DefaultEndpointFallbackIP + ":2408",
		IPv4:          warp.DefaultLocalIPv4,
		Reserved:      [3]uint8{159, 163, uint8(70 + n)},
		MTU:           warp.DefaultMTU,
	}, nil
}

func (m *mockWARPCF) ApplyLicense(_ context.Context, cfg warp.Config, licenseKey string) (warp.Config, error) {
	m.mu.Lock()
	m.lastLicense = licenseKey
	m.mu.Unlock()
	cfg.LicenseKey = licenseKey
	cfg.AccountType = "unlimited"
	cfg.WARPPlus = true
	return cfg, nil
}

func (m *mockWARPCF) Rotate(ctx context.Context, current warp.Config) (warp.Config, string, error) {
	fresh, err := m.Register(ctx)
	if err != nil {
		return warp.Config{}, "", err
	}
	fresh.Enabled = current.Enabled
	fresh.RoutingMode = current.RoutingMode
	if current.LicenseKey != "" && m.rotateWarn == "" {
		fresh.LicenseKey = current.LicenseKey
		fresh.AccountType = "unlimited"
		fresh.WARPPlus = true
	}
	return fresh, m.rotateWarn, nil
}

func newWARPTestServer(t *testing.T) (*Server, *Client, *store.Store, *LogBuffer, *mockWARPCF) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "warp-api.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logBuf := NewLogBuffer(100)
	logger := slog.New(logBuf.Handler(nil))
	warpMgr := warp.NewManager(logger, nil)
	t.Cleanup(func() { _ = warpMgr.Close() })

	srv, err := New(Options{
		Store:     st,
		WARP:      warpMgr,
		LogBuffer: logBuf,
		Logger:    logger,
		Listeners: []config.ListenerConfig{
			{ID: "wss-443", Addr: ":443", Mode: config.ModeWSS, Enabled: true, Egress: config.EgressDirect},
			{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
		},
		Now: func() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	mockCF := &mockWARPCF{}
	srv.warpCF = mockCF
	srv.warpTraceFn = func(_ context.Context) warp.DualTraceResult {
		return warp.DualTraceResult{
			TestedAt: "2026-12-31T12:00:00Z",
			Direct:   warp.TraceResult{IP: "203.0.113.10", Country: "US", Colo: "SJC", WARP: "off", LatencyMS: 12},
			WARP:     warp.TraceResult{IP: "104.28.200.5", Country: "US", Colo: "SJC", WARP: "plus", LatencyMS: 28},
			IPChanged: true,
		}
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	cli, err := NewClient(ClientOptions{BaseURL: ts.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return srv, cli, st, logBuf, mockCF
}

func TestWARPEndpointsFullLifecycleAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, cli, st, logBuf, mockCF := newWARPTestServer(t)

	// 1. Initial status is not_configured and lists warp_inbounds.
	st0, err := cli.WARPStatus(ctx)
	if err != nil {
		t.Fatalf("WARPStatus initial: %v", err)
	}
	if st0.State != warp.StateNotConfigured || st0.Configured || len(st0.WARPInbounds) != 1 || st0.WARPInbounds[0] != "ws-warp" {
		t.Fatalf("unexpected initial status: %+v", st0)
	}

	// 2. Enabling without credentials is rejected with 400.
	enTrue := true
	if _, err := cli.WARPUpdateConfig(ctx, WARPConfigPatchRequest{Enabled: &enTrue}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 enabling without credentials, got %v", err)
	}
	// Rotate when unconfigured is rejected with 400.
	if _, err := cli.WARPRotate(ctx); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 rotating unconfigured account, got %v", err)
	}

	// 3. Register (default enable=true) brings up tunnel & persists to SQLite.
	st1, err := cli.WARPRegister(ctx, nil)
	if err != nil {
		t.Fatalf("WARPRegister: %v", err)
	}
	if st1.State != warp.StateActive || !st1.Enabled || !st1.Configured || !st1.PrivateKeySet || !st1.AccessTokenSet || st1.DeviceIDMasked == "" {
		t.Fatalf("unexpected registered status: %+v", st1)
	}

	// 4. Apply WARP+ license.
	const rawLicense = "LIC12345-ABCD6789-WXYZ0001"
	st2, err := cli.WARPApplyLicense(ctx, rawLicense)
	if err != nil {
		t.Fatalf("WARPApplyLicense: %v", err)
	}
	if !st2.WARPPlus || !st2.LicenseKeySet || st2.LicenseKeyMasked != warp.MaskLicenseKey(rawLicense) {
		t.Fatalf("unexpected licensed status: %+v", st2)
	}

	// 5. Rotate with warning surfaced cleanly.
	mockCF.rotateWarn = "license device limit reached"
	rotResp, err := cli.WARPRotate(ctx)
	if err != nil {
		t.Fatalf("WARPRotate: %v", err)
	}
	if rotResp.Warning != "license device limit reached" || rotResp.State != warp.StateActive {
		t.Fatalf("unexpected rotate response: %+v", rotResp)
	}

	// 6. Verify GET /v1/warp/status raw JSON leaks ZERO secrets.
	req := httptest.NewRequest(http.MethodGet, "/v1/warp/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/warp/status = %d", rec.Code)
	}
	rawStatus := rec.Body.String()
	mockCF.mu.Lock()
	secrets := []string{mockCF.lastPrivKey, mockCF.lastToken, rawLicense}
	mockCF.mu.Unlock()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(rawStatus, sec) {
			t.Fatalf("raw secret %q leaked in GET /v1/warp/status: %s", sec, rawStatus)
		}
	}

	// 7. PATCH config updates routing_mode and disables tunnel (0 MiB).
	enFalse := false
	modeAI := string(warp.RoutingModeAIStreaming)
	st3, err := cli.WARPUpdateConfig(ctx, WARPConfigPatchRequest{Enabled: &enFalse, RoutingMode: &modeAI})
	if err != nil {
		t.Fatalf("WARPUpdateConfig: %v", err)
	}
	if st3.State != warp.StateDisabled || st3.Enabled || st3.RoutingMode != warp.RoutingModeAIStreaming {
		t.Fatalf("unexpected patched status: %+v", st3)
	}

	// 8. POST /v1/warp/test executes dual probe and caches last_test.
	probe, err := cli.WARPTest(ctx)
	if err != nil {
		t.Fatalf("WARPTest: %v", err)
	}
	if !probe.IPChanged || probe.WARP.WARP != "plus" || probe.Direct.IP != "203.0.113.10" {
		t.Fatalf("unexpected probe result: %+v", probe)
	}
	stAfterTest, err := cli.WARPStatus(ctx)
	if err != nil || stAfterTest.LastTest == nil || !stAfterTest.LastTest.IPChanged {
		t.Fatalf("expected cached last_test in status, got %+v err=%v", stAfterTest, err)
	}

	// 9. POST /v1/warp/manual imports manual WireGuard creds offline & rejects license on manual.
	manPriv, manPub, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	stMan, err := cli.WARPManualImport(ctx, warp.ManualImportRequest{
		PrivateKey:  manPriv,
		IPv4:        "172.16.0.9",
		ReservedRaw: "10,20,30",
		Endpoint:    warp.DefaultEndpointFallbackIP + ":2408",
		Enable:      &enTrue,
	})
	if err != nil {
		t.Fatalf("WARPManualImport: %v", err)
	}
	if stMan.Source != warp.SourceManual || stMan.PublicKey != manPub || stMan.Reserved != [3]uint8{10, 20, 30} || stMan.State != warp.StateActive {
		t.Fatalf("unexpected manual status: %+v", stMan)
	}
	if _, err := cli.WARPApplyLicense(ctx, rawLicense); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 applying license to manual account, got %v", err)
	}

	// 10. DELETE /v1/warp/account tears down singleton & reports warp_inbounds_affected.
	delResp, err := cli.WARPDeleteAccount(ctx)
	if err != nil {
		t.Fatalf("WARPDeleteAccount: %v", err)
	}
	if !delResp.Deleted || delResp.Status.State != warp.StateNotConfigured || len(delResp.WARPInboundsAffected) != 1 || delResp.WARPInboundsAffected[0] != "ws-warp" {
		t.Fatalf("unexpected delete response: %+v", delResp)
	}

	// 11. Audit logs contain all admin_warp_* events with zero raw secrets.
	audits, err := st.ListAuditLogs(ctx, "", 50)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	seenEvents := map[string]bool{}
	for _, a := range audits {
		seenEvents[a.Event] = true
		for _, sec := range append(secrets, manPriv) {
			if sec != "" && strings.Contains(a.Detail, sec) {
				t.Fatalf("raw secret %q leaked in audit log %s: %s", sec, a.Event, a.Detail)
			}
		}
	}
	for _, want := range []string{"admin_warp_register", "admin_warp_license", "admin_warp_rotate", "admin_warp_config", "admin_warp_manual", "admin_warp_delete"} {
		if !seenEvents[want] {
			t.Errorf("missing audit event %q in %v", want, seenEvents)
		}
	}

	// Also verify in-memory log buffer leaked zero raw secrets.
	rawLogs, _ := json.Marshal(logBuf.Recent(200))
	for _, sec := range append(secrets, manPriv) {
		if sec != "" && strings.Contains(string(rawLogs), sec) {
			t.Fatalf("raw secret %q leaked in log buffer", sec)
		}
	}
}

func TestWARPValidationRejectionsAndConcurrencySafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, cli, _, _, _ := newWARPTestServer(t)

	badReqs := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"empty license", http.MethodPost, "/v1/warp/license", `{"license_key":"   "}`},
		{"bad manual key", http.MethodPost, "/v1/warp/manual", `{"private_key":"not-valid-base64"}`},
		{"bad reserved len", http.MethodPost, "/v1/warp/manual", `{"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","reserved":[1,2]}`},
		{"empty config patch", http.MethodPatch, "/v1/warp/config", `{}`},
		{"bad routing mode", http.MethodPatch, "/v1/warp/config", `{"routing_mode":"bogus"}`},
		{"unknown field", http.MethodPatch, "/v1/warp/config", `{"unknown_field":true}`},
	}
	for _, tc := range badReqs {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			body, _ := io.ReadAll(rec.Result().Body)
			t.Errorf("%s: status = %d, want 400 (body=%s)", tc.name, rec.Code, string(body))
		}
	}

	// Seed a valid disabled manual account, then hammer concurrent config/status/rotate calls under -race.
	priv, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	enFalse := false
	if _, err := cli.WARPManualImport(ctx, warp.ManualImportRequest{
		PrivateKey: priv,
		Endpoint:   warp.DefaultEndpointFallbackIP + ":2408",
		Enable:     &enFalse,
	}); err != nil {
		t.Fatalf("seed manual: %v", err)
	}

	var wg sync.WaitGroup
	modes := []string{string(warp.RoutingModeInbounds), string(warp.RoutingModeAll), string(warp.RoutingModeAIStreaming)}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m := modes[idx%len(modes)]
			_, _ = cli.WARPUpdateConfig(ctx, WARPConfigPatchRequest{RoutingMode: &m})
			_, _ = cli.WARPStatus(ctx)
			_, _ = cli.WARPTest(ctx)
		}(i)
	}
	wg.Wait()
}
