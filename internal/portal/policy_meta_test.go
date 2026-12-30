package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestPortalSpeedCapAndQuotaResetVisibilityAndCSP(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           "VexTunnel",
		PublicHost:      "vpn.example.com",
		PublicPort:      443,
		RateLimitPerMin: 60,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")

	// 1. Unconfigured user (0 Mbps, none) -> tiles hidden, JSON omits optional keys, CSP clean.
	plain, err := st.CreateUser(ctx, store.User{
		Username:     "portal_plain",
		PasswordHash: hash,
		MaxDevices:   2,
		QuotaBytes:   10 << 30,
	})
	if err != nil {
		t.Fatalf("CreateUser plain: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/sub/"+plain.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:42001"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET plain HTML = %d", rec.Code)
	}
	htmlPlain := rec.Body.String()
	if inlineAttrInTag.MatchString(htmlPlain) {
		t.Fatalf("plain HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(htmlPlain))
	}
	if strings.Contains(htmlPlain, ".innerHTML") {
		t.Fatal("portal HTML/JS must never use .innerHTML")
	}
	for _, want := range []string{
		`<div id="speed-cap-tile" class="stat-tile is-hidden">`,
		`<div id="quota-reset-tile" class="stat-tile is-hidden">`,
		`speedTile.classList.toggle('is-hidden', !speedText)`,
		`resetTile.classList.toggle('is-hidden', !resetText)`,
	} {
		if !strings.Contains(htmlPlain, want) {
			t.Fatalf("plain HTML missing %q", want)
		}
	}

	reqJSON := httptest.NewRequest(http.MethodGet, "/sub/"+plain.SubToken+"?format=json", nil)
	reqJSON.RemoteAddr = "127.0.0.1:42002"
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("GET plain JSON = %d", recJSON.Code)
	}
	rawPlainJSON := recJSON.Body.String()
	for _, forbidden := range []string{`"max_speed_mbps"`, `"speed_cap_text"`, `"quota_reset_cycle"`, `"next_quota_reset_at"`, `"quota_reset_text"`} {
		if strings.Contains(rawPlainJSON, forbidden) {
			t.Fatalf("plain JSON should omit %s, got: %s", forbidden, rawPlainJSON)
		}
	}

	// 2. Configured user (50 Mbps + monthly cycle) -> both tiles visible, JSON populated, CSP clean.
	configured, err := st.CreateUser(ctx, store.User{
		Username:        "portal_pro",
		PasswordHash:    hash,
		MaxDevices:      3,
		QuotaBytes:      50 << 30,
		MaxSpeedMbps:    50,
		QuotaResetCycle: store.QuotaResetMonthly,
	})
	if err != nil {
		t.Fatalf("CreateUser configured: %v", err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/sub/"+configured.SubToken, nil)
	req2.RemoteAddr = "127.0.0.1:42003"
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET configured HTML = %d", rec2.Code)
	}
	htmlCfg := rec2.Body.String()
	if inlineAttrInTag.MatchString(htmlCfg) {
		t.Fatalf("configured HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(htmlCfg))
	}
	for _, want := range []string{
		`<div id="speed-cap-tile" class="stat-tile">`,
		`<div id="speed-cap-val" class="stat-value">50 Mbps</div>`,
		`<div id="quota-reset-tile" class="stat-tile">`,
		`Monthly · `,
		` UTC</div>`,
	} {
		if !strings.Contains(htmlCfg, want) {
			t.Fatalf("configured HTML missing %q", want)
		}
	}

	req2JSON := httptest.NewRequest(http.MethodGet, "/sub/"+configured.SubToken+"?format=json", nil)
	req2JSON.RemoteAddr = "127.0.0.1:42004"
	rec2JSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2JSON, req2JSON)
	if rec2JSON.Code != http.StatusOK {
		t.Fatalf("GET configured JSON = %d", rec2JSON.Code)
	}
	var js subJSONResponse
	if err := json.Unmarshal(rec2JSON.Body.Bytes(), &js); err != nil {
		t.Fatalf("unmarshal configured JSON: %v", err)
	}
	if js.MaxSpeedMbps != 50 || js.SpeedCapText != "50 Mbps" ||
		js.QuotaResetCycle != store.QuotaResetMonthly || js.NextQuotaResetAt == nil ||
		!strings.HasPrefix(js.QuotaResetText, "Monthly · ") {
		t.Fatalf("unexpected configured JSON policy fields: %+v", js)
	}

	// 3. First-use pending weekly user (0 Mbps) -> hides speed tile, shows first-connect reset tile.
	flex, err := st.CreateUser(ctx, store.User{
		Username:           "portal_flex",
		PasswordHash:       hash,
		MaxDevices:         1,
		QuotaBytes:         20 << 30,
		StartAfterFirstUse: true,
		ExpiryDays:         14,
		QuotaResetCycle:    store.QuotaResetWeekly,
	})
	if err != nil {
		t.Fatalf("CreateUser flex: %v", err)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/sub/"+flex.SubToken, nil)
	req3.RemoteAddr = "127.0.0.1:42005"
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("GET flex HTML = %d", rec3.Code)
	}
	htmlFlex := rec3.Body.String()
	if !strings.Contains(htmlFlex, `<div id="speed-cap-tile" class="stat-tile is-hidden">`) {
		t.Fatal("flex HTML should keep speed-cap-tile hidden")
	}
	if !strings.Contains(htmlFlex, `<div id="quota-reset-tile" class="stat-tile">`) ||
		!strings.Contains(htmlFlex, `<div id="quota-reset-val" class="stat-value">Weekly · On first connect</div>`) {
		t.Fatal("flex HTML missing visible first-connect weekly reset tile")
	}

	req3JSON := httptest.NewRequest(http.MethodGet, "/sub/"+flex.SubToken+"?format=json", nil)
	req3JSON.RemoteAddr = "127.0.0.1:42006"
	rec3JSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3JSON, req3JSON)
	var jsFlex subJSONResponse
	if err := json.Unmarshal(rec3JSON.Body.Bytes(), &jsFlex); err != nil {
		t.Fatalf("unmarshal flex JSON: %v", err)
	}
	if jsFlex.MaxSpeedMbps != 0 || jsFlex.SpeedCapText != "" ||
		jsFlex.QuotaResetCycle != store.QuotaResetWeekly || jsFlex.NextQuotaResetAt != nil ||
		jsFlex.QuotaResetText != "Weekly · On first connect" {
		t.Fatalf("unexpected flex JSON policy fields: %+v", jsFlex)
	}
}
