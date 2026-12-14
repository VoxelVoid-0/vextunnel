package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestPortalWave3MultiEndpointStatusBannerAndHTTPClipboard(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr:    "127.0.0.1:0",
		Title:         "VexTunnel",
		PublicHost:    "vpn.example.com",
		PublicPort:    80,
		PublicBaseURL: "https://sub.example.com",
		Listeners: []config.ListenerConfig{
			{Addr: ":80", Mode: config.ModeWS, Enabled: true},
			{Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true},
			{Addr: "0.0.0.0:2222", Mode: config.ModeDirectSSH, Enabled: false},
		},
		RateLimitPerMin: 60,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")

	// 1. Expired user whose DB status is still "active" must render as "expired" with top status banner.
	expUser, err := st.CreateUser(ctx, store.User{
		Username:     "expired_alice",
		PasswordHash: hash,
		Status:       store.StatusActive,
		QuotaBytes:   10 * 1024 * 1024,
		ExpiresAt:    fixedNow.Add(-2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateUser expired: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/sub/"+expUser.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:41001"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET expired HTML status = %d", rec.Code)
	}
	html := rec.Body.String()

	if inlineAttrInTag.MatchString(html) {
		t.Fatalf("rendered HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(html))
	}

	for _, want := range []string{
		"WSS :443 · TLS/SNI",
		"WS :80 · HTTP",
		"SSL/TLS (WSS)",
		"SNI = <code>vpn.example.com</code>",
		"Provided separately by your admin",
		`id="copy-all-btn"`,
		"Copy All",
		`class="status-banner alert-danger"`,
		"Subscription Expired",
		`class="status-pill expired"`,
		"window.isSecureContext",
		"preventScroll: true",
		"setSelectionRange",
		"font-size: 16px;",
		".toast.is-error",
		"border-color: var(--danger);",
		"#090C11",
		"#11161E",
		"#181F2A",
		"#06B6D4",
		"#34D399",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("portal HTML missing %q", want)
		}
	}
	if strings.Contains(html, "SSH :2222") {
		t.Fatal("disabled listener must not appear in portal endpoints")
	}

	// JSON endpoint also reflects live "expired" status and active endpoints.
	reqJSON := httptest.NewRequest(http.MethodGet, "/sub/"+expUser.SubToken+"?format=json", nil)
	reqJSON.RemoteAddr = "127.0.0.1:41002"
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, reqJSON)
	var js subJSONResponse
	if err := json.Unmarshal(recJSON.Body.Bytes(), &js); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if js.Status != store.StatusExpired || js.StatusLabel != "Expired" {
		t.Fatalf("expected live expired status in JSON, got %+v", js)
	}
	if len(js.Endpoints) != 2 || js.Endpoints[0].Mode != "wss" || js.Endpoints[0].Port != 443 || js.Endpoints[1].Mode != "ws" || js.Endpoints[1].Port != 80 {
		t.Fatalf("unexpected endpoints in JSON: %+v", js.Endpoints)
	}

	// 2. Locked user renders Account Locked banner.
	lockedUser, err := st.CreateUser(ctx, store.User{
		Username:     "locked_bob",
		PasswordHash: hash,
		Locked:       true,
	})
	if err != nil {
		t.Fatalf("CreateUser locked: %v", err)
	}
	reqLocked := httptest.NewRequest(http.MethodGet, "/sub/"+lockedUser.SubToken, nil)
	reqLocked.RemoteAddr = "127.0.0.1:41003"
	recLocked := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLocked, reqLocked)
	if !strings.Contains(recLocked.Body.String(), "Account Locked") || !strings.Contains(recLocked.Body.String(), `class="status-banner alert-danger"`) {
		t.Fatalf("locked user missing Account Locked alert banner")
	}

	// 3. Active user at 92% quota renders warning callout banner.
	warnUser, err := st.CreateUser(ctx, store.User{
		Username:     "warn_carol",
		PasswordHash: hash,
		QuotaBytes:   1000,
		UsedBytes:    920,
		ExpiresAt:    fixedNow.Add(10 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateUser warn: %v", err)
	}
	reqWarn := httptest.NewRequest(http.MethodGet, "/sub/"+warnUser.SubToken, nil)
	reqWarn.RemoteAddr = "127.0.0.1:41004"
	recWarn := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recWarn, reqWarn)
	if !strings.Contains(recWarn.Body.String(), `class="status-banner alert-warn"`) || !strings.Contains(recWarn.Body.String(), "Data Quota Almost Full") {
		t.Fatalf("92%% user missing quota warning banner")
	}
}

func TestPortalRuntimeNoticeBannerRenderAndHide(t *testing.T) {
	t.Parallel()

	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           "VexTunnel",
		PublicHost:      "vpn.example.com",
		PublicPort:      443,
		RateLimitPerMin: 60,
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{Username: "notice_user", PasswordHash: hash})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// 1. Empty portal.notice -> banner exists with is-hidden class.
	req1 := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req1.RemoteAddr = "127.0.0.1:41010"
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("GET /sub status = %d", rec1.Code)
	}
	if !strings.Contains(rec1.Body.String(), `<div id="portal-notice-banner" class="notice-banner is-hidden"></div>`) {
		t.Fatalf("expected hidden empty notice banner in HTML")
	}

	// 2. Runtime portal.notice + portal.title set -> visible banner, HTML-escaped, CSP-clean.
	const noticeMsg = "Scheduled maintenance 02:00 UTC <Node-A & B>"
	if err := st.UpsertSetting(ctx, SettingPortalNotice, noticeMsg); err != nil {
		t.Fatalf("UpsertSetting notice: %v", err)
	}
	if err := st.UpsertSetting(ctx, SettingPortalTitle, "VexEdge Cloud"); err != nil {
		t.Fatalf("UpsertSetting title: %v", err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req2.RemoteAddr = "127.0.0.1:41011"
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	html2 := rec2.Body.String()
	if inlineAttrInTag.MatchString(html2) {
		t.Fatalf("rendered HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(html2))
	}
	wantBanner := `<div id="portal-notice-banner" class="notice-banner ">Scheduled maintenance 02:00 UTC &lt;Node-A &amp; B&gt;</div>`
	if !strings.Contains(html2, wantBanner) {
		t.Fatalf("expected visible escaped notice banner %q in HTML", wantBanner)
	}
	if !strings.Contains(html2, `<h1 id="brand-title" class="brand-title">VexEdge Cloud</h1>`) {
		t.Fatalf("expected updated runtime brand title in HTML")
	}
}
