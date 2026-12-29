package portal

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestVLESSAutoImportFeedsAndProtocolScopedPortal(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr: "127.0.0.1:0",
		Title:      "VexEdge",
		PublicHost: "vpn.example.com",
		PublicPort: 443,
		Listeners: []config.ListenerConfig{
			{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
			{Addr: ":80", Mode: config.ModeWS, Enabled: true},
		},
		VLESS: config.VLESSConfig{
			Enabled:           true,
			WSPath:            "/vless",
			AllowWSTLS:        true,
			AllowTCPTLS:       true,
			AllowWSPlain:      false,
			UDPEnabled:        true,
			MaxStreamsPerUser: 128,
		},
		RateLimitPerMin: 120,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")

	sshOnly, err := st.CreateUser(ctx, store.User{
		Username:     "ssh_only",
		PasswordHash: hash,
		Protocols:    store.ProtoSSH,
	})
	if err != nil {
		t.Fatal(err)
	}
	vlessOnly, err := st.CreateUser(ctx, store.User{
		Username:           "vless_only",
		PasswordHash:       hash,
		Protocols:          store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		QuotaBytes:         10 * 1024 * 1024,
		UsedUpBytes:        1000,
		UsedDownBytes:      2000,
		UsedBytes:          3000,
		StartAfterFirstUse: true,
		ExpiryDays:         30,
	})
	if err != nil {
		t.Fatal(err)
	}
	comboUnlimited, err := st.CreateUser(ctx, store.User{
		Username:     "combo_vip",
		PasswordHash: hash,
		Protocols:    store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		QuotaBytes:   0,
		ExpiresAt:    fixedNow.Add(15 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. SSH-only user requesting V2Ray feed gets 404 Not Found.
	reqSSHFeed := httptest.NewRequest(http.MethodGet, "/sub/"+sshOnly.SubToken, nil)
	reqSSHFeed.RemoteAddr = "127.0.0.1:42001"
	reqSSHFeed.Header.Set("User-Agent", "v2rayNG/1.8.19")
	recSSHFeed := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSSHFeed, reqSSHFeed)
	if recSSHFeed.Code != http.StatusNotFound {
		t.Fatalf("ssh-only v2ray feed status = %d, want 404", recSSHFeed.Code)
	}

	// 2. SSH-only user in browser gets classic SSH portal with zero VLESS clutter.
	reqSSHHTML := httptest.NewRequest(http.MethodGet, "/sub/"+sshOnly.SubToken, nil)
	reqSSHHTML.RemoteAddr = "127.0.0.1:42002"
	reqSSHHTML.Header.Set("User-Agent", "Mozilla/5.0")
	reqSSHHTML.Header.Set("Accept", "text/html")
	recSSHHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSSHHTML, reqSSHHTML)
	if recSSHHTML.Code != http.StatusOK {
		t.Fatalf("ssh-only HTML status = %d", recSSHHTML.Code)
	}
	if strings.Contains(recSSHHTML.Body.String(), "VLESS Connection Profiles") || strings.Contains(recSSHHTML.Body.String(), "vless-uuid-val") {
		t.Fatal("ssh-only portal must not render VLESS UI")
	}

	// 3. Base64 VPN client User-Agents auto-receive Base64 vless:// feed + standard Subscription-Userinfo.
	for _, ua := range []string{"v2rayNG/1.8.19", "HiddifyNext/2.0.5", "Shadowrocket/2070 CFNetwork", "NekoBox/1.3 (sing-box)"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+vlessOnly.SubToken, nil)
		req.RemoteAddr = "127.0.0.1:42003"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("UA %q status = %d, want 200", ua, rec.Code)
		}
		ui := rec.Header().Get("Subscription-Userinfo")
		if ui != "upload=1000; download=2000; total=10485760" {
			t.Fatalf("UA %q Subscription-Userinfo = %q", ua, ui)
		}
		if gotTitle := rec.Header().Get("Profile-Title"); !strings.HasPrefix(gotTitle, "base64:") {
			t.Fatalf("UA %q Profile-Title = %q", ua, gotTitle)
		}
		if rec.Header().Get("Profile-Update-Interval") != "12" {
			t.Fatalf("UA %q Profile-Update-Interval = %q", ua, rec.Header().Get("Profile-Update-Interval"))
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
		if err != nil {
			t.Fatalf("UA %q base64 decode: %v", ua, err)
		}
		feed := string(decoded)
		if !strings.Contains(feed, "type=tcp&headerType=none") ||
			!strings.Contains(feed, "type=ws&host=vpn.example.com&path=%2Fvless%3Fed%3D2048") ||
			strings.Contains(feed, "security=none") ||
			strings.Contains(feed, "+") {
			t.Fatalf("UA %q unexpected decoded feed:\n%s", ua, feed)
		}
	}

	// 4. Unlimited combo user omits `total=` from Subscription-Userinfo and supports ?format=raw & ?format=v2ray.
	reqRaw := httptest.NewRequest(http.MethodGet, "/sub/"+comboUnlimited.SubToken+"?format=raw", nil)
	reqRaw.RemoteAddr = "127.0.0.1:42004"
	recRaw := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRaw, reqRaw)
	if recRaw.Code != http.StatusOK {
		t.Fatalf("?format=raw status = %d", recRaw.Code)
	}
	uiUnlimited := recRaw.Header().Get("Subscription-Userinfo")
	if strings.Contains(uiUnlimited, "total=") || !strings.Contains(uiUnlimited, "expire=") {
		t.Fatalf("unlimited userinfo unexpected: %q", uiUnlimited)
	}
	if !strings.Contains(recRaw.Body.String(), "vless://"+comboUnlimited.UUID+"@vpn.example.com:443") {
		t.Fatalf("raw feed missing vless:// URI:\n%s", recRaw.Body.String())
	}

	reqV2 := httptest.NewRequest(http.MethodGet, "/sub/"+comboUnlimited.SubToken+"?format=v2ray", nil)
	reqV2.RemoteAddr = "127.0.0.1:42005"
	reqV2.Header.Set("Accept", "text/html") // explicit ?format=v2ray overrides Accept
	recV2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recV2, reqV2)
	if recV2.Code != http.StatusOK {
		t.Fatalf("?format=v2ray status = %d", recV2.Code)
	}

	// 5. VLESS-only user in browser gets VLESS portal, SVG QR, strict CSP, start-after-first-use text, zero SSH clutter.
	reqVLESSHTML := httptest.NewRequest(http.MethodGet, "/sub/"+vlessOnly.SubToken, nil)
	reqVLESSHTML.RemoteAddr = "127.0.0.1:42006"
	reqVLESSHTML.Header.Set("User-Agent", "Mozilla/5.0")
	reqVLESSHTML.Header.Set("Accept", "text/html")
	recVLESSHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recVLESSHTML, reqVLESSHTML)
	if recVLESSHTML.Code != http.StatusOK {
		t.Fatalf("vless-only HTML status = %d", recVLESSHTML.Code)
	}
	vhtml := recVLESSHTML.Body.String()
	if inlineAttrInTag.MatchString(vhtml) {
		t.Fatalf("vless-only HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(vhtml))
	}
	for _, want := range []string{
		"Starts on first connect (30 days)",
		"VLESS Connection Profiles",
		`class="qr-svg"`,
		vlessOnly.UUID,
		"v2rayNG",
		"Hiddify",
		"Shadowrocket",
		"Custom ISP Bug-Host / SNI Tip",
	} {
		if !strings.Contains(vhtml, want) {
			t.Errorf("vless-only HTML missing %q", want)
		}
	}
	if strings.Contains(vhtml, "WebSocket Payload") || strings.Contains(vhtml, `class="proto-tabs"`) || strings.Contains(vhtml, `id="configs-proto-ssh"`) {
		t.Fatal("vless-only HTML must not show SSH payload or combo tabs")
	}

	// 6. Combo user in browser renders protocol switcher tabs (VLESS | SSH-WS).
	reqComboHTML := httptest.NewRequest(http.MethodGet, "/sub/"+comboUnlimited.SubToken, nil)
	reqComboHTML.RemoteAddr = "127.0.0.1:42007"
	reqComboHTML.Header.Set("User-Agent", "Mozilla/5.0")
	recComboHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recComboHTML, reqComboHTML)
	if !strings.Contains(recComboHTML.Body.String(), `data-proto-group="configs"`) ||
		!strings.Contains(recComboHTML.Body.String(), "SSH-WS") {
		t.Fatal("combo portal missing VLESS / SSH-WS protocol tabs")
	}
}

func TestBuildVLESSURIsIPLiteralAllowInsecureAndPlainWS(t *testing.T) {
	t.Parallel()
	u := store.User{
		Username:  "ip_user",
		UUID:      "550e8400-e29b-41d4-a716-446655440000",
		Protocols: store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
	}
	links := BuildVLESSURIs(u, "203.0.113.10", "My Server", config.VLESSConfig{
		Enabled:      true,
		WSPath:       "/ws-vless",
		AllowWSTLS:   true,
		AllowTCPTLS:  true,
		AllowWSPlain: true,
	}, []config.ListenerConfig{
		{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
	})
	if len(links) != 3 {
		t.Fatalf("expected 3 links (tcp_tls, ws_tls, ws_plain), got %d", len(links))
	}
	for _, l := range links {
		if strings.Contains(l.URI, "sni=") || strings.Contains(l.URI, "&host=") {
			t.Fatalf("IP-literal URI must omit sni= and host=: %s", l.URI)
		}
		if l.TLS && !strings.Contains(l.URI, "allowInsecure=1") {
			t.Fatalf("IP-literal TLS URI missing allowInsecure=1: %s", l.URI)
		}
		if strings.Contains(strings.SplitN(l.URI, "#", 2)[1], "+") {
			t.Fatalf("fragment must encode spaces with %%20 not +: %s", l.URI)
		}
	}
}
