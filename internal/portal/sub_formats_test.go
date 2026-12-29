package portal

import (
	"context"
	"encoding/base64"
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

func TestMachineSubFormatUAMatrixAndQueryOverrides(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	listeners := []config.ListenerConfig{
		{
			ID:        "wss-443",
			Label:     "Edge SG",
			Addr:      ":443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoVLESSTCP, config.ProtoVLESSWS},
		},
		{
			ID:         "ip-2053",
			Label:      "Direct IP",
			Addr:       ":2053",
			Mode:       config.ModeWSS,
			Enabled:    true,
			Protocols:  []string{config.ProtoVLESSTCP},
			PublicHost: "203.0.113.10",
			SNI:        "203.0.113.10",
		},
		{
			ID:        "plain-80",
			Label:     "Plain WS",
			Addr:      ":80",
			Mode:      config.ModeWS,
			Enabled:   true,
			Protocols: []string{config.ProtoVLESSWS},
			WSPath:    "/plain",
		},
	}

	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr:    "127.0.0.1:0",
		Title:         "VexEdge",
		PublicHost:    "vpn.example.com",
		PublicPort:    443,
		PublicBaseURL: "https://sub.example.com",
		Listeners:     listeners,
		VLESS: config.VLESSConfig{
			Enabled:      true,
			WSPath:       "/vless",
			AllowWSTLS:   true,
			AllowTCPTLS:  true,
			AllowWSPlain: true,
		},
		RateLimitPerMin: 200,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{
		Username:      "alice",
		PasswordHash:  hash,
		Protocols:     store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		QuotaBytes:    50 << 20,
		UsedUpBytes:   1234,
		UsedDownBytes: 5678,
		UsedBytes:     6912,
		ExpiresAt:     fixedNow.Add(10 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	checkHeaders := func(t *testing.T, rec *httptest.ResponseRecorder, wantExt string) {
		t.Helper()
		wantUI := "upload=1234; download=5678; total=52428800; expire=" +
			strings.TrimSpace(rec.Header().Get("Subscription-Userinfo"))
		_ = wantUI
		if got := rec.Header().Get("Subscription-Userinfo"); !strings.HasPrefix(got, "upload=1234; download=5678; total=52428800; expire=") {
			t.Fatalf("Subscription-Userinfo = %q", got)
		}
		wantTitle := "base64:" + base64.StdEncoding.EncodeToString([]byte("VexEdge - alice"))
		if got := rec.Header().Get("Profile-Title"); got != wantTitle {
			t.Fatalf("Profile-Title = %q, want %q", got, wantTitle)
		}
		if got := rec.Header().Get("Profile-Update-Interval"); got != "12" {
			t.Fatalf("Profile-Update-Interval = %q, want 12", got)
		}
		wantWeb := "https://sub.example.com/sub/" + u.SubToken
		if got := rec.Header().Get("Profile-Web-Page-Url"); got != wantWeb {
			t.Fatalf("Profile-Web-Page-Url = %q, want %q (must ignore r.Host)", got, wantWeb)
		}
		wantCD := `attachment; filename="VexEdge-alice.` + wantExt + `"`
		if got := rec.Header().Get("Content-Disposition"); got != wantCD {
			t.Fatalf("Content-Disposition = %q, want %q", got, wantCD)
		}
	}

	// 1. Official Sing-box UAs -> valid Sing-box JSON.
	for _, ua := range []string{"SFA/1.10.0", "SFI/1.10.1", "SFM/1.10.2", "sing-box 1.10.3"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		req.Host = "evil.attacker.tld"
		req.RemoteAddr = "127.0.0.1:43001"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("UA %q status = %d, want 200", ua, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("UA %q Content-Type = %q, want application/json", ua, ct)
		}
		checkHeaders(t, rec, "json")

		var prof singBoxProfile
		if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil {
			t.Fatalf("UA %q invalid sing-box JSON: %v\n%s", ua, err, rec.Body.String())
		}
		if prof.DNS.Strategy != "ipv4_only" || prof.Route.Final != "proxy" || len(prof.Inbounds) != 1 || prof.Inbounds[0].Type != "mixed" {
			t.Fatalf("UA %q unexpected sing-box base config: %+v", ua, prof)
		}
		if len(prof.Outbounds) != 7 { // selector + urltest + 4 vless + direct
			t.Fatalf("UA %q outbounds count = %d, want 7", ua, len(prof.Outbounds))
		}
		if prof.Outbounds[0].Type != "selector" || prof.Outbounds[0].Default != "auto" || prof.Outbounds[1].Type != "urltest" {
			t.Fatalf("UA %q unexpected group outbounds: %+v", ua, prof.Outbounds[:2])
		}
		if strings.Contains(rec.Body.String(), "geoip") || strings.Contains(rec.Body.String(), "geosite") {
			t.Fatalf("UA %q sing-box profile must not reference geoip/geosite", ua)
		}

		// Inspect individual VLESS outbounds.
		var sawWSTLS, sawIPTLS, sawWSPlain bool
		for _, ob := range prof.Outbounds {
			if ob.Type != "vless" {
				continue
			}
			if ob.PacketEncoding != "xudp" || ob.UUID != u.UUID {
				t.Fatalf("vless outbound missing xudp or uuid: %+v", ob)
			}
			switch {
			case ob.Server == "vpn.example.com" && ob.ServerPort == 443 && ob.Transport != nil:
				sawWSTLS = true
				if ob.TLS == nil || !ob.TLS.Enabled || ob.TLS.Insecure || ob.TLS.ServerName != "vpn.example.com" {
					t.Fatalf("unexpected ws_tls TLS block: %+v", ob.TLS)
				}
				if len(ob.TLS.ALPN) != 1 || ob.TLS.ALPN[0] != "http/1.1" || ob.TLS.UTLS == nil || ob.TLS.UTLS.Fingerprint != "chrome" {
					t.Fatalf("unexpected ws_tls ALPN/uTLS: %+v", ob.TLS)
				}
				if ob.Transport.Type != "ws" || ob.Transport.Path != "/vless" || ob.Transport.MaxEarlyData != 2048 || ob.Transport.EarlyDataHeaderName != "Sec-WebSocket-Protocol" || ob.Transport.Headers["Host"] != "vpn.example.com" {
					t.Fatalf("unexpected ws_tls transport: %+v", ob.Transport)
				}
			case ob.Server == "203.0.113.10" && ob.ServerPort == 2053:
				sawIPTLS = true
				if ob.TLS == nil || !ob.TLS.Insecure || ob.TLS.ServerName != "" {
					t.Fatalf("IPv4 TLS must set insecure=true and omit server_name: %+v", ob.TLS)
				}
			case ob.Server == "vpn.example.com" && ob.ServerPort == 80:
				sawWSPlain = true
				if ob.TLS != nil || ob.Transport == nil || ob.Transport.Path != "/plain" || ob.Transport.MaxEarlyData != 2048 {
					t.Fatalf("unexpected ws_plain outbound: %+v", ob)
				}
			}
		}
		if !sawWSTLS || !sawIPTLS || !sawWSPlain {
			t.Fatalf("missing expected outbounds: ws_tls=%v ip_tls=%v ws_plain=%v", sawWSTLS, sawIPTLS, sawWSPlain)
		}
	}

	// 2. Clash Meta / Mihomo / Stash UAs -> native Clash Meta YAML.
	for _, ua := range []string{"ClashMeta/1.18.0", "mihomo/1.18.5", "Stash/2.6.0"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		req.Host = "evil.attacker.tld"
		req.RemoteAddr = "127.0.0.1:43002"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("UA %q status = %d, want 200", ua, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/yaml") {
			t.Fatalf("UA %q Content-Type = %q, want text/yaml", ua, ct)
		}
		checkHeaders(t, rec, "yaml")

		yml := rec.Body.String()
		for _, want := range []string{
			`udp: true`,
			`packet-encoding: "xudp"`,
			`client-fingerprint: "chrome"`,
			`- "http/1.1"`,
			`path: "/vless"`,
			`Host: "vpn.example.com"`,
			`max-early-data: 2048`,
			`early-data-header-name: "Sec-WebSocket-Protocol"`,
			`skip-cert-verify: true`,
			`skip-cert-verify: false`,
			`- name: "PROXY"`,
			`- name: "AUTO"`,
			`- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`,
			`- IP-CIDR,100.64.0.0/10,DIRECT,no-resolve`,
			`- MATCH,PROXY`,
		} {
			if !strings.Contains(yml, want) {
				t.Fatalf("UA %q YAML missing %q:\n%s", ua, want, yml)
			}
		}
		if strings.Contains(yml, "GEOIP") || strings.Contains(yml, "GEOSITE") || strings.Contains(yml, "?ed=2048") {
			t.Fatalf("UA %q YAML must not contain GEOIP/GEOSITE or raw ?ed=2048:\n%s", ua, yml)
		}
	}

	// 3. Base64 wrapper UAs (including NekoBox/Hiddify embedding "sing-box") -> Base64 URI list.
	for _, ua := range []string{"v2rayNG/1.8.19", "HiddifyNext/2.0.5 (sing-box)", "NekoBox/1.3 (sing-box)", "Shadowrocket/2070"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		req.Host = "evil.attacker.tld"
		req.RemoteAddr = "127.0.0.1:43003"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("UA %q status = %d, want 200", ua, rec.Code)
		}
		checkHeaders(t, rec, "txt")
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
		if err != nil || !strings.Contains(string(decoded), "vless://"+u.UUID+"@") {
			t.Fatalf("UA %q expected valid base64 vless list, err=%v body=%q", ua, err, rec.Body.String())
		}
	}

	// 4. Explicit ?format= overrides Accept: text/html and User-Agent.
	overrideCases := []struct {
		query   string
		wantCT  string
		wantExt string
	}{
		{"singbox", "application/json", "json"},
		{"sing-box", "application/json", "json"},
		{"clash", "text/yaml", "yaml"},
		{"mihomo", "text/yaml", "yaml"},
		{"v2ray", "text/plain", "txt"},
		{"base64", "text/plain", "txt"},
		{"raw", "text/plain", "txt"},
		{"json", "application/json", "json"},
	}
	for _, tc := range overrideCases {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken+"?format="+tc.query, nil)
		req.Host = "evil.attacker.tld"
		req.RemoteAddr = "127.0.0.1:43004"
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		req.Header.Set("User-Agent", "Mozilla/5.0")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("?format=%s status = %d, want 200", tc.query, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantCT) {
			t.Fatalf("?format=%s Content-Type = %q, want %q", tc.query, ct, tc.wantCT)
		}
		checkHeaders(t, rec, tc.wantExt)
	}

	// 5. Browser Accept: text/html wins over sing-box/clash UA when ?format= is omitted.
	reqHTML := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	reqHTML.RemoteAddr = "127.0.0.1:43005"
	reqHTML.Header.Set("Accept", "text/html")
	reqHTML.Header.Set("User-Agent", "SFA/1.10.0")
	recHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK || !strings.HasPrefix(recHTML.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("browser Accept: text/html should render HTML, got %d %q", recHTML.Code, recHTML.Header().Get("Content-Type"))
	}
}

func TestSubFormatsAllowedInbounds404AndYAMLInjectionDefense(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	evilLabel := "Evil\"\nproxies:\n  - name: injected"
	listeners := []config.ListenerConfig{
		{
			ID:        "wss-443",
			Label:     evilLabel,
			Addr:      ":443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoVLESSWS},
			WSPath:    "/edge?ed=4096",
		},
		{
			ID:        "ssh-2222",
			Addr:      ":2222",
			Mode:      config.ModeDirectSSH,
			Enabled:   true,
			Protocols: []string{config.ProtoSSH},
		},
	}

	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr: "127.0.0.1:0",
		Title:      "Vex\"Edge\r\nInject",
		PublicHost: "vpn.example.com",
		PublicPort: 8443,
		Listeners:  listeners,
		VLESS: config.VLESSConfig{
			Enabled:    true,
			WSPath:     "/vless",
			AllowWSTLS: true,
		},
		RateLimitPerMin: 120,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	vlessUser, err := st.CreateUser(ctx, store.User{
		Username:        "bob_user",
		PasswordHash:    hash,
		Protocols:       store.ProtoVLESSWS,
		AllowedInbounds: "wss-443",
	})
	if err != nil {
		t.Fatalf("CreateUser vless: %v", err)
	}
	zeroVlessUser, err := st.CreateUser(ctx, store.User{
		Username:        "ssh_restricted",
		PasswordHash:    hash,
		Protocols:       store.ProtoSSH + "," + store.ProtoVLESSWS,
		AllowedInbounds: "ssh-2222",
	})
	if err != nil {
		t.Fatalf("CreateUser ssh_restricted: %v", err)
	}

	// 1. YAML injection in Label and header injection in Title are neutralized.
	reqClash := httptest.NewRequest(http.MethodGet, "/sub/"+vlessUser.SubToken+"?format=clash", nil)
	reqClash.RemoteAddr = "127.0.0.1:43101"
	recClash := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recClash, reqClash)
	if recClash.Code != http.StatusOK {
		t.Fatalf("clash status = %d, want 200", recClash.Code)
	}
	yml := recClash.Body.String()
	if strings.Contains(yml, "\nproxies:\n  - name: injected") {
		t.Fatalf("YAML injection broke out of quoted scalar:\n%s", yml)
	}
	if !strings.Contains(yml, `path: "/edge"`) || !strings.Contains(yml, "max-early-data: 4096") {
		t.Fatalf("custom ?ed=4096 path split failed:\n%s", yml)
	}
	cd := recClash.Header().Get("Content-Disposition")
	if strings.ContainsAny(cd, "\r\n") || !strings.HasPrefix(cd, `attachment; filename="`) || !strings.HasSuffix(cd, `.yaml"`) {
		t.Fatalf("Content-Disposition not safely sanitized: %q", cd)
	}
	if got := recClash.Header().Get("Profile-Web-Page-Url"); got != "https://vpn.example.com:8443/sub/"+vlessUser.SubToken {
		t.Fatalf("PublicHost:Port Profile-Web-Page-Url = %q", got)
	}

	// 2. 0 allowed VLESS links -> 404 across base64, raw, singbox, clash; 200 on json.
	for _, f := range []string{"base64", "raw", "singbox", "clash"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+zeroVlessUser.SubToken+"?format="+f, nil)
		req.RemoteAddr = "127.0.0.1:43102"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("0-vless ?format=%s status = %d, want 404", f, rec.Code)
		}
	}
	reqJSON := httptest.NewRequest(http.MethodGet, "/sub/"+zeroVlessUser.SubToken+"?format=json", nil)
	reqJSON.RemoteAddr = "127.0.0.1:43103"
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("0-vless ?format=json status = %d, want 200", recJSON.Code)
	}
}
