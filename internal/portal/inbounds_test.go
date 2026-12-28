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

func TestPortalInboundFilteringPerInboundOverridesAndZeroEndpointGuard(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	listeners := []config.ListenerConfig{
		{
			ID:        "wss-443",
			Addr:      ":443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS},
		},
		{
			ID:         "game-8443",
			Label:      "Gaming Direct",
			Addr:       ":8443",
			Mode:       config.ModeWSS,
			Enabled:    true,
			Protocols:  []string{config.ProtoSSH, config.ProtoVLESSWS},
			WSPath:     "/game-ws",
			PublicHost: "game.example.com",
			SNI:        "sni.game.example.com",
		},
		{
			ID:        "plain-8080",
			Label:     "Plain Edge",
			Addr:      ":8080",
			Mode:      config.ModeWS,
			Enabled:   true,
			Protocols: []string{config.ProtoVLESSWS}, // explicit opt-in with AllowWSPlain=false
			WSPath:    "/plain-ws",
		},
		{
			ID:         "ip-2053",
			Label:      "IP Node",
			Addr:       ":2053",
			Mode:       config.ModeWSS,
			Enabled:    true,
			Protocols:  []string{config.ProtoVLESSTCP},
			PublicHost: "203.0.113.55",
			SNI:        "203.0.113.55",
		},
		{
			ID:        "off-2087",
			Addr:      ":2087",
			Mode:      config.ModeWSS,
			Enabled:   false,
			Protocols: []string{config.ProtoSSH, config.ProtoVLESSWS},
		},
	}

	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr: "127.0.0.1:0",
		Title:      "VexEdge",
		PublicHost: "vpn.example.com",
		PublicPort: 443,
		Listeners:  listeners,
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

	unrestricted, err := st.CreateUser(ctx, store.User{
		Username:     "all_user",
		PasswordHash: hash,
		Protocols:    store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
	})
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := st.CreateUser(ctx, store.User{
		Username:        "game_user",
		PasswordHash:    hash,
		Protocols:       store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		AllowedInbounds: "game-8443",
	})
	if err != nil {
		t.Fatal(err)
	}
	orphaned, err := st.CreateUser(ctx, store.User{
		Username:        "zero_user",
		PasswordHash:    hash,
		Protocols:       store.ProtoSSH + "," + store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		AllowedInbounds: "off-2087",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unrestricted user gets wss-443, game-8443 (with custom host/SNI/ws_path/label),
	//    explicit plain-8080 (despite AllowWSPlain=false), and ip-2053 (IPv4 SNI omitted + allowInsecure=1).
	allLinks := BuildVLESSURIs(*unrestricted, "vpn.example.com", "VexEdge", srv.opts.VLESS, listeners)
	if len(allLinks) != 5 {
		t.Fatalf("unrestricted BuildVLESSURIs count = %d, want 5 (%+v)", len(allLinks), allLinks)
	}
	seenIDs := make(map[string]VLESSLink, len(allLinks))
	for _, l := range allLinks {
		seenIDs[l.ID] = l
	}
	if _, ok := seenIDs["plain-8080:ws_plain"]; !ok {
		t.Fatalf("expected explicit ModeWS vless_ws link plain-8080:ws_plain, got %+v", allLinks)
	}
	if gameLnk, ok := seenIDs["game-8443:ws_tls"]; !ok {
		t.Fatalf("missing game-8443:ws_tls link")
	} else {
		if gameLnk.InboundID != "game-8443" || gameLnk.Path != "/game-ws" || gameLnk.SNI != "sni.game.example.com" {
			t.Fatalf("unexpected game-8443 link metadata: %+v", gameLnk)
		}
		if !strings.Contains(gameLnk.Label, "Gaming Direct") ||
			!strings.Contains(gameLnk.URI, "@game.example.com:8443?") ||
			!strings.Contains(gameLnk.URI, "sni=sni.game.example.com") ||
			!strings.Contains(gameLnk.URI, "path=%2Fgame-ws%3Fed%3D2048") ||
			!strings.Contains(gameLnk.URI, "Gaming%20Direct") {
			t.Fatalf("unexpected game-8443 URI/label: label=%q uri=%q", gameLnk.Label, gameLnk.URI)
		}
	}
	if ipLnk, ok := seenIDs["ip-2053:tcp_tls"]; !ok {
		t.Fatalf("missing ip-2053:tcp_tls link")
	} else if ipLnk.SNI != "" || strings.Contains(ipLnk.URI, "sni=") || !strings.Contains(ipLnk.URI, "allowInsecure=1") {
		t.Fatalf("IPv4 literal SNI must omit sni= and set allowInsecure=1: %+v", ipLnk)
	}

	// 2. Restricted user (game-8443 only): JSON, HTML, and V2Ray feeds MUST only expose game-8443.
	reqJSON := httptest.NewRequest(http.MethodGet, "/sub/"+restricted.SubToken+"?format=json", nil)
	reqJSON.RemoteAddr = "127.0.0.1:45001"
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("restricted JSON status = %d", recJSON.Code)
	}
	var js subJSONResponse
	if err := json.Unmarshal(recJSON.Body.Bytes(), &js); err != nil {
		t.Fatalf("unmarshal restricted JSON: %v", err)
	}
	if len(js.Endpoints) != 1 || js.Endpoints[0].InboundID != "game-8443" || js.Endpoints[0].Port != 8443 || js.Endpoints[0].SNI != "sni.game.example.com" {
		t.Fatalf("unexpected restricted SSH endpoints: %+v", js.Endpoints)
	}
	if len(js.VLESSLinks) != 1 || js.VLESSLinks[0].InboundID != "game-8443" || js.VLESSLinks[0].Port != 8443 {
		t.Fatalf("unexpected restricted VLESS links: %+v", js.VLESSLinks)
	}

	reqV2 := httptest.NewRequest(http.MethodGet, "/sub/"+restricted.SubToken+"?format=v2ray", nil)
	reqV2.RemoteAddr = "127.0.0.1:45002"
	recV2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recV2, reqV2)
	if recV2.Code != http.StatusOK {
		t.Fatalf("restricted v2ray status = %d", recV2.Code)
	}
	decV2, err := base64.StdEncoding.DecodeString(strings.TrimSpace(recV2.Body.String()))
	if err != nil {
		t.Fatalf("decode v2ray: %v", err)
	}
	feedV2 := string(decV2)
	if !strings.Contains(feedV2, "@game.example.com:8443") || strings.Contains(feedV2, ":443") || strings.Contains(feedV2, ":8080") || strings.Contains(feedV2, ":2053") {
		t.Fatalf("restricted v2ray feed leaked disallowed ports:\n%s", feedV2)
	}

	reqHTML := httptest.NewRequest(http.MethodGet, "/sub/"+restricted.SubToken, nil)
	reqHTML.RemoteAddr = "127.0.0.1:45003"
	recHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("restricted HTML status = %d", recHTML.Code)
	}
	bodyHTML := recHTML.Body.String()
	if inlineAttrInTag.MatchString(bodyHTML) {
		t.Fatalf("restricted HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(bodyHTML))
	}
	if !strings.Contains(bodyHTML, "game.example.com") || !strings.Contains(bodyHTML, "/game-ws?ed=2048") || strings.Contains(bodyHTML, ":443") || strings.Contains(bodyHTML, ":8080") {
		t.Fatalf("restricted HTML missing game-8443 details or leaked disallowed ports")
	}

	// 3. Zero-endpoint restricted user (bound only to disabled off-2087):
	//    Must NEVER panic, NEVER synthesize fallback :80/:443, and render empty-state cleanly.
	reqZeroHTML := httptest.NewRequest(http.MethodGet, "/sub/"+orphaned.SubToken, nil)
	reqZeroHTML.RemoteAddr = "127.0.0.1:45004"
	recZeroHTML := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recZeroHTML, reqZeroHTML)
	if recZeroHTML.Code != http.StatusOK {
		t.Fatalf("zero-endpoint HTML status = %d, want 200", recZeroHTML.Code)
	}
	zeroHTML := recZeroHTML.Body.String()
	if inlineAttrInTag.MatchString(zeroHTML) {
		t.Fatalf("zero-endpoint HTML contains forbidden inline attribute: %q", inlineAttrInTag.FindString(zeroHTML))
	}
	if !strings.Contains(zeroHTML, `class="empty-state"`) || !strings.Contains(zeroHTML, "No active connection endpoints") {
		t.Fatalf("zero-endpoint HTML missing empty-state card")
	}
	for _, leaked := range []string{":443", ":8443", ":8080", ":2053", "WSS :443", "WS :80", "vless://"} {
		if strings.Contains(zeroHTML, leaked) {
			t.Fatalf("zero-endpoint HTML leaked %q", leaked)
		}
	}

	reqZeroJSON := httptest.NewRequest(http.MethodGet, "/sub/"+orphaned.SubToken+"?format=json", nil)
	reqZeroJSON.RemoteAddr = "127.0.0.1:45005"
	recZeroJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recZeroJSON, reqZeroJSON)
	if recZeroJSON.Code != http.StatusOK {
		t.Fatalf("zero-endpoint JSON status = %d, want 200", recZeroJSON.Code)
	}
	var zeroJS subJSONResponse
	if err := json.Unmarshal(recZeroJSON.Body.Bytes(), &zeroJS); err != nil {
		t.Fatalf("unmarshal zero-endpoint JSON: %v", err)
	}
	if len(zeroJS.Endpoints) != 0 || len(zeroJS.VLESSLinks) != 0 {
		t.Fatalf("zero-endpoint JSON must have 0 endpoints and 0 vless_links, got %+v", zeroJS)
	}

	reqZeroV2 := httptest.NewRequest(http.MethodGet, "/sub/"+orphaned.SubToken+"?format=v2ray", nil)
	reqZeroV2.RemoteAddr = "127.0.0.1:45006"
	recZeroV2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recZeroV2, reqZeroV2)
	if recZeroV2.Code != http.StatusNotFound {
		t.Fatalf("zero-endpoint v2ray status = %d, want 404", recZeroV2.Code)
	}
}
