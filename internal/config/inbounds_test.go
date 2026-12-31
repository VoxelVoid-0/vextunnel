package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestLegacyV280ConfigCompatAndAutoIDs(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v280.json")
	raw := `{
		"listeners": [
			{"addr": ":80", "mode": "ws", "enabled": true},
			{"addr": ":443", "mode": "wss", "enabled": true, "tls_cert_file": "c.pem", "tls_key_file": "k.pem"},
			{"addr": ":2222", "mode": "direct_ssh", "enabled": false}
		],
		"hostkey_dir": "/tmp/hk",
		"portal": {"enabled": true, "listen_addr": "127.0.0.1:8088", "rate_limit_per_min": 30, "public_host": "vpn.example.com", "public_port": 443, "expose_via_ingress": true},
		"web_admin": {"enabled": true, "listen_addr": "127.0.0.1:8089", "base_path": "/vt-panel-0123456789ab", "expose_via_ingress": true, "session_ttl_hours": 24, "max_sessions": 10}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(v280) unexpected error: %v", err)
	}
	ids, err := cfg.ResolveInboundIDs()
	if err != nil {
		t.Fatalf("ResolveInboundIDs unexpected error: %v", err)
	}
	wantIDs := []string{"ws-80", "wss-443", "ssh-2222"}
	for i, want := range wantIDs {
		if ids[i] != want || cfg.Listeners[i].EffectiveID() != want {
			t.Fatalf("listener[%d] id = (%q, %q), want %q", i, ids[i], cfg.Listeners[i].EffectiveID(), want)
		}
	}
	if cfg.Listeners[1].EffectiveWSPath(cfg.VLESS.WSPath) != "/vless" {
		t.Fatalf("EffectiveWSPath = %q, want /vless", cfg.Listeners[1].EffectiveWSPath(cfg.VLESS.WSPath))
	}
	if cfg.Listeners[1].EffectivePublicHost(cfg.Portal.PublicHost) != "vpn.example.com" {
		t.Fatalf("EffectivePublicHost = %q", cfg.Listeners[1].EffectivePublicHost(cfg.Portal.PublicHost))
	}
	if cfg.Listeners[1].EffectiveSNI(cfg.Portal.PublicHost) != "vpn.example.com" {
		t.Fatalf("EffectiveSNI = %q", cfg.Listeners[1].EffectiveSNI(cfg.Portal.PublicHost))
	}
	if cfg.Listeners[1].EffectiveEgress() != EgressDirect {
		t.Fatalf("EffectiveEgress = %q, want direct", cfg.Listeners[1].EffectiveEgress())
	}
	if !cfg.ResolvesExposeWebAdmin(cfg.Listeners[1]) {
		t.Fatal("primary WSS listener should expose WebAdmin by default")
	}
	if !cfg.ResolvesExposePortal(cfg.Listeners[0]) || !cfg.ResolvesExposePortal(cfg.Listeners[1]) {
		t.Fatal("legacy WS and WSS listeners should preserve ExposePortal=true by default")
	}
	if cfg.ResolvesExposePortal(cfg.Listeners[2]) {
		t.Fatal("disabled direct_ssh listener must not expose portal")
	}
}

func TestInboundIDValidationDisambiguationAndLimits(t *testing.T) {
	t.Parallel()

	// Explicit uppercase trimmed & normalized; :0 test listeners safely disambiguated.
	cfg := Default()
	cfg.Listeners = []ListenerConfig{
		{ID: "  WS-0  ", Addr: "127.0.0.1:9100", Mode: ModeWS, Enabled: true},
		{Addr: "127.0.0.1:0", Mode: ModeWS, Enabled: true},
		{Addr: "127.0.0.1:0", Mode: ModeWS, Enabled: true},
		{ID: "CF_2053", Addr: "127.0.0.1:2053", Mode: ModeWSS, Enabled: true, TLSCertFile: "c.pem", TLSKeyFile: "k.pem"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	ids, err := cfg.ResolveInboundIDs()
	if err != nil {
		t.Fatalf("ResolveInboundIDs() unexpected error: %v", err)
	}
	want := []string{"ws-0", "ws-0-2", "ws-0-3", "cf_2053"}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("ids[%d] = %q, want %q (all=%v)", i, ids[i], want[i], ids)
		}
	}

	// Reject invalid IDs.
	badIDs := []string{"all", "ALL", "*", "-leading", "_leading", "has.dot", "has space", strings.Repeat("a", MaxInboundIDLen+1)}
	for _, bad := range badIDs {
		c := Default()
		c.Listeners[0].ID = bad
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ID=%q: Validate() = %v, want ErrInvalidConfig", bad, err)
		}
	}

	// Reject duplicate effective IDs (including disabled listeners and derived vs explicit).
	dupCases := []struct {
		name string
		lns  []ListenerConfig
	}{
		{
			name: "duplicate explicit",
			lns: []ListenerConfig{
				{ID: "vip", Addr: ":80", Mode: ModeWS, Enabled: true},
				{ID: "VIP", Addr: ":8080", Mode: ModeWS, Enabled: false},
			},
		},
		{
			name: "duplicate derived including disabled",
			lns: []ListenerConfig{
				{Addr: ":80", Mode: ModeWS, Enabled: true},
				{Addr: ":80", Mode: ModeWS, Enabled: false},
			},
		},
		{
			name: "explicit collides with derived",
			lns: []ListenerConfig{
				{ID: "ws-80", Addr: ":8080", Mode: ModeWS, Enabled: true},
				{Addr: ":80", Mode: ModeWS, Enabled: true},
			},
		},
	}
	for _, tc := range dupCases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			c.Listeners = tc.lns
			if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Validate() = %v, want ErrInvalidConfig", err)
			}
		})
	}

	// Reject > MaxListeners.
	tooMany := Default()
	tooMany.Listeners = make([]ListenerConfig, MaxListeners+1)
	for i := range tooMany.Listeners {
		tooMany.Listeners[i] = ListenerConfig{
			ID:      fmt.Sprintf("in-%d", i),
			Addr:    fmt.Sprintf(":%d", 10000+i),
			Mode:    ModeWS,
			Enabled: i == 0,
		}
	}
	if err := tooMany.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("len(Listeners)=%d: Validate() = %v, want ErrInvalidConfig", len(tooMany.Listeners), err)
	}
}

func TestPortAndControlPlaneCollisions(t *testing.T) {
	t.Parallel()

	// Overlapping wildcard and specific IPv4 bind on same port -> rejected.
	collideWildcard := Default()
	collideWildcard.Listeners = []ListenerConfig{
		{ID: "a", Addr: ":8443", Mode: ModeWS, Enabled: true},
		{ID: "b", Addr: "127.0.0.1:8443", Mode: ModeWS, Enabled: true},
	}
	if err := collideWildcard.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("wildcard vs 127.0.0.1 collision: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Distinct non-wildcard IPv4 binds on same port with distinct IDs -> allowed.
	distinctIP := Default()
	distinctIP.Listeners = []ListenerConfig{
		{ID: "a", Addr: "127.0.0.1:9001", Mode: ModeWS, Enabled: true},
		{ID: "b", Addr: "127.0.0.2:9001", Mode: ModeWS, Enabled: true},
	}
	if err := distinctIP.Validate(); err != nil {
		t.Fatalf("distinct IPv4 binds unexpected error: %v", err)
	}

	// Disabled listener on same port with distinct explicit ID -> allowed.
	disabledSamePort := Default()
	disabledSamePort.Listeners = []ListenerConfig{
		{ID: "active-80", Addr: ":80", Mode: ModeWS, Enabled: true},
		{ID: "standby-80", Addr: ":80", Mode: ModeWS, Enabled: false},
	}
	if err := disabledSamePort.Validate(); err != nil {
		t.Fatalf("disabled same port unexpected error: %v", err)
	}

	// Control-plane collisions (portal, web_admin, admin_api).
	cpPortal := Default()
	cpPortal.Portal.Enabled = true
	cpPortal.Portal.ListenAddr = "127.0.0.1:8088"
	cpPortal.Listeners = []ListenerConfig{{ID: "in1", Addr: ":8088", Mode: ModeWS, Enabled: true}}
	if err := cpPortal.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("portal port collision: Validate() = %v, want ErrInvalidConfig", err)
	}
	// Distinct non-loopback bind does not collide with loopback portal.
	cpPortal.Listeners[0].Addr = "192.0.2.10:8088"
	if err := cpPortal.Validate(); err != nil {
		t.Fatalf("non-loopback bind vs loopback portal unexpected error: %v", err)
	}

	cpWebAdmin := Default()
	cpWebAdmin.WebAdmin.Enabled = true
	cpWebAdmin.WebAdmin.ListenAddr = "127.0.0.1:8089"
	cpWebAdmin.Listeners = []ListenerConfig{{ID: "in1", Addr: "localhost:8089", Mode: ModeWS, Enabled: true}}
	if err := cpWebAdmin.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("web_admin port collision: Validate() = %v, want ErrInvalidConfig", err)
	}

	cpAdminAPI := Default()
	cpAdminAPI.AdminAPI.Enabled = true
	cpAdminAPI.AdminAPI.ListenAddr = "127.0.0.1:9090"
	cpAdminAPI.AdminAPI.AuthToken = "0123456789abcdef0123456789abcdef"
	cpAdminAPI.Listeners = []ListenerConfig{{ID: "in1", Addr: "0.0.0.0:9090", Mode: ModeWS, Enabled: true}}
	if err := cpAdminAPI.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("admin_api port collision: Validate() = %v, want ErrInvalidConfig", err)
	}
}

func TestTLSInheritanceAndHalfSetRejection(t *testing.T) {
	t.Parallel()

	// Secondary WSS inherits cert+key from primary WSS.
	cfg := Default()
	cfg.Portal.PublicPort = 443
	cfg.Listeners = []ListenerConfig{
		{ID: "alt", Addr: ":2053", Mode: ModeWSS, Enabled: true, TLSCertFile: "/etc/alt.crt", TLSKeyFile: "/etc/alt.key"},
		{ID: "primary", Addr: ":443", Mode: ModeWSS, Enabled: true, TLSCertFile: "/etc/main.crt", TLSKeyFile: "/etc/main.key"},
		{ID: "game", Addr: ":8443", Mode: ModeWSS, Enabled: true},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	cert, key, err := cfg.ResolveListenerTLS(cfg.Listeners[2])
	if err != nil || cert != "/etc/main.crt" || key != "/etc/main.key" {
		t.Fatalf("ResolveListenerTLS(game) = (%q, %q, %v), want primary main cert/key", cert, key, err)
	}

	// Inherits from disabled WSS when no enabled WSS has explicit cert+key.
	fallback := Default()
	fallback.Listeners = []ListenerConfig{
		{ID: "old", Addr: ":443", Mode: ModeWSS, Enabled: false, TLSCertFile: "/etc/fallback.crt", TLSKeyFile: "/etc/fallback.key"},
		{ID: "active", Addr: ":8443", Mode: ModeWSS, Enabled: true},
	}
	if err := fallback.Validate(); err != nil {
		t.Fatalf("fallback TLS inheritance failed: %v", err)
	}
	cert, key, err = fallback.ResolveListenerTLS(fallback.Listeners[1])
	if err != nil || cert != "/etc/fallback.crt" || key != "/etc/fallback.key" {
		t.Fatalf("ResolveListenerTLS(active) = (%q, %q, %v), want fallback cert/key", cert, key, err)
	}

	// Fails when no WSS listener provides cert+key.
	noCert := Default()
	noCert.Listeners = []ListenerConfig{{Addr: ":443", Mode: ModeWSS, Enabled: true}}
	if err := noCert.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("WSS without any cert: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Half-set cert/key rejected even when another WSS listener has a valid pair.
	halfSet := cfg
	halfSet.Listeners = append([]ListenerConfig(nil), cfg.Listeners...)
	halfSet.Listeners[2] = ListenerConfig{ID: "game", Addr: ":8443", Mode: ModeWSS, Enabled: true, TLSCertFile: "/etc/only.crt"}
	if err := halfSet.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("half-set cert: Validate() = %v, want ErrInvalidConfig", err)
	}
}

func TestExplicitModeWSVLESSWithoutLeakingLegacyPort80(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.VLESS.Enabled = true
	cfg.VLESS.AllowWSPlain = false
	cfg.Listeners = []ListenerConfig{
		{Addr: ":80", Mode: ModeWS, Enabled: true},
		{ID: "plain-8080", Addr: ":8080", Mode: ModeWS, Enabled: true, Protocols: []string{ProtoVLESSWS}, WSPath: "/plain-ws"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit ModeWS vless_ws should validate cleanly: %v", err)
	}
	if cfg.Listeners[0].AllowsVLESSWS(cfg.VLESS) {
		t.Fatal("legacy :80 listener must NOT allow plain vless_ws when AllowWSPlain=false")
	}
	if !cfg.Listeners[1].AllowsVLESSWS(cfg.VLESS) {
		t.Fatal("explicit plain-8080 listener must allow vless_ws")
	}
	if !cfg.Listeners[1].HasExplicitProtocol(ProtoVLESSWS) || cfg.Listeners[0].HasExplicitProtocol(ProtoVLESSWS) {
		t.Fatal("unexpected HasExplicitProtocol result")
	}

	// Even with all global VLESS transport flags false, explicit ModeWS vless_ws is still capable.
	cfg.VLESS.AllowWSTLS = false
	cfg.VLESS.AllowTCPTLS = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit ModeWS vless_ws with TLS transports disabled failed: %v", err)
	}
}

func TestExposeWebAdminPrimaryDefaultLockoutAndOverlap(t *testing.T) {
	t.Parallel()

	makeCfg := func() Config {
		cfg := Default()
		cfg.Portal.PublicPort = 443
		cfg.WebAdmin.Enabled = true
		cfg.WebAdmin.ExposeViaIngress = true
		cfg.WebAdmin.BasePath = "/vt-panel-0123456789ab"
		cfg.Listeners = []ListenerConfig{
			{ID: "wss-443", Addr: ":443", Mode: ModeWSS, Enabled: true, TLSCertFile: "c.pem", TLSKeyFile: "k.pem"},
			{ID: "game-8443", Addr: ":8443", Mode: ModeWSS, Enabled: true},
		}
		return cfg
	}

	// Default nil: only primary WSS (:443) exposes WebAdmin.
	cfg := makeCfg()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}
	if !cfg.ResolvesExposeWebAdmin(cfg.Listeners[0]) {
		t.Fatal("primary wss-443 should expose WebAdmin by default")
	}
	if cfg.ResolvesExposeWebAdmin(cfg.Listeners[1]) {
		t.Fatal("secondary game-8443 must NOT expose WebAdmin by default")
	}

	// Changing Portal.PublicPort switches which WSS listener is primary.
	cfg.Portal.PublicPort = 8443
	if cfg.ResolvesExposeWebAdmin(cfg.Listeners[0]) || !cfg.ResolvesExposeWebAdmin(cfg.Listeners[1]) {
		t.Fatal("Portal.PublicPort=8443 should select game-8443 as primary WebAdmin listener")
	}

	// Lockout guard: setting expose_web_admin=false on all enabled WSS fails Validate().
	lockout := makeCfg()
	lockout.Listeners[0].ExposeWebAdmin = boolPtr(false)
	lockout.Listeners[1].ExposeWebAdmin = boolPtr(false)
	if err := lockout.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("all WSS expose_web_admin=false: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Explicit true on secondary and false on primary succeeds.
	moved := makeCfg()
	moved.Listeners[0].ExposeWebAdmin = boolPtr(false)
	moved.Listeners[1].ExposeWebAdmin = boolPtr(true)
	if err := moved.Validate(); err != nil {
		t.Fatalf("moved WebAdmin to secondary WSS failed: %v", err)
	}
	if moved.ResolvesExposeWebAdmin(moved.Listeners[0]) || !moved.ResolvesExposeWebAdmin(moved.Listeners[1]) {
		t.Fatal("unexpected ResolvesExposeWebAdmin after explicit move")
	}

	// WSPath overlapping WebAdmin.BasePath fails on exposed listener, succeeds on non-exposed listener.
	overlapPrimary := makeCfg()
	overlapPrimary.Listeners[0].WSPath = "/vt-panel-0123456789ab"
	if err := overlapPrimary.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("WSPath overlap on exposed WSS: Validate() = %v, want ErrInvalidConfig", err)
	}
	overlapSecondary := makeCfg()
	overlapSecondary.Listeners[1].WSPath = "/vt-panel-0123456789ab"
	if err := overlapSecondary.Validate(); err != nil {
		t.Fatalf("WSPath on non-WebAdmin secondary WSS should not collide: %v", err)
	}

	// Forbidden ExposeWebAdmin=true on non-WSS and ExposePortal=true on direct_ssh.
	badWSAdmin := Default()
	badWSAdmin.Listeners[0].ExposeWebAdmin = boolPtr(true)
	if err := badWSAdmin.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("ExposeWebAdmin=true on ModeWS: Validate() = %v, want ErrInvalidConfig", err)
	}
	badDirectPortal := Default()
	badDirectPortal.Listeners = []ListenerConfig{{Addr: ":2222", Mode: ModeDirectSSH, Enabled: true, ExposePortal: boolPtr(true)}}
	if err := badDirectPortal.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("ExposePortal=true on ModeDirectSSH: Validate() = %v, want ErrInvalidConfig", err)
	}
}

func TestPerInboundFieldsAndEgressValidation(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Portal.PublicHost = "global.example.com"
	cfg.Portal.Enabled = true
	cfg.Portal.ExposeViaIngress = true
	cfg.Listeners = []ListenerConfig{
		{
			ID:           "cf-2053",
			Addr:         ":2053",
			Mode:         ModeWSS,
			Enabled:      true,
			TLSCertFile:  "c.pem",
			TLSKeyFile:   "k.pem",
			WSPath:       "/cf-ws",
			PublicHost:   "cdn.example.com",
			SNI:          "sni.example.com",
			ExposePortal: boolPtr(false),
			Egress:       " DIRECT ",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid custom inbound failed: %v", err)
	}
	ln := cfg.Listeners[0]
	if ln.EffectiveWSPath(cfg.VLESS.WSPath) != "/cf-ws" ||
		ln.EffectivePublicHost(cfg.Portal.PublicHost) != "cdn.example.com" ||
		ln.EffectiveSNI(cfg.Portal.PublicHost) != "sni.example.com" ||
		ln.EffectiveEgress() != EgressDirect ||
		cfg.ResolvesExposePortal(ln) {
		t.Fatalf("unexpected effective inbound fields: %+v", ln)
	}

	// Invalid WSPath, PublicHost, SNI.
	for _, badPath := range []string{"/", "noslash", "/sub/abc", "/x?a=1"} {
		c := cfg
		c.Listeners = []ListenerConfig{ln}
		c.Listeners[0].WSPath = badPath
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("WSPath=%q expected ErrInvalidConfig, got %v", badPath, err)
		}
	}
	for _, badHost := range []string{"https://cdn.example.com", "cdn.example.com/path", "bad host", "bad?q", strings.Repeat("a", 254)} {
		c1 := cfg
		c1.Listeners = []ListenerConfig{ln}
		c1.Listeners[0].PublicHost = badHost
		if err := c1.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("PublicHost=%q expected ErrInvalidConfig, got %v", badHost, err)
		}
		c2 := cfg
		c2.Listeners = []ListenerConfig{ln}
		c2.Listeners[0].SNI = badHost
		if err := c2.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("SNI=%q expected ErrInvalidConfig, got %v", badHost, err)
		}
	}

	// Egress "warp" unlocked in v2.12.0; unknown egress rejected.
	cWarp := cfg
	cWarp.Listeners = []ListenerConfig{ln}
	cWarp.Listeners[0].Egress = " WARP "
	if err := cWarp.Validate(); err != nil {
		t.Fatalf("egress=warp unexpected Validate() error: %v", err)
	}
	if got := cWarp.Listeners[0].EffectiveEgress(); got != EgressWARP {
		t.Fatalf("EffectiveEgress() = %q, want %q", got, EgressWARP)
	}

	for _, tc := range []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", EgressDirect, false},
		{"direct", EgressDirect, false},
		{" DIRECT ", EgressDirect, false},
		{"warp", EgressWARP, false},
		{" WARP ", EgressWARP, false},
		{"socks5", "", true},
		{"tor", "", true},
	} {
		got, err := NormalizeEgress(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeEgress(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Errorf("NormalizeEgress(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if verr := ValidateEgress(tc.raw); (verr != nil) != tc.wantErr {
			t.Errorf("ValidateEgress(%q) err=%v, wantErr=%v", tc.raw, verr, tc.wantErr)
		}
	}

	cBadEgress := cfg
	cBadEgress.Listeners = []ListenerConfig{ln}
	cBadEgress.Listeners[0].Egress = "socks5"
	if err := cBadEgress.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("egress=socks5 error = %v, want ErrInvalidConfig", err)
	}
}
