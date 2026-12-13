package config

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestWebAdminDefaultsAndZeroValueCompat(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.WebAdmin.Enabled {
		t.Fatal("default WebAdmin.Enabled should be false")
	}
	if cfg.WebAdmin.ListenAddr != "127.0.0.1:8089" || cfg.WebAdmin.BasePath != "/" ||
		cfg.WebAdmin.ExposeViaIngress || cfg.WebAdmin.SessionTTLHours != 24 || cfg.WebAdmin.MaxSessions != 10 {
		t.Fatalf("unexpected WebAdmin defaults: %+v", cfg.WebAdmin)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() unexpected error: %v", err)
	}

	// Zero-value WebAdminConfig struct literal compatibility.
	cfg.WebAdmin = WebAdminConfig{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero-value WebAdminConfig should validate cleanly: %v", err)
	}
}

func TestGenerateSecretBasePathAndNormalize(t *testing.T) {
	t.Parallel()

	re := regexp.MustCompile(`^/vt-panel-[0-9a-f]{12}$`)
	p1, err := GenerateSecretBasePath()
	if err != nil {
		t.Fatalf("GenerateSecretBasePath #1: %v", err)
	}
	p2, err := GenerateSecretBasePath()
	if err != nil {
		t.Fatalf("GenerateSecretBasePath #2: %v", err)
	}
	if !re.MatchString(p1) || !re.MatchString(p2) {
		t.Fatalf("generated paths %q / %q do not match expected format", p1, p2)
	}
	if p1 == p2 {
		t.Fatalf("expected unique CSPRNG paths, both got %q", p1)
	}
	if len(strings.TrimPrefix(p1, "/")) < minExposedWebAdminPathLen {
		t.Fatalf("secret segment %q shorter than %d", p1, minExposedWebAdminPathLen)
	}

	valid := map[string]string{
		"/":                "/",
		" / ":              "/",
		"/admin/":          "/admin",
		" /vt-panel-123/ ": "/vt-panel-123",
	}
	for raw, want := range valid {
		got, err := (WebAdminConfig{BasePath: raw}).NormalizedBasePath()
		if err != nil || got != want {
			t.Errorf("NormalizedBasePath(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}

	invalid := []string{
		"",
		"admin",
		"/a?b=1",
		"/a#frag",
		`/a\b`,
		"/a//b",
		"/a/../b",
		"/a b",
		"/" + strings.Repeat("a", maxWebAdminPathLen),
	}
	for _, raw := range invalid {
		if got, err := (WebAdminConfig{BasePath: raw}).NormalizedBasePath(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NormalizedBasePath(%q) = (%q, %v), want ErrInvalidConfig", raw, got, err)
		}
	}
}

func TestValidateWebAdminLoopbackCollisionAndBounds(t *testing.T) {
	t.Parallel()

	base := Default()
	base.WebAdmin.Enabled = true
	if err := base.Validate(); err != nil {
		t.Fatalf("valid loopback web_admin failed: %v", err)
	}

	badAddrs := []string{"", "0.0.0.0:8089", "[::1]:8089", "192.168.1.5:8089", "127.0.0.1:99999"}
	for _, addr := range badAddrs {
		cfg := base
		cfg.WebAdmin.ListenAddr = addr
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ListenAddr=%q expected ErrInvalidConfig, got %v", addr, err)
		}
	}

	// Port collision with Portal when both enabled.
	collide := base
	collide.Portal.Enabled = true
	collide.Portal.ListenAddr = "127.0.0.1:8089"
	if err := collide.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected port collision error, got %v", err)
	}
	// Allowed when portal is disabled.
	collide.Portal.Enabled = false
	if err := collide.Validate(); err != nil {
		t.Fatalf("disabled portal should not collide: %v", err)
	}

	// Port collision with AdminAPI TCP listener when enabled.
	adminCollide := base
	adminCollide.AdminAPI.Enabled = true
	adminCollide.AdminAPI.ListenAddr = "127.0.0.1:8089"
	adminCollide.AdminAPI.AuthToken = "0123456789abcdef0123456789abcdef"
	if err := adminCollide.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected AdminAPI port collision error, got %v", err)
	}
	adminCollide.AdminAPI.Enabled = false
	if err := adminCollide.Validate(); err != nil {
		t.Fatalf("disabled AdminAPI should not collide: %v", err)
	}
	adminCollide.AdminAPI.Enabled = true
	adminCollide.AdminAPI.ListenAddr = ""
	if err := adminCollide.Validate(); err != nil {
		t.Fatalf("Unix-socket-only AdminAPI should not collide: %v", err)
	}
	// Ephemeral :0 ports do not collide.
	ephem := base
	ephem.Portal.Enabled = true
	ephem.Portal.ListenAddr = "127.0.0.1:0"
	ephem.WebAdmin.ListenAddr = "127.0.0.1:0"
	if err := ephem.Validate(); err != nil {
		t.Fatalf("ephemeral :0 ports should not collide: %v", err)
	}

	// Bounds checks.
	for _, badTTL := range []int{0, -1, 721} {
		cfg := base
		cfg.WebAdmin.SessionTTLHours = badTTL
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("SessionTTLHours=%d expected ErrInvalidConfig, got %v", badTTL, err)
		}
	}
	for _, badMax := range []int{0, -1, 101} {
		cfg := base
		cfg.WebAdmin.MaxSessions = badMax
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("MaxSessions=%d expected ErrInvalidConfig, got %v", badMax, err)
		}
	}
}

func TestValidateWebAdminIngressExposureGuards(t *testing.T) {
	t.Parallel()

	withWSS := func() Config {
		cfg := Default()
		cfg.Listeners = []ListenerConfig{
			{Addr: ":443", Mode: ModeWSS, Enabled: true, TLSCertFile: "/etc/cert.pem", TLSKeyFile: "/etc/key.pem"},
		}
		cfg.WebAdmin.Enabled = true
		cfg.WebAdmin.ExposeViaIngress = true
		cfg.WebAdmin.BasePath = "/vt-panel-0123456789ab"
		return cfg
	}

	if err := withWSS().Validate(); err != nil {
		t.Fatalf("valid ingress exposure failed: %v", err)
	}

	// Missing enabled ModeWSS listener when Enabled && ExposeViaIngress.
	noWSS := Default()
	noWSS.WebAdmin.Enabled = true
	noWSS.WebAdmin.ExposeViaIngress = true
	noWSS.WebAdmin.BasePath = "/vt-panel-0123456789ab"
	if err := noWSS.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig without ModeWSS listener, got %v", err)
	}

	// Forbidden paths on ingress exposure.
	badPaths := []string{
		"/",
		"/sub",
		"/sub/0123456789abcdef",
		"/vless",
		"/vless/0123456789abcdef",
		"/short-15-chars!", // 15 chars after stripping '/' -> < 16
	}
	for _, bp := range badPaths {
		cfg := withWSS()
		cfg.WebAdmin.BasePath = bp
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ExposeViaIngress base_path=%q expected ErrInvalidConfig, got %v", bp, err)
		}
	}

	// Custom VLESS WSPath overlap.
	customVLESS := withWSS()
	customVLESS.VLESS.WSPath = "/secret-vless-tunnel"
	customVLESS.WebAdmin.BasePath = "/secret-vless-tunnel"
	if err := customVLESS.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected overlap rejection with custom vless.ws_path, got %v", err)
	}
}
