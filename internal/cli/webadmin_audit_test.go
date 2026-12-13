package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func TestWebAdminSetupPreWriteValidationSessionRevocationAndSpaces(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, true)
	runner := &mockSysopsRunner{active: "active", enable: "enabled"}

	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     runner,
		Out:        &out,
		Err:        &errBuf,
		Now:        func() time.Time { return now },
	}

	// 1. Invalid candidate config (-listen non-loopback) MUST fail BEFORE writing SQLite credentials.
	app.In = strings.NewReader("ShouldNotBeWritten123!\n")
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-mode", "loopback", "-listen", "0.0.0.0:8089", "-password-stdin"}); err == nil {
		t.Fatal("expected non-loopback -listen to fail")
	}
	if dbState, ok := readWebAdminDBState(ctx, dbPath, now); ok && dbState.Initialized {
		t.Fatalf("invalid setup must not initialize SQLite credentials, got %+v", dbState)
	}

	// 2. Valid setup preserves leading/trailing spaces in password (trims only \r\n).
	const spacedPass = "  SpacedSecretPass123!  "
	app.In = strings.NewReader(spacedPass + "\r\n")
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-username", "admin", "-password-stdin"}); err != nil {
		t.Fatalf("webadmin setup with spaced password: %v", err)
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	hash1, err := st.GetSetting(ctx, webadmin.SettingPasswordHash)
	_ = st.Close()
	if err != nil || !security.VerifyPassword(hash1, []byte(spacedPass)) {
		t.Fatalf("expected spaced password preserved, err=%v", err)
	}

	// 3. Invalid re-setup (colliding with Portal.ListenAddr) must NOT overwrite existing password hash.
	app.Config.Portal.Enabled = true
	app.In = strings.NewReader("OverwrittenPass999!\n")
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-listen", app.Config.Portal.ListenAddr, "-password-stdin"}); err == nil {
		t.Fatal("expected colliding portal port setup to fail")
	}
	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	hashAfterFail, _ := st.GetSetting(ctx, webadmin.SettingPasswordHash)
	_ = st.Close()
	if !security.VerifyPassword(hashAfterFail, []byte(spacedPass)) {
		t.Fatal("failed setup overwrote existing SQLite password hash")
	}

	// 4. Re-running valid webadmin setup with new password revokes active browser sessions.
	seedAdminSession(t, dbPath, "stale-session-hash", now)
	app.In = strings.NewReader("RotatedViaSetup456!\n")
	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-listen", "127.0.0.1:8089", "-password-stdin"}); err != nil {
		t.Fatalf("re-run webadmin setup: %v", err)
	}
	if dbState, ok := readWebAdminDBState(ctx, dbPath, now); !ok || dbState.ActiveSessions != 0 {
		t.Fatalf("expected 0 active sessions after re-running webadmin setup, got %+v (ok=%v)", dbState, ok)
	}
}

func TestWebAdminPanelURLPrefersPublicHostInHybridZeroTrustWSS(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Portal.PublicBaseURL = "https://sub-zt.example.com"
	cfg.Portal.PublicHost = "wss-edge.example.com"
	cfg.Listeners = []config.ListenerConfig{
		{Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true},
	}
	cfg.WebAdmin.Enabled = true
	cfg.WebAdmin.ExposeViaIngress = true
	cfg.WebAdmin.BasePath = "/vt-panel-9f4a2c81e7b0"

	got := webAdminPanelURL(cfg)
	want := "https://wss-edge.example.com/vt-panel-9f4a2c81e7b0/"
	if got != want {
		t.Fatalf("webAdminPanelURL = %q, want %q", got, want)
	}
}

func TestDoctorWebAdminAdminAPICollisionAndMaskedInvalidBasePath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, _, dbPath := setupWebAdminTestEnv(t, true)
	cfg.WebAdmin.Enabled = true

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := webadmin.SetCredentials(ctx, st, "admin", "DoctorAuditPass123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	_ = st.Close()

	runCheck := func(c config.Config) CheckResult {
		var rep DoctorReport
		checkWebAdminConfig(ctx, &rep, &c)
		return rep.Checks[0]
	}

	// 1. AdminAPI.ListenAddr port collision -> FAIL.
	adminCol := cfg
	adminCol.AdminAPI.Enabled = true
	adminCol.AdminAPI.ListenAddr = cfg.WebAdmin.ListenAddr
	if res := runCheck(adminCol); res.Status != StatusFAIL || !strings.Contains(res.Summary, "admin_api.listen_addr") {
		t.Fatalf("expected AdminAPI port collision FAIL, got %+v", res)
	}

	// 2. Invalid base_path rejected even when !ExposeViaIngress, without leaking secret suffix.
	const rawSecret = "9f4a2c81e7b0"
	for _, expose := range []bool{false, true} {
		for _, badPath := range []string{
			"/vt-panel-" + rawSecret + "?leak=1",
			"vt-panel-" + rawSecret,
			"/αβγδεζηθ-" + rawSecret + "?bad",
		} {
			c := cfg
			c.WebAdmin.ExposeViaIngress = expose
			c.WebAdmin.BasePath = badPath
			res := runCheck(c)
			if res.Status != StatusFAIL {
				t.Fatalf("expose=%v path=%q expected FAIL, got %+v", expose, badPath, res)
			}
			if strings.Contains(res.Summary, rawSecret) {
				t.Fatalf("doctor summary leaked raw secret %q: %q", rawSecret, res.Summary)
			}
			if !utf8.ValidString(res.Summary) {
				t.Fatalf("doctor summary produced invalid UTF-8: %q", res.Summary)
			}
		}
	}
}
