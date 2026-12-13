package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func setupWebAdminTestEnv(t *testing.T, withWSS bool) (config.Config, string, string) {
	t.Helper()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vextunnel.db")
	cfgPath := filepath.Join(tmp, "config.json")

	cfg := config.Default()
	cfg.HostKeyDir = filepath.Join(tmp, "hostkeys")
	cfg.DBPath = dbPath
	cfg.AdminAPI.Enabled = false
	cfg.Portal.PublicHost = "vpn.example.com"
	if withWSS {
		certPath := filepath.Join(tmp, "server.crt")
		keyPath := filepath.Join(tmp, "server.key")
		certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
		if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}
		if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		cfg.Listeners = append(cfg.Listeners, config.ListenerConfig{
			Addr:        "0.0.0.0:443",
			Mode:        config.ModeWSS,
			Enabled:     true,
			TLSCertFile: certPath,
			TLSKeyFile:  keyPath,
		})
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfg, cfgPath, dbPath
}

func seedAdminSession(t *testing.T, dbPath, tokenHash string, now time.Time) {
	t.Helper()
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	sess := store.AdminSession{TokenHash: tokenHash, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), IP: "127.0.0.1", UserAgent: "test-agent"}
	if err := st.CreateAdminSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateAdminSession: %v", err)
	}
}

func TestCLIWebAdminSetupStatusResetAndDisable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, false)
	runner := &mockSysopsRunner{active: "active", enable: "enabled"}

	var out, errBuf bytes.Buffer
	app := &App{Config: cfg, ConfigPath: cfgPath, Runner: runner, In: strings.NewReader("SuperSecretPass123!\n"), Out: &out, Err: &errBuf, Now: func() time.Time { return now }}

	// Ingress setup must fail when no enabled WSS listener exists.
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-mode", "ingress", "-password-stdin"}); err == nil {
		t.Fatal("expected ingress setup without WSS listener to fail")
	}

	// Loopback setup via -password-stdin succeeds.
	app.In = strings.NewReader("SuperSecretPass123!\n")
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-username", "boss", "-password-stdin", "-mode", "loopback"}); err != nil {
		t.Fatalf("webadmin setup loopback: %v", err)
	}
	if !app.Config.WebAdmin.Enabled || app.Config.WebAdmin.ExposeViaIngress || app.Config.WebAdmin.BasePath != "/" {
		t.Fatalf("unexpected loopback config: %+v", app.Config.WebAdmin)
	}
	if !strings.Contains(out.String(), "http://127.0.0.1:8089/") || !strings.Contains(out.String(), "Zero Trust") {
		t.Fatalf("expected loopback URL and Zero Trust hint, got:\n%s", out.String())
	}

	// Seed active browser session, then check human and JSON status.
	seedAdminSession(t, dbPath, "sess-hash-1", now)
	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "status"}); err != nil {
		t.Fatalf("webadmin status: %v", err)
	}
	if !strings.Contains(out.String(), "boss") || !strings.Contains(out.String(), "Active Sessions     : 1") {
		t.Fatalf("unexpected human status output:\n%s", out.String())
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "status", "-json"}); err != nil {
		t.Fatalf("webadmin status -json: %v", err)
	}
	var stJSON webAdminStatusInfo
	if err := json.Unmarshal(out.Bytes(), &stJSON); err != nil {
		t.Fatalf("unmarshal status json: %v\n%s", err, out.String())
	}
	if !stJSON.Enabled || stJSON.ExposureMode != "loopback" || !stJSON.PasswordInitialized || stJSON.Username != "boss" || stJSON.ActiveSessions != 1 {
		t.Fatalf("unexpected JSON status: %+v", stJSON)
	}

	// Reset password updates Argon2id hash and revokes active sessions immediately.
	app.In = strings.NewReader("RotatedAdminPass456!\n")
	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "reset-password", "-password-stdin"}); err != nil {
		t.Fatalf("webadmin reset-password: %v", err)
	}
	if !strings.Contains(out.String(), "Sessions Revoked: 1") {
		t.Fatalf("expected revoked count in output:\n%s", out.String())
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	hash, err := st.GetSetting(ctx, webadmin.SettingPasswordHash)
	if err != nil || !security.VerifyPassword(hash, []byte("RotatedAdminPass456!")) {
		t.Fatalf("password hash not updated: err=%v", err)
	}
	sessions, err := st.ListAdminSessions(ctx)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("expected 0 sessions after reset-password, got %d (err=%v)", len(sessions), err)
	}
	_ = st.Close()

	// Disable purges sessions and sets Enabled=false.
	seedAdminSession(t, dbPath, "sess-hash-2", now)
	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "disable"}); err != nil {
		t.Fatalf("webadmin disable: %v", err)
	}
	if app.Config.WebAdmin.Enabled {
		t.Fatal("expected WebAdmin.Enabled == false after disable")
	}
	if dbState, ok := readWebAdminDBState(ctx, dbPath, now); !ok || dbState.ActiveSessions != 0 {
		t.Fatalf("expected 0 active sessions after disable, got %+v (ok=%v)", dbState, ok)
	}
}

func TestCLIWebAdminSetupIngressAutoPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, cfgPath, _ := setupWebAdminTestEnv(t, true)
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     &mockSysopsRunner{active: "active", enable: "enabled"},
		In:         strings.NewReader("IngressSecretPass123!\n"),
		Out:        &out,
		Err:        &errBuf,
	}
	if err := app.RunCommand(ctx, []string{"webadmin", "setup", "-mode", "ingress", "-password-stdin"}); err != nil {
		t.Fatalf("webadmin setup ingress: %v", err)
	}
	if !app.Config.WebAdmin.Enabled || !app.Config.WebAdmin.ExposeViaIngress {
		t.Fatalf("expected enabled ingress config: %+v", app.Config.WebAdmin)
	}
	if !strings.HasPrefix(app.Config.WebAdmin.BasePath, "/vt-panel-") {
		t.Fatalf("expected auto-generated /vt-panel- path, got %q", app.Config.WebAdmin.BasePath)
	}
	wantURL := "https://vpn.example.com" + app.Config.WebAdmin.BasePath + "/"
	if !strings.Contains(out.String(), wantURL) {
		t.Fatalf("expected output to contain %q, got:\n%s", wantURL, out.String())
	}
}

func TestMenuOption16InteractiveFlows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, cfgPath, _ := setupWebAdminTestEnv(t, true)
	script := strings.Join([]string{
		"16", "q", // Cancel immediately from Option 16
		"16", "1", "1", "", "paneladmin", "InitialMenuPass123!", "InitialMenuPass123!", // Enable loopback
		"16", "1", "2", "y", // Switch to ingress keeping credentials
		"16", "2", // Rotate secret ingress path
		"0", // Exit main menu
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     &mockSysopsRunner{active: "active", enable: "enabled"},
		In:         strings.NewReader(script),
		Out:        &out,
		Err:        &errBuf,
	}
	if err := app.RunMenu(ctx); err != nil {
		t.Fatalf("RunMenu: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"16) Web Admin Panel Setup",
		"http://127.0.0.1:8089/",
		"Single-Domain HTTPS Secret Path",
		"Secret ingress path rotated:",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("menu output missing %q\nOutput:\n%s", want, got)
		}
	}
	if !app.Config.WebAdmin.Enabled || !app.Config.WebAdmin.ExposeViaIngress || !strings.HasPrefix(app.Config.WebAdmin.BasePath, "/vt-panel-") {
		t.Fatalf("unexpected final WebAdmin config: %+v", app.Config.WebAdmin)
	}
}

func TestDoctorCheckWebAdminConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, _, dbPath := setupWebAdminTestEnv(t, true)

	checkOne := func(c config.Config) CheckResult {
		var rep DoctorReport
		checkWebAdminConfig(ctx, &rep, &c)
		if len(rep.Checks) != 1 {
			t.Fatalf("expected 1 check, got %d", len(rep.Checks))
		}
		return rep.Checks[0]
	}

	// 1. Disabled -> PASS
	if res := checkOne(cfg); res.Status != StatusPASS || !strings.Contains(res.Summary, "disabled") {
		t.Fatalf("disabled: got %+v", res)
	}

	// 2. Enabled but missing credentials -> FAIL with setup hint
	cfg.WebAdmin.Enabled = true
	if res := checkOne(cfg); res.Status != StatusFAIL || !strings.Contains(res.Summary, "sudo vextunnel cli webadmin setup") {
		t.Fatalf("missing creds: got %+v", res)
	}

	// Initialize credentials in SQLite
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := webadmin.SetCredentials(ctx, st, "admin", "DoctorTestPass123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	_ = st.Close()

	// 3. Valid loopback -> PASS
	if res := checkOne(cfg); res.Status != StatusPASS || !strings.Contains(res.Summary, "ingress=off") {
		t.Fatalf("valid loopback: got %+v", res)
	}

	// 4. Valid ingress -> PASS with masked secret tail (never leak raw suffix)
	cfg.WebAdmin.ExposeViaIngress = true
	cfg.WebAdmin.BasePath = "/vt-panel-9f4a2c81e7b0"
	res := checkOne(cfg)
	if res.Status != StatusPASS || !strings.Contains(res.Summary, "ingress=/vt-panel-***") {
		t.Fatalf("valid ingress: got %+v", res)
	}
	if strings.Contains(res.Summary, "9f4a2c81e7b0") {
		t.Fatalf("doctor leaked secret base_path suffix: %q", res.Summary)
	}

	// 5. Low-diversity secret suffix -> WARN (masked)
	cfgLow := cfg
	cfgLow.WebAdmin.BasePath = "/vt-panel-aaaaaaaabbbb"
	resLow := checkOne(cfgLow)
	if resLow.Status != StatusWARN || strings.Contains(resLow.Summary, "aaaaaaaabbbb") {
		t.Fatalf("low diversity: got %+v", resLow)
	}

	// 6. Missing WSS listener in ingress mode -> FAIL
	cfgNoWSS := cfg
	cfgNoWSS.Listeners = []config.ListenerConfig{{Addr: ":80", Mode: config.ModeWS, Enabled: true}}
	if resNoWSS := checkOne(cfgNoWSS); resNoWSS.Status != StatusFAIL {
		t.Fatalf("missing WSS: got %+v", resNoWSS)
	}

	// 7. Portal port collision -> FAIL
	cfgCollide := cfg
	cfgCollide.Portal.Enabled = true
	cfgCollide.WebAdmin.ExposeViaIngress = false
	cfgCollide.WebAdmin.ListenAddr = cfg.Portal.ListenAddr
	if resCol := checkOne(cfgCollide); resCol.Status != StatusFAIL {
		t.Fatalf("port collision: got %+v", resCol)
	}
}
