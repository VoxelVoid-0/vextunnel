package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestDoctorVLESSConfigChecks(t *testing.T) {
	t.Parallel()

	var rDisabled DoctorReport
	cfg := config.Default()
	checkVLESSConfig(&rDisabled, cfg)
	if rDisabled.Passed != 1 || rDisabled.Failed != 0 || rDisabled.Warned != 0 {
		t.Fatalf("disabled VLESS check unexpected: %+v", rDisabled)
	}

	var rMissingWSS DoctorReport
	cfg.VLESS.Enabled = true
	cfg.Listeners = []config.ListenerConfig{{Addr: ":80", Mode: config.ModeWS, Enabled: true}}
	checkVLESSConfig(&rMissingWSS, cfg)
	if rMissingWSS.Failed != 1 {
		t.Fatalf("expected FAIL when TLS VLESS has no WSS listener: %+v", rMissingWSS)
	}

	var rPlainWSOnlyWarn DoctorReport
	cfg.VLESS.AllowWSPlain = true
	checkVLESSConfig(&rPlainWSOnlyWarn, cfg)
	if rPlainWSOnlyWarn.Warned != 1 || rPlainWSOnlyWarn.Failed != 0 {
		t.Fatalf("expected WARN for WS-only setup when allow_ws_plain=true: %+v", rPlainWSOnlyWarn)
	}

	var rPlainNoWSListener DoctorReport
	cfgNoWS := cfg
	cfgNoWS.Listeners = []config.ListenerConfig{{Addr: ":80", Mode: config.ModeWS, Enabled: true, Protocols: []string{config.ProtoSSH}}}
	checkVLESSConfig(&rPlainNoWSListener, cfgNoWS)
	if rPlainNoWSListener.Failed != 1 {
		t.Fatalf("expected FAIL when no enabled listener allows any enabled VLESS transport: %+v", rPlainNoWSListener)
	}

	var rPlainWarn DoctorReport
	cfg.Listeners = append(cfg.Listeners, config.ListenerConfig{Addr: ":443", Mode: config.ModeWSS, Enabled: true})
	checkVLESSConfig(&rPlainWarn, cfg)
	if rPlainWarn.Warned != 1 {
		t.Fatalf("expected WARN when allow_ws_plain=true: %+v", rPlainWarn)
	}

	var rPass DoctorReport
	cfg.VLESS.AllowWSPlain = false
	checkVLESSConfig(&rPass, cfg)
	if rPass.Passed != 1 || rPass.Warned != 0 || rPass.Failed != 0 {
		t.Fatalf("expected PASS for TLS VLESS with WSS listener: %+v", rPass)
	}
}

func TestCLIUsersVLESSFlagsDetailAndAccessMenu(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certPath := filepath.Join(tmp, "wss.crt")
	keyPath := filepath.Join(tmp, "wss.key")
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	_ = os.WriteFile(certPath, []byte(certPEM+"\n"), 0o644)
	_ = os.WriteFile(keyPath, []byte(keyPEM+"\n"), 0o600)

	seedCfg := `{
  "listeners": [
    {"addr": ":80", "mode": "ws", "enabled": true},
    {"addr": "0.0.0.0:443", "mode": "wss", "enabled": true, "tls_cert_file": "` + filepath.ToSlash(certPath) + `", "tls_key_file": "` + filepath.ToSlash(keyPath) + `"}
  ],
  "hostkey_dir": "/tmp/hk",
  "db_path": "",
  "portal": {"enabled": true, "listen_addr": "127.0.0.1:8088", "public_host": "vpn.example.com"}
}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(seedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	app := &App{
		Config:     loadedCfg,
		ConfigPath: cfgPath,
		Client:     env.client,
		Runner: &scriptableRunner{
			fn: func(name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
					return []byte("active\n"), nil
				}
				return nil, nil
			},
		},
		In: strings.NewReader(strings.Join([]string{
			"15", "4", "4",
			"y",        // Enable VLESS
			"/customv", // WS Path
			"y",        // TCP+TLS
			"y",        // WS+TLS
			"n",        // Allow plain WS
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &bytes.Buffer{},
		Now: func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) },
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("interactive VLESS menu error: %v", err)
	}
	if !strings.Contains(out.String(), "Updated VLESS Engine: enabled (path=/customv, tcp+tls=on, ws+tls=on)") {
		t.Fatalf("missing VLESS menu confirmation:\n%s", out.String())
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.VLESS.Enabled || reloaded.VLESS.WSPath != "/customv" || !reloaded.VLESS.AllowTCPTLS || !reloaded.VLESS.AllowWSTLS || reloaded.VLESS.AllowWSPlain {
		t.Fatalf("unexpected persisted VLESS config: %+v", reloaded.VLESS)
	}

	// Non-interactive users create with -protocols vless_tcp,vless_ws -group vip (no SSH password generated).
	out.Reset()
	if err := app.RunCommand(ctx, []string{
		"users", "create", "-username", "vless_cli_user", "-protocols", "vless_tcp,vless_ws", "-group", "vip", "-quota-gb", "5",
	}); err != nil {
		t.Fatalf("users create vless-only: %v", err)
	}
	detailOut := out.String()
	if strings.Contains(detailOut, "Generated Password") {
		t.Fatalf("VLESS-only user create should not print Generated Password:\n%s", detailOut)
	}
	if !strings.Contains(detailOut, "vless_tcp, vless_ws") || !strings.Contains(detailOut, "VLESS UUID:") {
		t.Fatalf("WriteUserDetail missing Protocols or VLESS UUID:\n%s", detailOut)
	}

	// Update protocols via CLI flag.
	out.Reset()
	if err := app.RunCommand(ctx, []string{
		"users", "update", "-protocols", "ssh,vless_ws", "-group", "combo", "vless_cli_user",
	}); err != nil {
		t.Fatalf("users update protocols: %v", err)
	}
	if !strings.Contains(out.String(), "ssh, vless_ws") {
		t.Fatalf("users update output missing updated protocols:\n%s", out.String())
	}

	// Verify WriteUserDetail start_after_first_use pending expiry text and ActiveDevices/streams display.
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	pendingUser := adminapi.UserResponse{
		Username:           "pending_u",
		UUID:               "550e8400-e29b-41d4-a716-446655440000",
		Protocols:          []string{store.ProtoVLESSTCP},
		Status:             "active",
		ActiveDevices:      1,
		ActiveSessions:     24,
		MaxDevices:         2,
		StartAfterFirstUse: true,
		ExpiryDays:         30,
	}
	var detailBuf bytes.Buffer
	WriteUserDetail(&detailBuf, reloaded, &pendingUser, now)
	if !strings.Contains(detailBuf.String(), "starts on first connect (30d)") {
		t.Fatalf("missing pending first-use expiry in WriteUserDetail:\n%s", detailBuf.String())
	}
	if !strings.Contains(detailBuf.String(), "1 active / 2 max (streams: 24)") {
		t.Fatalf("missing active devices/streams display in WriteUserDetail:\n%s", detailBuf.String())
	}

	var plainTbl, tuiTbl bytes.Buffer
	WriteUsersTable(&plainTbl, reloaded, []adminapi.UserResponse{pendingUser}, now)
	if !strings.Contains(plainTbl.String(), "1/2") || strings.Contains(plainTbl.String(), "24/2") || !strings.Contains(plainTbl.String(), "1st-use (30d)") {
		t.Fatalf("unexpected WriteUsersTable output:\n%s", plainTbl.String())
	}
	WriteUsersTableTUIWithWidth(&tuiTbl, reloaded, []adminapi.UserResponse{pendingUser}, now, 100)
	if !strings.Contains(tuiTbl.String(), "1/2") || strings.Contains(tuiTbl.String(), "24/2") || !strings.Contains(tuiTbl.String(), "1st-use (30d)") {
		t.Fatalf("unexpected WriteUsersTableTUI output:\n%s", tuiTbl.String())
	}
}
