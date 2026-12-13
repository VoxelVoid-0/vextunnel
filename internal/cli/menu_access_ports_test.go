package cli

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func TestMenuAccessOneStepWSSPortChangeAndFirewallSync(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certPath := filepath.Join(tmp, "vpn.crt")
	keyPath := filepath.Join(tmp, "vpn.key")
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
  "portal": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8088",
    "public_host": "vpn.example.com",
    "public_port": 443,
    "public_base_url": "https://vpn.example.com",
    "expose_via_ingress": true
  }
}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(seedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "ufw" && len(args) > 0 && args[0] == "status" {
				return []byte("Status: active\n"), nil
			}
			return nil, nil
		},
	}

	var out bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		SystemdDir: filepath.Join(tmp, "systemd"),
		Runner:     runner,
		// 15 -> 2 (Change Listener Ports) -> 1 (Change WSS Port) -> 2053 -> 0 (exit)
		In:  strings.NewReader("15\n2\n1\n2053\n0\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}

	got := out.String()
	if strings.Contains(got, "Select SSL") || strings.Contains(got, "Certificate Domain") {
		t.Fatalf("1-step WSS port change must NOT re-ask SSL certs or domain:\n%s", got)
	}
	for _, want := range []string{
		"Applying config and verifying daemon health...",
		"Updated WSS listener port to 0.0.0.0:2053 (existing SSL certificate preserved).",
		"https://vpn.example.com:2053/sub/<token>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.PublicPort != 2053 || updated.Portal.PublicBaseURL != "https://vpn.example.com:2053" {
		t.Fatalf("expected Single-Domain PublicBaseURL updated to :2053, got %+v", updated.Portal)
	}
	wss := enabledWSSListeners(updated)
	if len(wss) != 1 || wss[0].Addr != "0.0.0.0:2053" || wss[0].TLSCertFile != filepath.ToSlash(certPath) || wss[0].TLSKeyFile != filepath.ToSlash(keyPath) {
		t.Fatalf("expected WSS listener at 2053 preserving cert/key, got %+v", wss)
	}
	if !runner.hasCall("ufw", "allow", "2053/tcp") {
		t.Fatalf("expected automatic ufw allow 2053/tcp sync, calls=%+v", runner.calls)
	}
}

func TestMenuAccessPort443ConflictSuggestsFreeCFPorts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "certs")
	writeTestConfigFile(t, cfgPath)

	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" && len(args) > 0 && args[len(args)-1] == ":443" {
				return []byte("LISTEN 0 4096 *:443 *:* users:((\"xray\",pid=4242,fd=12))\n"), nil
			}
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	var out bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		CertDir:    certDir,
		Runner:     runner,
		// 15 -> 1 (Mode Wizard) -> 2 (CF CDN) -> 443 (conflict!) -> 2053 (free!) -> normalized domain -> default PEM -> cert/key -> n (fw) -> 0
		In: strings.NewReader(strings.Join([]string{
			"15", "1", "2",
			"443",
			"2053",
			"https://VPN.Example.COM/",
			"",
			certPEM,
			keyPEM,
			"n",
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		`[CONFLICT] TCP port 443 is already in use by "xray" (PID 4242).`,
		"Suggested free Cloudflare HTTPS ports: 2053",
		"WSS Listener     : 0.0.0.0:2053",
		"https://vpn.example.com:2053/sub/<token>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.PublicHost != "vpn.example.com" || updated.Portal.PublicPort != 2053 || updated.Portal.PublicBaseURL != "https://vpn.example.com:2053" {
		t.Fatalf("unexpected updated portal config: %+v", updated.Portal)
	}
}

func TestMenuAccessZeroListenerGuardCancelNormalizationAndOfflineLogs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	writeTestConfigFile(t, cfgPath)

	// 1. Normalization & universal cancel helpers.
	if got := normalizeDomainInput("https://VPN.Example.COM/"); got != "vpn.example.com" {
		t.Fatalf("normalizeDomainInput = %q", got)
	}
	if got := normalizeBaseURLInput("sub.example.com/"); got != "https://sub.example.com" {
		t.Fatalf("normalizeBaseURLInput = %q", got)
	}
	appCancel := &App{Out: &bytes.Buffer{}}
	for _, tok := range []string{"0\n", "q\n", "cancel\n"} {
		if _, ok := appCancel.promptWithDefault(bufio.NewScanner(strings.NewReader(tok)), "Domain", "vpn.example.com", "old.com"); ok {
			t.Fatalf("promptWithDefault(%q) expected cancel (ok=false)", tok)
		}
	}

	// 2. Blocking disabling the last Plain WS listener (15 -> 2 -> 2 -> 2) & Zero Trust zero-listener guard.
	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "journalctl" {
				return []byte("2026-12-13T10:00:00Z vextunnel[99]: bind: address already in use\n"), nil
			}
			return nil, nil
		},
	}

	var out bytes.Buffer
	cfg := config.Default()
	cfg.AdminAPI.Enabled = true
	cfg.AdminAPI.SocketPath = filepath.Join(os.TempDir(), "vt-offline-test.sock")
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     runner,
		In: strings.NewReader(strings.Join([]string{
			// Try disabling last WS listener -> hard-blocked!
			"15", "2", "2", "2",
			// Zero Trust (15 -> 1 -> 3): decline WSS ("n"), decline plain-WS warning ("n") -> never saves!
			"15", "1", "3", "vpn.example.com", "sub.example.com", "", "n", "n",
			// Option 10 with offline admin.sock -> falls back to journalctl!
			"10",
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"cannot disable Plain WS: it is the last active VPN listener",
		"HTTPS/WSS is disabled — VPN clients will connect over plain HTTP WS port :80",
		"Daemon API offline — showing recent systemd journal logs:",
		"bind: address already in use",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	after, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !hasEnabledListenerMode(after, config.ModeWS) || after.Portal.PublicHost != "" {
		t.Fatalf("config should remain intact with WS enabled, got listeners=%+v portal=%+v", after.Listeners, after.Portal)
	}
	_ = sysops.ErrInvalidInput
}
