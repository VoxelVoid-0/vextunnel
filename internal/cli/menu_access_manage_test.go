package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func TestMenuAccessManageUpdateHostsAndCertMismatchWarn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")

	certPath := filepath.Join(tmp, "old.crt")
	keyPath := filepath.Join(tmp, "old.key")
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "old-vpn.example.com")
	if err := os.WriteFile(certPath, []byte(certPEM+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	seedCfg := `{
  "listeners": [
    {"addr":":80","mode":"ws","enabled":true},
    {"addr":"0.0.0.0:443","mode":"wss","enabled":true,"tls_cert_file":"` + filepath.ToSlash(certPath) + `","tls_key_file":"` + filepath.ToSlash(keyPath) + `"}
  ],
  "hostkey_dir": "/tmp/hk",
  "db_path": "",
  "portal": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8088",
    "public_host": "old-vpn.example.com",
    "public_base_url": "https://sub1.example.com",
    "expose_via_ingress": false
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
			return nil, nil
		},
	}

	var out bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     runner,
		// 15 -> 3 (Update Domain or Sub Link URL Only), update VPN Host to new-vpn.example.com,
		// Enter to keep Sub Link URL, then open 15 again and back out ("0", "0") to inspect status header with mismatch [WARN].
		In: strings.NewReader(strings.Join([]string{
			"15",
			"3",
			"new-vpn.example.com",
			"",
			"15",
			"0",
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
		"1. Setup / Switch Access Mode (Direct IP, Let's Encrypt, Cloudflare CDN, Zero Trust)",
		"2. Change Listener Ports (1-Step WS / WSS Port Editor & 3X-UI Co-existence)",
		"3. Update Domain or Sub Link URL Only",
		"VPN Listeners : WS :80 (enabled) · WSS 0.0.0.0:443",
		"VPN Host [old-vpn.example.com]:",
		"Sub Link Base URL [https://sub1.example.com]:",
		"Updated VPN Host and Sub Link Base URL.",
		"[WARN] Active WSS cert",
		"does not cover new-vpn.example.com",
		"Cloudflare Checklist:",
		"sub1.example.com -> http://127.0.0.1:8088",
		"cloudflared=active",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.PublicHost != "new-vpn.example.com" ||
		updated.Portal.PublicBaseURL != "https://sub1.example.com" ||
		updated.Portal.ExposeViaIngress {
		t.Fatalf("unexpected portal config after host update: %+v", updated.Portal)
	}
}

func TestMenuAccessManageRotateWSSCertPreservesZeroTrust(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "certs")

	seedCfg := `{
  "listeners": [{"addr":":80","mode":"ws","enabled":true}],
  "hostkey_dir": "/tmp/hk",
  "db_path": "",
  "portal": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8088",
    "public_host": "vpn.newdomain.com",
    "public_base_url": "https://sub.newdomain.com",
    "expose_via_ingress": false
  }
}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(seedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	wildCert, wildKey := generateTestCertAndKeyPEM(t, "*.newdomain.com")
	var out bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		CertDir:    certDir,
		Runner: &scriptableRunner{
			fn: func(name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
					return []byte("active\n"), nil
				}
				return nil, nil
			},
		},
		In: strings.NewReader(strings.Join([]string{
			"15",
			"4", // Update SSL Certificates
			"",  // default port 443 (since no WSS yet)
			"",  // default domain vpn.newdomain.com
			"2",
			wildCert,
			wildKey,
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
	if strings.Contains(got, "BEGIN EC PRIVATE KEY") {
		t.Fatal("output leaked private key PEM")
	}
	if strings.Contains(got, "[WARN]") {
		t.Fatalf("unexpected cert mismatch warning for wildcard cert:\n%s", got)
	}
	if !strings.Contains(got, "Updated WSS TLS certificate for 0.0.0.0:443.") {
		t.Fatalf("missing cert rotation confirmation:\n%s", got)
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.ExposeViaIngress || updated.Portal.PublicBaseURL != "https://sub.newdomain.com" || updated.Portal.PublicHost != "vpn.newdomain.com" {
		t.Fatalf("Zero Trust portal settings must be preserved, got %+v", updated.Portal)
	}
	if !hasEnabledListenerMode(updated, config.ModeWSS) {
		t.Fatalf("expected enabled WSS listener, got %+v", updated.Listeners)
	}
}

func TestMenuAccessManageTunnelReplaceAndUninstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	writeTestConfigFile(t, cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	newTok := "eyJhIjoiOTg3NjU0MzIxMCIsInQiOiJuZXdfdHVubmVsX3Rva2VuXzEyMzQ1Njc4OTAifQ=="
	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "cloudflared" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	var out bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     runner,
		In: strings.NewReader(strings.Join([]string{
			// Replace tunnel token (15 -> 6 -> 1)
			"15", "6", "1", newTok,
			// Uninstall declined (15 -> 6 -> 2 -> n)
			"15", "6", "2", "n",
			// Uninstall confirmed (15 -> 6 -> 2 -> y)
			"15", "6", "2", "y",
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}

	got := out.String()
	if strings.Contains(got, newTok) {
		t.Fatal("output leaked cloudflared tunnel token")
	}
	for _, want := range []string{
		"Replaced cloudflared tunnel service cleanly.",
		"Cancelled.",
		"Uninstalled cloudflared service.",
		"Cloudflare Zero Trust Dashboard",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	if !runner.hasCall("cloudflared", "service", "uninstall") {
		t.Fatalf("expected cloudflared service uninstall call, got %+v", runner.calls)
	}
	if !runner.hasCall("cloudflared", "service", "install", newTok) {
		t.Fatalf("expected cloudflared service install call, got %+v", runner.calls)
	}
	_ = sysops.ErrInvalidInput
}
