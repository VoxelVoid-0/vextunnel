package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func writeSANTestCertPair(t *testing.T, dir, prefix string, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+".crt")
	keyPath := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("placeholder-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestDoctorMultiInboundTLSSANAndOrphanedBindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	hostKeyDir := filepath.Join(tmp, "hostkeys")
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	// Cert covers vpn.example.com ONLY (does NOT cover cdn.other.example.com).
	certPath, keyPath := writeSANTestCertPair(t, tmp, "primary", []string{"vpn.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))

	dbPath := filepath.Join(tmp, "vextunnel.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.User{
		Username:        "orphan_user",
		PasswordHash:    "$argon2id$v=19$m=65536,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		SubToken:        "abcdef0123456789abcdef0123456789",
		AllowedInbounds: "removed-inbound",
		MaxDevices:      1,
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if _, err := st.CreatePlan(ctx, store.UserPlan{
		Name:            "Disabled Only Plan",
		MaxDevices:      1,
		Protocols:       store.ProtoSSH,
		AllowedInbounds: "disabled-2087",
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.HostKeyDir = hostKeyDir
	cfg.DBPath = dbPath
	cfg.AdminAPI.Enabled = false
	cfg.Portal.PublicHost = "vpn.example.com"
	cfg.Listeners = []config.ListenerConfig{
		{
			ID:          "wss-443",
			Addr:        "0.0.0.0:443",
			Mode:        config.ModeWSS,
			Enabled:     true,
			TLSCertFile: certPath,
			TLSKeyFile:  keyPath,
		},
		{
			// Secondary WSS inherits primary cert, overrides SNI to mismatched hostname!
			ID:      "cf-2053",
			Addr:    "0.0.0.0:2053",
			Mode:    config.ModeWSS,
			Enabled: true,
			SNI:     "cdn.other.example.com",
		},
		{
			ID:      "disabled-2087",
			Addr:    "0.0.0.0:2087",
			Mode:    config.ModeWSS,
			Enabled: false,
		},
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(cfgPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := staticRunner{fn: func(name string, args ...string) ([]byte, error) { return nil, nil }}
	det := &sysops.Detector{Runner: runner, OS: "windows", Arch: "amd64"}
	report := RunDoctor(ctx, DoctorOptions{
		ConfigPath: cfgPath,
		Runner:     runner,
		Detector:   det,
		Now:        func() time.Time { return now },
	})

	byName := make(map[string]CheckResult, len(report.Checks))
	for _, c := range report.Checks {
		byName[c.Name] = c
	}

	// 1. Both enabled WSS inbounds checked by ID (including inherited cert on cf-2053).
	if chk, ok := byName["tls_inbound_wss-443"]; !ok || chk.Status != StatusPASS {
		t.Fatalf("expected tls_inbound_wss-443 PASS, got %+v (ok=%v)", chk, ok)
	}
	if chk, ok := byName["tls_inbound_cf-2053"]; !ok || chk.Status != StatusPASS {
		t.Fatalf("expected inherited tls_inbound_cf-2053 PASS, got %+v (ok=%v)", chk, ok)
	}

	// 2. Per-inbound TLS SAN did NOT stop after wss-443 passed; it caught cf-2053's mismatched EffectiveSNI.
	if chk, ok := byName["tls_hostname"]; !ok || chk.Status != StatusWARN ||
		!strings.Contains(chk.Summary, "cf-2053") || !strings.Contains(chk.Summary, "cdn.other.example.com") {
		t.Fatalf("expected tls_hostname WARN naming cf-2053 and cdn.other.example.com, got %+v (ok=%v)", chk, ok)
	}

	// 3. SQLite inbound_bindings check warns about both orphan_user and Disabled Only Plan.
	if chk, ok := byName["inbound_bindings"]; !ok || chk.Status != StatusWARN ||
		!strings.Contains(chk.Summary, "orphan_user") || !strings.Contains(chk.Summary, "Disabled Only Plan") {
		t.Fatalf("expected inbound_bindings WARN listing orphan_user and Disabled Only Plan, got %+v (ok=%v)", chk, ok)
	}
}

func TestMenuOption15MultiInboundAddAndDeleteWithUFWPrompt(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath, cfg, _, _ := seedMultiInboundConfig(t, tmp)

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
		// 15 -> 7 (Manage Named Inbounds) -> 1 (Add) -> game-8443 -> 1 (wss) -> 8443 -> Gaming -> vless_ws,ssh -> /game -> "" -> "" -> y (inherit cert) -> 1 (direct egress) -> y (apply fw)
		// 15 -> 7 -> 4 (Delete) -> game-8443 -> y (confirm delete) -> y (apply fw) -> y (prune UFW 8443)
		// 0 (exit)
		In: strings.NewReader(strings.Join([]string{
			"15", "7", "1",
			"game-8443",
			"1",
			"8443",
			"Gaming",
			"vless_ws,ssh",
			"/game",
			"",
			"",
			"y",
			"1",
			"y",
			"15", "7", "4",
			"game-8443",
			"y",
			"y",
			"y",
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand TUI Option 15 -> 7: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"Added inbound game-8443",
		"Removed inbound game-8443",
		"Remove vacated TCP port 8443 from UFW?",
		"Pruned vacated UFW rule for TCP 8443.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("TUI output missing %q\nOutput:\n%s", want, got)
		}
	}
	if !runner.hasCall("ufw", "allow", "8443/tcp") {
		t.Fatalf("expected ufw allow 8443/tcp, calls=%+v", runner.calls)
	}
	if !runner.hasCall("ufw", "delete", "allow", "8443/tcp") {
		t.Fatalf("expected ufw delete allow 8443/tcp, calls=%+v", runner.calls)
	}
}

func TestDoctorWARPEgressChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	privKey, pubKey, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	const (
		secretAccessToken = "super-secret-warp-access-token-987654"
		secretLicenseKey  = "ABCD1234-EFGH5678-IJKL9012"
	)

	runCase := func(t *testing.T, listeners []config.ListenerConfig, seedWARP *warp.Config) DoctorReport {
		t.Helper()
		tmp := t.TempDir()
		hostKeyDir := filepath.Join(tmp, "hostkeys")
		if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(tmp, "vextunnel.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if seedWARP != nil {
			raw, err := json.Marshal(seedWARP)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			if err := st.UpsertSetting(ctx, warp.SettingKey, string(raw)); err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		cfg := config.Default()
		cfg.HostKeyDir = hostKeyDir
		cfg.DBPath = dbPath
		cfg.AdminAPI.Enabled = false
		cfg.Listeners = listeners

		rawCfg, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(tmp, "config.json")
		if err := os.WriteFile(cfgPath, append(rawCfg, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		runner := staticRunner{fn: func(name string, args ...string) ([]byte, error) { return nil, nil }}
		det := &sysops.Detector{Runner: runner, OS: "windows", Arch: "amd64"}
		return RunDoctor(ctx, DoctorOptions{
			ConfigPath: cfgPath,
			Runner:     runner,
			Detector:   det,
			Now:        func() time.Time { return now },
		})
	}

	findCheck := func(r DoctorReport, name string) (CheckResult, bool) {
		for _, c := range r.Checks {
			if c.Name == name {
				return c, true
			}
		}
		return CheckResult{}, false
	}

	t.Run("no warp config and no warp inbounds emits zero noise", func(t *testing.T) {
		t.Parallel()
		rep := runCase(t, []config.ListenerConfig{
			{ID: "ws-80", Addr: ":80", Mode: config.ModeWS, Enabled: true},
		}, nil)
		if chk, ok := findCheck(rep, "warp_egress"); ok {
			t.Fatalf("expected no warp_egress check when unused, got %+v", chk)
		}
	})

	t.Run("enabled warp inbound with unconfigured warp fails closed", func(t *testing.T) {
		t.Parallel()
		rep := runCase(t, []config.ListenerConfig{
			{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
		}, nil)
		chk, ok := findCheck(rep, "warp_egress")
		if !ok || chk.Status != StatusFAIL || !strings.Contains(chk.Summary, "ws-warp") || !strings.Contains(chk.Summary, "fail-closed") {
			t.Fatalf("expected warp_egress FAIL for unconfigured ws-warp, got %+v (ok=%v)", chk, ok)
		}
	})

	t.Run("enabled warp inbound with disabled warp fails closed", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled:       false,
			RoutingMode:   warp.RoutingModeInbounds,
			Source:        warp.SourceManaged,
			PrivateKey:    privKey,
			PublicKey:     pubKey,
			PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint:      warp.DefaultEndpoint,
			IPv4:          warp.DefaultLocalIPv4,
			MTU:           warp.DefaultMTU,
		}
		rep := runCase(t, []config.ListenerConfig{
			{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
		}, wcfg)
		chk, ok := findCheck(rep, "warp_egress")
		if !ok || chk.Status != StatusFAIL || !strings.Contains(chk.Summary, "ws-warp") || !strings.Contains(chk.Summary, "disabled") {
			t.Fatalf("expected warp_egress FAIL for disabled warp, got %+v (ok=%v)", chk, ok)
		}
	})

	t.Run("configured disabled warp with zero warp inbounds passes idle", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled:       false,
			RoutingMode:   warp.RoutingModeInbounds,
			Source:        warp.SourceManaged,
			PrivateKey:    privKey,
			PublicKey:     pubKey,
			PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint:      warp.DefaultEndpoint,
			IPv4:          warp.DefaultLocalIPv4,
			MTU:           warp.DefaultMTU,
		}
		rep := runCase(t, []config.ListenerConfig{
			{ID: "ws-80", Addr: ":80", Mode: config.ModeWS, Enabled: true},
		}, wcfg)
		chk, ok := findCheck(rep, "warp_egress")
		if !ok || chk.Status != StatusPASS || !strings.Contains(chk.Summary, "0 MiB idle") {
			t.Fatalf("expected warp_egress PASS idle, got %+v (ok=%v)", chk, ok)
		}
	})

	t.Run("configured enabled warp passes with zero secret leakage", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled:       true,
			RoutingMode:   warp.RoutingModeAIStreaming,
			Source:        warp.SourceManaged,
			DeviceID:      "dev-1234567890abcdef",
			AccessToken:   secretAccessToken,
			LicenseKey:    secretLicenseKey,
			PrivateKey:    privKey,
			PublicKey:     pubKey,
			PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint:      warp.DefaultEndpoint,
			IPv4:          warp.DefaultLocalIPv4,
			MTU:           warp.DefaultMTU,
		}
		rep := runCase(t, []config.ListenerConfig{
			{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
		}, wcfg)
		chk, ok := findCheck(rep, "warp_egress")
		if !ok || chk.Status != StatusPASS {
			t.Fatalf("expected warp_egress PASS, got %+v (ok=%v)", chk, ok)
		}
		for _, want := range []string{"mode=ai_streaming", "endpoint=" + warp.DefaultEndpoint, "warp_inbounds=ws-warp"} {
			if !strings.Contains(chk.Summary, want) {
				t.Errorf("warp_egress summary missing %q: %q", want, chk.Summary)
			}
		}

		var rendered bytes.Buffer
		WriteDoctorReport(&rendered, rep)
		fullOutput := rendered.String()
		for _, secret := range []string{privKey, secretAccessToken, secretLicenseKey} {
			if strings.Contains(fullOutput, secret) {
				t.Fatalf("secret %q leaked in doctor output:\n%s", secret, fullOutput)
			}
		}
	})
}
