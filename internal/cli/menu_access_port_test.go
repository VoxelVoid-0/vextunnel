package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func TestMenuAccessSingleDomainCustomPort8443(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "certs")

	oldCert := filepath.Join(tmp, "old.crt")
	oldKey := filepath.Join(tmp, "old.key")
	oldCertPEM, oldKeyPEM := generateTestCertAndKeyPEM(t, "old.example.com")
	if err := os.WriteFile(oldCert, []byte(oldCertPEM+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldKey, []byte(oldKeyPEM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-seed config with :80 ws and a stale 0.0.0.0:443 wss listener to verify clean replacement.
	seedCfg := `{"listeners":[{"addr":":80","mode":"ws","enabled":true},{"addr":"0.0.0.0:443","mode":"wss","enabled":true,"tls_cert_file":"` + filepath.ToSlash(oldCert) + `","tls_key_file":"` + filepath.ToSlash(oldKey) + `"}],"hostkey_dir":"/tmp/hk","db_path":""}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(seedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	initialCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load seed: %v", err)
	}

	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	script := strings.Join([]string{
		"15",
		"1", // Setup / Switch Access Mode
		"2", // Cloudflare CDN (Orange Cloud)
		"8443",
		"vpn.example.com",
		"1", // Cloudflare Origin PEM
		certPEM,
		keyPEM,
		"n",
		"0",
	}, "\n") + "\n"

	runner := &mockSysopsRunner{active: "active", enable: "enabled"}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     initialCfg,
		ConfigPath: cfgPath,
		CertDir:    certDir,
		Runner:     runner,
		In:         strings.NewReader(script),
		Out:        &out,
		Err:        &errBuf,
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"WSS / HTTPS Port [443] (CF CDN: 443, 2053, 2083, 2087, 2096, 8443):",
		"WSS Listener     : 0.0.0.0:8443",
		"https://vpn.example.com:8443/sub/<token>",
		"Option 14 -> 3 (Apply Firewall)",
		"TCP 8443",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load updated: %v", err)
	}
	if !updated.Portal.Enabled || !updated.Portal.ExposeViaIngress ||
		updated.Portal.PublicHost != "vpn.example.com" ||
		updated.Portal.PublicPort != 8443 ||
		updated.Portal.PublicBaseURL != "https://vpn.example.com:8443" {
		t.Fatalf("unexpected portal config: %+v", updated.Portal)
	}

	var wsCount, wssCount int
	var gotWSSAddr string
	for _, ln := range updated.Listeners {
		if ln.Mode == config.ModeWS {
			wsCount++
		}
		if ln.Mode == config.ModeWSS {
			wssCount++
			gotWSSAddr = ln.Addr
		}
	}
	if wsCount != 1 || wssCount != 1 || gotWSSAddr != "0.0.0.0:8443" {
		t.Fatalf("expected 1 ws (:80) and 1 wss (0.0.0.0:8443), got %+v", updated.Listeners)
	}
}

func TestMenuAccessSingleDomainDefaultPort443AndValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{raw: "", want: 443},
		{raw: "   ", want: 443},
		{raw: "443", want: 443},
		{raw: "2053", want: 2053},
		{raw: "8443", want: 8443},
		{raw: "1", want: 1},
		{raw: "65535", want: 65535},
		{raw: "0", wantErr: true},
		{raw: "-1", wantErr: true},
		{raw: "65536", wantErr: true},
		{raw: "abc", wantErr: true},
	} {
		got, err := parseWSSPort(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseWSSPort(%q) expected error, got %d", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parseWSSPort(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	if got := formatHTTPSBaseURL("vpn.example.com", 443); got != "https://vpn.example.com" {
		t.Fatalf("formatHTTPSBaseURL(443) = %q", got)
	}
	if got := formatHTTPSBaseURL("vpn.example.com", 8443); got != "https://vpn.example.com:8443" {
		t.Fatalf("formatHTTPSBaseURL(8443) = %q", got)
	}

	// Verify updating the primary WSS listener preserves :80 ws and secondary named WSS inbounds.
	preserved := upsertWSSListener([]config.ListenerConfig{
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
		{Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true, TLSCertFile: "/a.crt", TLSKeyFile: "/a.key"},
		{ID: "cf-2053", Addr: "0.0.0.0:2053", Mode: config.ModeWSS, Enabled: true, TLSCertFile: "/b.crt", TLSKeyFile: "/b.key"},
	}, 2083, "/c.crt", "/c.key")
	if len(preserved) != 3 || preserved[0].Addr != ":80" || preserved[1].Addr != "0.0.0.0:2083" ||
		preserved[2].ID != "cf-2053" || preserved[2].Addr != "0.0.0.0:2053" {
		t.Fatalf("expected primary WSS updated and secondary cf-2053 preserved, got: %+v", preserved)
	}

	// Verify invalid port aborts cleanly in menuAccessCloudflareCDN without modifying config.
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	writeTestConfigFile(t, cfgPath)
	var errOut bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		In:         strings.NewReader("15\n1\n2\n70000\n0\n"),
		Out:        &errOut,
		Err:        &bytes.Buffer{},
	}
	if err := app.RunCommand(context.Background(), nil); err != nil {
		t.Fatalf("RunCommand returned unexpected error: %v", err)
	}
	if !strings.Contains(errOut.String(), `Error: invalid WSS/HTTPS port "70000": must be between 1 and 65535`) {
		t.Fatalf("expected port validation error in output, got:\n%s", errOut.String())
	}
	after, loadErr := config.Load(cfgPath)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if after.Portal.PublicHost != "" || after.Portal.ExposeViaIngress {
		t.Fatalf("config should remain unchanged on invalid port, got %+v", after.Portal)
	}
}
