package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func generateTestCertAndKeyPEM(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(45 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return strings.TrimSpace(certPEM), strings.TrimSpace(keyPEM)
}

func writeTestConfigFile(t *testing.T, path string) {
	t.Helper()
	raw := `{"listeners":[{"addr":":80","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk","db_path":""}` + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func TestMenuAccessSetupSingleDomainPEM(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "certs")
	writeTestConfigFile(t, cfgPath)

	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	script := strings.Join([]string{
		"15",
		"1", // Setup / Switch Access Mode
		"2", // Cloudflare CDN (Orange Cloud)
		"",  // default WSS port 443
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
		Config:     config.Default(),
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
		"15) Domain, SSL & Access Setup",
		"VexTunnel › Monitor & Operations › Domain, SSL & Access Setup",
		"Configured Cloudflare CDN HTTPS mode for vpn.example.com.",
		"https://vpn.example.com/sub/<token>",
		"404 to browsers",
		"Option 14 -> 3 (Apply Firewall)",
		"TCP 443",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\nOutput:\n%s", want, got)
		}
	}
	if strings.Contains(got, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("output must not print private key contents")
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if !updated.Portal.Enabled || !updated.Portal.ExposeViaIngress ||
		updated.Portal.PublicHost != "vpn.example.com" ||
		updated.Portal.PublicPort != 443 ||
		updated.Portal.PublicBaseURL != "https://vpn.example.com" {
		t.Fatalf("unexpected portal config: %+v", updated.Portal)
	}
	var hasWS, hasWSS bool
	for _, ln := range updated.Listeners {
		if ln.Enabled && ln.Mode == config.ModeWS && ln.Addr == ":80" {
			hasWS = true
		}
		if ln.Enabled && ln.Mode == config.ModeWSS && ln.Addr == "0.0.0.0:443" {
			hasWSS = true
		}
	}
	if !hasWS || !hasWSS {
		t.Fatalf("expected both ws :80 and wss 0.0.0.0:443 listeners, got %+v", updated.Listeners)
	}
}

func TestMenuAccessSetupCloudflareZeroTrustAndIPOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	writeTestConfigFile(t, cfgPath)

	// 1. Mode 3: Cloudflare Zero Trust config-only (blank token, decline WSS, confirm plain WS).
	runner := &mockSysopsRunner{active: "active", enable: "enabled"}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		Runner:     runner,
		In: strings.NewReader(strings.Join([]string{
			"15",
			"1",
			"3",
			"vpn.example.com",
			"https://sub.example.com/",
			"",
			"n", // decline WSS
			"y", // confirm plain WS :80 only
			"n", // decline firewall apply
			"0",
		}, "\n") + "\n"),
		Out: &out,
		Err: &errBuf,
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand ZT: %v", err)
	}
	gotZT := out.String()
	if !strings.Contains(gotZT, "sub.example.com -> http://127.0.0.1:8088") {
		t.Fatalf("ZT output missing mapping reminder:\n%s", gotZT)
	}
	cfgZT, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfgZT.Portal.ExposeViaIngress || cfgZT.Portal.PublicHost != "vpn.example.com" || cfgZT.Portal.PublicBaseURL != "https://sub.example.com" {
		t.Fatalf("unexpected ZT portal config: %+v", cfgZT.Portal)
	}

	// 2. Mode 3 Option 1 (Direct HTTP on IP, removing stale WSS listener) then Option 2 (Localhost Only).
	certPath := filepath.Join(tmp, "old.crt")
	keyPath := filepath.Join(tmp, "old.key")
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "old.example.com")
	if err := os.WriteFile(certPath, []byte(certPEM+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgZT.Listeners = append(cfgZT.Listeners, config.ListenerConfig{
		Addr:        "0.0.0.0:443",
		Mode:        config.ModeWSS,
		Enabled:     true,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
	})
	app.Config = cfgZT

	// Pre-seed config file with WSS listener as well.
	cfgWithWSS := `{"listeners":[{"addr":":80","mode":"ws","enabled":true},{"addr":"0.0.0.0:443","mode":"wss","enabled":true,"tls_cert_file":"` + filepath.ToSlash(certPath) + `","tls_key_file":"` + filepath.ToSlash(keyPath) + `"}],"hostkey_dir":"/tmp/hk","db_path":""}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgWithWSS), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	app.In = strings.NewReader(strings.Join([]string{
		"15",
		"1",
		"4",
		"203.0.113.10",
		"", // default WS port 80
		"1",
		"y", // remove stale WSS
		"n", // decline firewall
		"15",
		"1",
		"4",
		"", // keep IPv4
		"", // default WS port 80
		"2",
		"n", // decline firewall
		"0",
	}, "\n") + "\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand IP-Only: %v", err)
	}
	gotIP := out.String()
	for _, want := range []string{
		"Configured Direct HTTP mode: http://203.0.113.10/sub/<token>",
		"Configured Localhost-Only portal mode (127.0.0.1:8088).",
		"cloudflared tunnel --url http://127.0.0.1:8088",
	} {
		if !strings.Contains(gotIP, want) {
			t.Errorf("IP-only output missing %q\nOutput:\n%s", want, gotIP)
		}
	}
	cfgFinal, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfgFinal.Portal.ExposeViaIngress || cfgFinal.Portal.PublicBaseURL != "http://127.0.0.1:8088" || cfgFinal.Portal.PublicHost != "203.0.113.10" {
		t.Fatalf("unexpected final IP-only config: %+v", cfgFinal.Portal)
	}
	if detectAccessMode(cfgFinal) != "Localhost Only" {
		t.Fatalf("detectAccessMode = %q, want Localhost Only", detectAccessMode(cfgFinal))
	}
	if sub := cfgFinal.Portal.SubURL("abcdef0123456789abcdef0123456789"); sub != "http://127.0.0.1:8088/sub/abcdef0123456789abcdef0123456789" {
		t.Fatalf("Localhost-Only SubURL must not point to public IP, got %q", sub)
	}
	if hasEnabledListenerMode(cfgFinal, config.ModeWSS) {
		t.Fatalf("expected stale WSS listener to be removed, got %+v", cfgFinal.Listeners)
	}
}

func TestReadPEMBlockCancelAndMismatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		input        string
		expectedKind string
		wantCancel   bool
		wantSub      string
	}{
		{
			name:         "cancel keyword",
			input:        "-----BEGIN CERTIFICATE-----\ncancel\n",
			expectedKind: "CERTIFICATE",
			wantCancel:   true,
		},
		{
			name:         "q keyword",
			input:        "q\n",
			expectedKind: "CERTIFICATE",
			wantCancel:   true,
		},
		{
			name:         "0 keyword",
			input:        "0\n",
			expectedKind: "PRIVATE KEY",
			wantCancel:   true,
		},
		{
			name:         "EOF without END",
			input:        "-----BEGIN CERTIFICATE-----\nMIIB",
			expectedKind: "CERTIFICATE",
			wantCancel:   true,
		},
		{
			name:         "private key pasted at certificate prompt",
			input:        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n",
			expectedKind: "CERTIFICATE",
			wantSub:      "detected PRIVATE KEY instead of CERTIFICATE — paste the Origin Certificate PEM first",
		},
		{
			name:         "RSA private key pasted at certificate prompt",
			input:        "-----BEGIN RSA PRIVATE KEY-----\n",
			expectedKind: "CERTIFICATE",
			wantSub:      "detected PRIVATE KEY instead of CERTIFICATE",
		},
		{
			name:         "EC private key pasted at certificate prompt",
			input:        "-----BEGIN EC PRIVATE KEY-----\n",
			expectedKind: "CERTIFICATE",
			wantSub:      "detected PRIVATE KEY instead of CERTIFICATE",
		},
		{
			name:         "END private key line at certificate prompt",
			input:        "-----END PRIVATE KEY-----\n",
			expectedKind: "CERTIFICATE",
			wantSub:      "detected PRIVATE KEY instead of CERTIFICATE",
		},
		{
			name:         "certificate pasted at private key prompt",
			input:        "-----BEGIN CERTIFICATE-----\n",
			expectedKind: "PRIVATE KEY",
			wantSub:      "detected CERTIFICATE instead of PRIVATE KEY",
		},
		{
			name:         "oversized PEM rejected",
			input:        "-----BEGIN CERTIFICATE-----\n" + strings.Repeat(strings.Repeat("A", 64)+"\n", 1050),
			expectedKind: "CERTIFICATE",
			wantSub:      "exceeds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sc := bufio.NewScanner(strings.NewReader(tc.input))
			_, err := readPEMBlock(sc, tc.expectedKind)
			if tc.wantCancel {
				if !errors.Is(err, ErrCancelled) {
					t.Fatalf("got err = %v, want ErrCancelled", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("got err = %v, want substring %q", err, tc.wantSub)
			}
		})
	}
}
