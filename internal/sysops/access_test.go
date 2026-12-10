package sysops

import (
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
)

func generateTestKeyPairPEM(t *testing.T, cn string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestValidateDomainAndCloudflaredToken(t *testing.T) {
	t.Parallel()

	for _, good := range []string{"vpn.example.com", "sub-01.my-host.co.uk", "a.io"} {
		if err := ValidateDomain(good); err != nil {
			t.Errorf("ValidateDomain(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"localhost",
		"1.2.3.4",
		"https://vpn.example.com",
		"vpn.example.com/sub",
		"vpn.example.com:443",
		"-bad.example.com",
		"bad-.example.com",
		".example.com",
		"example.com.",
		"bad..example.com",
		"vpn.example.123",
		"vpn.example.c",
		"bad host.com",
		"vpn.example.com\n",
	} {
		if err := ValidateDomain(bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateDomain(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	goodTok := "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eiJ9=="
	if err := ValidateCloudflaredToken(goodTok); err != nil {
		t.Errorf("ValidateCloudflaredToken(good) unexpected error: %v", err)
	}
	badSecret := "bad token with space secretXYZ1234567890"
	for _, bad := range []string{"", "short", "-flagtoken1234567890123", badSecret, "tok;id=12345678901234567"} {
		err := ValidateCloudflaredToken(bad)
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateCloudflaredToken(%q) err = %v, want ErrInvalidInput", bad, err)
		}
		if strings.Contains(err.Error(), badSecret) {
			t.Fatalf("error leaked raw token: %v", err)
		}
	}

	redacted := redactCommandArgs("cloudflared", []string{"service", "install", goodTok, "--token=abc", "--token", "xyz"})
	joined := strings.Join(redacted, " ")
	if strings.Contains(joined, goodTok) || strings.Contains(joined, "abc") || strings.Contains(joined, "xyz") {
		t.Fatalf("redactCommandArgs did not redact tokens: %q", joined)
	}
}

func TestSaveKeyPairAndInspectCertExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	certPEM, keyPEM := generateTestKeyPairPEM(t, "vpn.example.com", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	_, otherKeyPEM := generateTestKeyPairPEM(t, "other.example.com", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	expiredCertPEM, _ := generateTestKeyPairPEM(t, "expired.example.com", now.Add(-48*time.Hour), now.Add(-24*time.Hour))

	certDir := filepath.Join(t.TempDir(), "certs")
	if _, _, err := SaveKeyPair(certDir, "vpn.example.com", certPEM, otherKeyPEM); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("mismatched pair err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := SaveKeyPair(certDir, "vpn.example.com", []byte("corrupt"), keyPEM); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("corrupt cert err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := SaveKeyPair(certDir, "../evil", certPEM, keyPEM); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid domain err = %v, want ErrInvalidInput", err)
	}
	if _, err := os.Stat(filepath.Join(certDir, "vpn.example.com.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed SaveKeyPair must not write cert file, stat err=%v", err)
	}

	certPath, keyPath, err := SaveKeyPair(certDir, "VPN.EXAMPLE.COM", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}
	if filepath.Base(certPath) != "vpn.example.com.crt" || filepath.Base(keyPath) != "vpn.example.com.key" {
		t.Fatalf("unexpected paths: cert=%q key=%q", certPath, keyPath)
	}
	if err := ValidateKeyPairFiles(certPath, keyPath); err != nil {
		t.Fatalf("ValidateKeyPairFiles: %v", err)
	}

	notAfter, daysLeft, err := inspectCertExpiryAt(certPath, now)
	if err != nil {
		t.Fatalf("inspectCertExpiryAt: %v", err)
	}
	if !notAfter.Equal(now.Add(30*24*time.Hour)) || daysLeft != 30 {
		t.Fatalf("got notAfter=%v daysLeft=%d, want +30d / 30", notAfter, daysLeft)
	}

	expiredPath := filepath.Join(t.TempDir(), "expired.crt")
	if err := os.WriteFile(expiredPath, expiredCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, expDays, err := inspectCertExpiryAt(expiredPath, now); err != nil || expDays != -1 {
		t.Fatalf("expired cert got days=%d err=%v, want -1 / nil", expDays, err)
	}
}

func TestIssueLetsEncryptCertAndInstallCloudflared(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Missing certbot returns actionable apt/dnf instructions.
	missingCertbot := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "certbot" {
				return nil, ErrCommandNotFound
			}
			return nil, nil
		},
	}
	if _, _, err := IssueLetsEncryptCert(ctx, missingCertbot, "vpn.example.com", "", t.TempDir()); err == nil || !strings.Contains(err.Error(), "apt install -y certbot") {
		t.Fatalf("expected missing certbot instruction error, got %v", err)
	}

	// Happy path: active service stopped -> certbot certonly -> cert copied -> deploy hook -> service restarted.
	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "live")
	certDir := filepath.Join(tmp, "certs")
	hookPath := filepath.Join(tmp, "hooks", "vextunnel-cert-sync.sh")
	domain := "vpn.example.com"
	now := time.Now().UTC()
	certPEM, keyPEM := generateTestKeyPairPEM(t, domain, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "certbot" && len(args) > 0 && args[0] == "certonly" {
				d := filepath.Join(liveDir, domain)
				if err := os.MkdirAll(d, 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(d, "fullchain.pem"), certPEM, 0o644); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(d, "privkey.pem"), keyPEM, 0o600); err != nil {
					return nil, err
				}
			}
			return nil, nil
		},
	}

	certPath, keyPath, err := IssueLetsEncryptCertWithOptions(ctx, runner, LetsEncryptOptions{
		Domain:         domain,
		Email:          "ops@example.com",
		CertDir:        certDir,
		LiveDir:        liveDir,
		DeployHookPath: hookPath,
	})
	if err != nil {
		t.Fatalf("IssueLetsEncryptCertWithOptions: %v", err)
	}
	if err := ValidateKeyPairFiles(certPath, keyPath); err != nil {
		t.Fatalf("issued keypair invalid: %v", err)
	}
	hookBytes, err := os.ReadFile(hookPath)
	if err != nil || !strings.Contains(string(hookBytes), "set -euo pipefail") || !strings.Contains(string(hookBytes), "vextunnel") {
		t.Fatalf("unexpected deploy hook content (err=%v):\n%s", err, string(hookBytes))
	}

	var sawStop, sawCertonly, sawRestart bool
	for _, c := range runner.calls {
		if c.name == "systemctl" && len(c.args) >= 2 && c.args[0] == "stop" {
			sawStop = true
		}
		if c.name == "certbot" && len(c.args) > 0 && c.args[0] == "certonly" {
			sawCertonly = true
		}
		if c.name == "systemctl" && len(c.args) >= 2 && c.args[0] == "restart" {
			sawRestart = true
		}
	}
	if !sawStop || !sawCertonly || !sawRestart {
		t.Fatalf("missing expected lifecycle calls: stop=%v certonly=%v restart=%v", sawStop, sawCertonly, sawRestart)
	}

	// Failure in certbot still triggers deferred restart so VPN never stays down.
	failCertRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "certbot" && len(args) > 0 && args[0] == "certonly" {
				return []byte("challenge failed"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	if _, _, err := IssueLetsEncryptCertWithOptions(ctx, failCertRunner, LetsEncryptOptions{
		Domain:         domain,
		CertDir:        certDir,
		LiveDir:        liveDir,
		DeployHookPath: hookPath,
	}); err == nil {
		t.Fatal("expected certbot error")
	}
	recovered := false
	for _, c := range failCertRunner.calls {
		if c.name == "systemctl" && len(c.args) >= 2 && c.args[0] == "restart" {
			recovered = true
		}
	}
	if !recovered {
		t.Fatal("expected deferred systemctl restart after certbot failure")
	}

	// InstallCloudflaredTunnel: missing binary + token redaction on error + success.
	missingCF := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "cloudflared" {
				return nil, ErrCommandNotFound
			}
			return nil, nil
		},
	}
	tok := "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJzZWNyZXRfdG9rZW5fOTg3NjU0MzIxMCJ9=="
	if err := InstallCloudflaredTunnel(ctx, missingCF, tok); err == nil || !strings.Contains(err.Error(), "pkg.cloudflare.com") {
		t.Fatalf("expected missing cloudflared instructions, got %v", err)
	}
	errCF := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "cloudflared" && len(args) > 0 && args[0] == "service" {
				return nil, errors.New("failed with " + tok)
			}
			return nil, nil
		},
	}
	err = InstallCloudflaredTunnel(ctx, errCF, tok)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("InstallCloudflaredTunnel error leaked token or was nil: %v", err)
	}
	okCF := &mockRunner{}
	if err := InstallCloudflaredTunnel(ctx, okCF, tok); err != nil {
		t.Fatalf("InstallCloudflaredTunnel success path failed: %v", err)
	}
}
