package sysops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertMatchesHostname(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	exactPEM, _ := generateTestKeyPairPEM(t, "vpn.example.com", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	exactPath := filepath.Join(dir, "exact.crt")
	if err := os.WriteFile(exactPath, exactPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	wildPEM, _ := generateTestKeyPairPEM(t, "*.example.com", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	wildPath := filepath.Join(dir, "wild.crt")
	if err := os.WriteFile(wildPath, wildPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	corruptPath := filepath.Join(dir, "corrupt.crt")
	if err := os.WriteFile(corruptPath, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}

	if ok, err := CertMatchesHostname(exactPath, "vpn.example.com"); err != nil || !ok {
		t.Fatalf("exact match = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := CertMatchesHostname(exactPath, "other.example.com"); err != nil || ok {
		t.Fatalf("exact mismatch = (%v, %v), want (false, nil)", ok, err)
	}

	if ok, err := CertMatchesHostname(wildPath, "vpn.example.com"); err != nil || !ok {
		t.Fatalf("wildcard match = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := CertMatchesHostname(wildPath, "a.b.example.com"); err != nil || ok {
		t.Fatalf("wildcard multi-level mismatch = (%v, %v), want (false, nil)", ok, err)
	}

	if ok, err := CertMatchesHostname(corruptPath, "vpn.example.com"); err == nil || ok {
		t.Fatalf("corrupt cert = (%v, %v), want (false, non-nil)", ok, err)
	}
	if ok, err := CertMatchesHostname(filepath.Join(dir, "missing.crt"), "vpn.example.com"); err == nil || ok {
		t.Fatalf("missing cert = (%v, %v), want (false, non-nil)", ok, err)
	}
	if ok, err := CertMatchesHostname(exactPath, "   "); !errors.Is(err, ErrInvalidInput) || ok {
		t.Fatalf("empty host = (%v, %v), want (false, ErrInvalidInput)", ok, err)
	}
}

func TestUninstallAndReplaceCloudflaredTunnel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	missingRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "cloudflared" {
				return nil, ErrCommandNotFound
			}
			return nil, nil
		},
	}
	if err := UninstallCloudflaredTunnel(ctx, missingRunner); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing cloudflared error, got %v", err)
	}
	if IsCloudflaredServiceActive(ctx, missingRunner) {
		t.Fatal("expected IsCloudflaredServiceActive=false when not active")
	}

	// Uninstall happy path + IsCloudflaredServiceActive=true.
	activeRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "cloudflared" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}
	if !IsCloudflaredServiceActive(ctx, activeRunner) {
		t.Fatal("expected IsCloudflaredServiceActive=true")
	}
	if err := UninstallCloudflaredTunnel(ctx, activeRunner); err != nil {
		t.Fatalf("UninstallCloudflaredTunnel: %v", err)
	}
	var sawUninstall bool
	for _, c := range activeRunner.calls {
		if c.name == "cloudflared" && len(c.args) == 2 && c.args[0] == "service" && c.args[1] == "uninstall" {
			sawUninstall = true
		}
	}
	if !sawUninstall {
		t.Fatalf("expected cloudflared service uninstall call, got %+v", activeRunner.calls)
	}

	// InstallCloudflaredTunnel auto-uninstalls active service before installing new token.
	tok := "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJzZWNyZXRfdG9rZW5fMTIzNDU2Nzg5MCJ9=="
	replaceRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "cloudflared" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}
	if err := InstallCloudflaredTunnel(ctx, replaceRunner, tok); err != nil {
		t.Fatalf("InstallCloudflaredTunnel replace: %v", err)
	}
	var ops []string
	for _, c := range replaceRunner.calls {
		if c.name == "cloudflared" && len(c.args) >= 2 && c.args[0] == "service" {
			ops = append(ops, c.args[1])
		}
	}
	if len(ops) != 2 || ops[0] != "uninstall" || ops[1] != "install" {
		t.Fatalf("expected [uninstall install], got %v", ops)
	}

	// Fallback uninstall + retry when cloudflared install reports already installed, plus token redaction.
	attempts := 0
	fallbackRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-enabled" {
				return []byte("disabled\n"), nil
			}
			if name == "cloudflared" && len(args) >= 2 && args[0] == "service" && args[1] == "install" {
				attempts++
				if attempts == 1 {
					return nil, errors.New("cloudflared service is already installed (" + tok + ")")
				}
				return nil, errors.New("install rejected token " + tok)
			}
			return nil, nil
		},
	}
	err := InstallCloudflaredTunnel(ctx, fallbackRunner, tok)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("expected redacted install error, got %v", err)
	}
	var fbOps []string
	for _, c := range fallbackRunner.calls {
		if c.name == "cloudflared" && len(c.args) >= 2 && c.args[0] == "service" {
			fbOps = append(fbOps, c.args[1])
		}
	}
	if len(fbOps) != 3 || fbOps[0] != "install" || fbOps[1] != "uninstall" || fbOps[2] != "install" {
		t.Fatalf("expected [install uninstall install], got %v", fbOps)
	}
}
