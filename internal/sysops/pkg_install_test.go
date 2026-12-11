package sysops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInstallSystemPackageAllowlistAndManagers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Reject nil runner and non-allowlisted package names.
	if err := InstallSystemPackage(ctx, nil, "certbot"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil runner err = %v, want ErrInvalidInput", err)
	}
	for _, bad := range []string{"", "nginx", "curl", "certbot; id", "openssh-server"} {
		r := &mockRunner{}
		if err := InstallSystemPackage(ctx, r, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("InstallSystemPackage(%q) err = %v, want ErrInvalidInput", bad, err)
		}
		if len(r.calls) != 0 {
			t.Errorf("InstallSystemPackage(%q) executed %d calls, want 0", bad, len(r.calls))
		}
	}

	// apt-get path for certbot.
	aptRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "apt-get" {
				return nil, nil
			}
			return nil, ErrCommandNotFound
		},
	}
	if err := InstallSystemPackage(ctx, aptRunner, "certbot"); err != nil {
		t.Fatalf("InstallSystemPackage(apt certbot): %v", err)
	}
	wantApt := []recordedCall{
		{name: "apt-get", args: []string{"--version"}},
		{name: "apt-get", args: []string{"update", "-qq"}},
		{name: "apt-get", args: []string{"install", "-y", "-o", "Dpkg::Options::=--force-confold", "certbot"}},
	}
	if !slices.EqualFunc(aptRunner.calls, wantApt, func(a, b recordedCall) bool {
		return a.name == b.name && slices.Equal(a.args, b.args)
	}) {
		t.Fatalf("apt-get certbot calls = %+v, want %+v", aptRunner.calls, wantApt)
	}

	// dnf fallback path for certbot.
	dnfRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "dnf" {
				return nil, nil
			}
			return nil, ErrCommandNotFound
		},
	}
	if err := InstallSystemPackage(ctx, dnfRunner, "certbot"); err != nil {
		t.Fatalf("InstallSystemPackage(dnf certbot): %v", err)
	}
	wantDnf := []recordedCall{
		{name: "apt-get", args: []string{"--version"}},
		{name: "dnf", args: []string{"--version"}},
		{name: "dnf", args: []string{"install", "-y", "certbot"}},
	}
	if !slices.EqualFunc(dnfRunner.calls, wantDnf, func(a, b recordedCall) bool {
		return a.name == b.name && slices.Equal(a.args, b.args)
	}) {
		t.Fatalf("dnf certbot calls = %+v, want %+v", dnfRunner.calls, wantDnf)
	}

	// fail2ban on apt-get installs both fail2ban and python3-systemd, then enables service.
	f2bRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "apt-get" || name == "systemctl" {
				return nil, nil
			}
			return nil, ErrCommandNotFound
		},
	}
	if err := InstallSystemPackage(ctx, f2bRunner, "fail2ban"); err != nil {
		t.Fatalf("InstallSystemPackage(fail2ban): %v", err)
	}
	wantF2B := []recordedCall{
		{name: "apt-get", args: []string{"--version"}},
		{name: "apt-get", args: []string{"update", "-qq"}},
		{name: "apt-get", args: []string{"install", "-y", "-o", "Dpkg::Options::=--force-confold", "fail2ban", "python3-systemd"}},
		{name: "systemctl", args: []string{"enable", "--now", "fail2ban"}},
	}
	if !slices.EqualFunc(f2bRunner.calls, wantF2B, func(a, b recordedCall) bool {
		return a.name == b.name && slices.Equal(a.args, b.args)
	}) {
		t.Fatalf("apt-get fail2ban calls = %+v, want %+v", f2bRunner.calls, wantF2B)
	}

	// Missing package managers returns a clear error.
	noMgr := &mockRunner{
		fn: func(_ string, _ ...string) ([]byte, error) {
			return nil, ErrCommandNotFound
		},
	}
	if err := InstallSystemPackage(ctx, noMgr, "certbot"); err == nil || !strings.Contains(err.Error(), "apt-get or dnf") {
		t.Fatalf("expected missing package manager error, got %v", err)
	}
}

func TestInstallCloudflaredBinaryWithOptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, err := cloudflaredDownloadURL("amd64"); !strings.HasSuffix(errURL(err, "amd64"), "/cloudflared-linux-amd64") {
		t.Fatalf("unexpected amd64 download URL: %v", err)
	}
	if _, err := cloudflaredDownloadURL("arm64"); !strings.HasSuffix(errURL(err, "arm64"), "/cloudflared-linux-arm64") {
		t.Fatalf("unexpected arm64 download URL: %v", err)
	}
	if _, err := cloudflaredDownloadURL("mips"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported arch, got %v", err)
	}

	validELF := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("A"), 64)...)
	tamperedELF := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("B"), 64)...)
	sum := sha256.Sum256(validELF)
	validSHA := hex.EncodeToString(sum[:])

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/digest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"body": "release notes without inline checksums",
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-amd64",
						"browser_download_url": srvURL + "/dl/valid",
						"digest":               "sha256:" + validSHA,
					},
				},
			})
		case "/api/body-fallback":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"body": "## Checksums\ncloudflared-linux-amd64.deb: " + strings.Repeat("f", 64) + "\ncloudflared-linux-arm64: " + validSHA + "\n",
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-arm64",
						"browser_download_url": srvURL + "/dl/valid",
						"digest":               "",
					},
				},
			})
		case "/api/no-checksum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"body": "no hashes published",
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-amd64",
						"browser_download_url": srvURL + "/dl/valid",
					},
				},
			})
		case "/api/mismatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-amd64",
						"browser_download_url": srvURL + "/dl/tampered",
						"digest":               "sha256:" + validSHA,
					},
				},
			})
		case "/api/html":
			htmlPayload := []byte("<html>not an elf binary</html>")
			hSum := sha256.Sum256(htmlPayload)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-amd64",
						"browser_download_url": srvURL + "/dl/html",
						"digest":               "sha256:" + hex.EncodeToString(hSum[:]),
					},
				},
			})
		case "/dl/valid":
			_, _ = w.Write(validELF)
		case "/dl/tampered":
			_, _ = w.Write(tamperedELF)
		case "/dl/html":
			_, _ = w.Write([]byte("<html>not an elf binary</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	// 1. Valid ELF + asset digest SHA-256 installs atomically and verifies cloudflared --version.
	destValid := filepath.Join(t.TempDir(), "bin", "cloudflared")
	okRunner := &mockRunner{}
	err := InstallCloudflaredBinaryWithOptions(ctx, okRunner, CloudflaredInstallOptions{
		DestPath:      destValid,
		Arch:          "amd64",
		ReleaseAPIURL: srv.URL + "/api/digest",
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("InstallCloudflaredBinaryWithOptions(digest): %v", err)
	}
	if gotBytes, readErr := os.ReadFile(destValid); readErr != nil || !bytes.Equal(gotBytes, validELF) {
		t.Fatalf("installed binary mismatch: err=%v", readErr)
	}
	if len(okRunner.calls) != 1 || okRunner.calls[0].name != "cloudflared" || !slices.Equal(okRunner.calls[0].args, []string{"--version"}) {
		t.Fatalf("expected cloudflared --version verification call, got %+v", okRunner.calls)
	}

	// 2. Fallback to release body checksum when asset digest is empty.
	destBody := filepath.Join(t.TempDir(), "bin", "cloudflared")
	err = InstallCloudflaredBinaryWithOptions(ctx, &mockRunner{}, CloudflaredInstallOptions{
		DestPath:      destBody,
		Arch:          "arm64",
		ReleaseAPIURL: srv.URL + "/api/body-fallback",
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("InstallCloudflaredBinaryWithOptions(body fallback): %v", err)
	}

	// 3. Missing checksum fails closed without installing.
	destBad := filepath.Join(t.TempDir(), "bin", "cloudflared")
	badRunner := &mockRunner{}
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:      destBad,
		Arch:          "amd64",
		ReleaseAPIURL: srv.URL + "/api/no-checksum",
		HTTPClient:    srv.Client(),
	})
	if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "missing SHA-256") {
		t.Fatalf("expected missing SHA-256 error, got %v", err)
	}

	// 4. SHA-256 mismatch fails closed without creating destPath or running binary.
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:      destBad,
		Arch:          "amd64",
		ReleaseAPIURL: srv.URL + "/api/mismatch",
		HTTPClient:    srv.Client(),
	})
	if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}
	if _, statErr := os.Stat(destBad); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("mismatched binary must not create %q, stat err=%v", destBad, statErr)
	}

	// 5. Non-ELF payload rejected even if SHA matches.
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:      destBad,
		Arch:          "amd64",
		ReleaseAPIURL: srv.URL + "/api/html",
		HTTPClient:    srv.Client(),
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-ELF payload, got %v", err)
	}
	if len(badRunner.calls) != 0 {
		t.Fatalf("expected zero runner calls after rejected downloads, got %+v", badRunner.calls)
	}

	// 6. HTTP 404 metadata endpoint fails cleanly.
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:      destBad,
		Arch:          "amd64",
		ReleaseAPIURL: srv.URL + "/missing",
		HTTPClient:    srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("expected HTTP 404 error, got %v", err)
	}
}

func errURL(err error, arch string) string {
	if err != nil {
		return ""
	}
	u, _ := cloudflaredDownloadURL(arch)
	return u
}
