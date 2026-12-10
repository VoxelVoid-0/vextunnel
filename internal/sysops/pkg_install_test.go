package sysops

import (
	"bytes"
	"context"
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

	// fail2ban also runs systemctl enable --now fail2ban.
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
	last := f2bRunner.calls[len(f2bRunner.calls)-1]
	if last.name != "systemctl" || !slices.Equal(last.args, []string{"enable", "--now", "fail2ban"}) {
		t.Fatalf("expected systemctl enable --now fail2ban, got %+v", last)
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(validELF)
		case "/html":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>not an elf binary</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Valid ELF payload installs atomically and verifies cloudflared --version.
	destValid := filepath.Join(t.TempDir(), "bin", "cloudflared")
	okRunner := &mockRunner{}
	err := InstallCloudflaredBinaryWithOptions(ctx, okRunner, CloudflaredInstallOptions{
		DestPath:   destValid,
		URL:        srv.URL + "/valid",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("InstallCloudflaredBinaryWithOptions(valid): %v", err)
	}
	gotBytes, err := os.ReadFile(destValid)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if !bytes.Equal(gotBytes, validELF) {
		t.Fatalf("installed binary content mismatch")
	}
	if len(okRunner.calls) != 1 || okRunner.calls[0].name != "cloudflared" || !slices.Equal(okRunner.calls[0].args, []string{"--version"}) {
		t.Fatalf("expected cloudflared --version verification call, got %+v", okRunner.calls)
	}

	// Corrupt non-ELF payload is rejected without creating destPath.
	destBad := filepath.Join(t.TempDir(), "bin", "cloudflared")
	badRunner := &mockRunner{}
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:   destBad,
		URL:        srv.URL + "/html",
		HTTPClient: srv.Client(),
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-ELF payload, got %v", err)
	}
	if _, statErr := os.Stat(destBad); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-ELF payload must not create %q, stat err=%v", destBad, statErr)
	}
	if len(badRunner.calls) != 0 {
		t.Fatalf("expected no runner calls after non-ELF rejection, got %+v", badRunner.calls)
	}

	// HTTP 404 fails cleanly.
	err = InstallCloudflaredBinaryWithOptions(ctx, badRunner, CloudflaredInstallOptions{
		DestPath:   destBad,
		URL:        srv.URL + "/missing",
		HTTPClient: srv.Client(),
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
