package sysops

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultCloudflaredPath is the standard installation path for the official cloudflared binary.
	DefaultCloudflaredPath = "/usr/local/bin/cloudflared"

	cloudflaredReleaseBaseURL  = "https://github.com/cloudflare/cloudflared/releases/latest/download"
	maxCloudflaredBinaryBytes  = int64(128 << 20) // 128 MiB
	cloudflaredDownloadTimeout = 120 * time.Second
)

var allowedSystemPackages = map[string]struct{}{
	"certbot":  {},
	"fail2ban": {},
}

// CloudflaredInstallOptions configures downloading and verifying the official cloudflared binary.
type CloudflaredInstallOptions struct {
	DestPath   string
	Arch       string
	URL        string
	HTTPClient *http.Client
}

// InstallSystemPackage installs an allowlisted OS package ("certbot" or "fail2ban")
// using apt-get or dnf without invoking a shell.
func InstallSystemPackage(ctx context.Context, runner Runner, pkgName string) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := allowedSystemPackages[pkgName]; !ok {
		return fmt.Errorf("%w: package %q is not in the install allowlist", ErrInvalidInput, pkgName)
	}

	installCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		installCtx, cancel = context.WithTimeout(ctx, pkgCommandTimeout)
		defer cancel()
	}

	switch {
	case CheckCommandAvailable(ctx, runner, "apt-get"):
		if _, err := runner.Run(installCtx, "apt-get", "update", "-qq"); err != nil {
			return fmt.Errorf("sysops: apt-get update failed: %w", err)
		}
		if _, err := runner.Run(installCtx, "apt-get", "install", "-y", "-o", "Dpkg::Options::=--force-confold", pkgName); err != nil {
			return fmt.Errorf("sysops: apt-get install %s failed: %w", pkgName, err)
		}
	case CheckCommandAvailable(ctx, runner, "dnf"):
		if _, err := runner.Run(installCtx, "dnf", "install", "-y", pkgName); err != nil {
			return fmt.Errorf("sysops: dnf install %s failed: %w", pkgName, err)
		}
	default:
		return fmt.Errorf("sysops: no supported package manager (apt-get or dnf) found in $PATH")
	}

	if pkgName == "fail2ban" {
		if _, err := runner.Run(installCtx, "systemctl", "enable", "--now", "fail2ban"); err != nil {
			return fmt.Errorf("sysops: enable/start fail2ban service failed: %w", err)
		}
	}
	return nil
}

func cloudflaredDownloadURL(arch string) (string, error) {
	switch arch {
	case "amd64":
		return cloudflaredReleaseBaseURL + "/cloudflared-linux-amd64", nil
	case "arm64":
		return cloudflaredReleaseBaseURL + "/cloudflared-linux-arm64", nil
	default:
		return "", fmt.Errorf("%w: unsupported architecture %q for cloudflared binary", ErrInvalidInput, arch)
	}
}

// InstallCloudflaredBinary downloads the official cloudflared Linux release binary,
// verifies its ELF header, writes it atomically to destPath, and checks cloudflared --version.
func InstallCloudflaredBinary(ctx context.Context, runner Runner, destPath string) error {
	return InstallCloudflaredBinaryWithOptions(ctx, runner, CloudflaredInstallOptions{
		DestPath: destPath,
	})
}

// InstallCloudflaredBinaryWithOptions executes InstallCloudflaredBinary with injectable options for tests.
func InstallCloudflaredBinaryWithOptions(ctx context.Context, runner Runner, opts CloudflaredInstallOptions) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	destPath := strings.TrimSpace(opts.DestPath)
	if destPath == "" {
		destPath = DefaultCloudflaredPath
	}

	downloadURL := strings.TrimSpace(opts.URL)
	if downloadURL == "" {
		arch := strings.TrimSpace(opts.Arch)
		if arch == "" {
			arch = runtime.GOARCH
		}
		var err error
		downloadURL, err = cloudflaredDownloadURL(arch)
		if err != nil {
			return err
		}
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cloudflaredDownloadTimeout}
	}

	dlCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		dlCtx, cancel = context.WithTimeout(ctx, cloudflaredDownloadTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return fmt.Errorf("sysops: build cloudflared download request: %w", err)
	}
	req.Header.Set("User-Agent", "vextunnel-installer")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sysops: download cloudflared binary: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sysops: download cloudflared binary: unexpected HTTP %d", resp.StatusCode)
	}

	var magic [4]byte
	if _, err := io.ReadFull(resp.Body, magic[:]); err != nil {
		return fmt.Errorf("%w: cloudflared download truncated or unreadable: %v", ErrInvalidInput, err)
	}
	if magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return fmt.Errorf("%w: downloaded cloudflared payload is not a valid Linux ELF binary", ErrInvalidInput)
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("sysops: create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".cloudflared-tmp-*")
	if err != nil {
		return fmt.Errorf("sysops: create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(magic[:]); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: write ELF header to %q: %w", tmpName, err)
	}
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxCloudflaredBinaryBytes-int64(len(magic))+1))
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: stream cloudflared binary: %w", err)
	}
	if n > maxCloudflaredBinaryBytes-int64(len(magic)) {
		_ = tmp.Close()
		return fmt.Errorf("sysops: downloaded cloudflared binary exceeds %d bytes", maxCloudflaredBinaryBytes)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: chmod temp binary %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("sysops: close temp binary %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return fmt.Errorf("sysops: install cloudflared binary to %q: %w", destPath, err)
	}
	cleanup = false

	if _, err := runner.Run(ctx, "cloudflared", "--version"); err != nil {
		return fmt.Errorf("sysops: verify installed cloudflared binary: %w", err)
	}
	return nil
}
