package sysops

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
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
	// DefaultCloudflaredReleaseAPIURL is the GitHub Releases API endpoint for latest cloudflared metadata.
	DefaultCloudflaredReleaseAPIURL = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest"

	cloudflaredReleaseBaseURL      = "https://github.com/cloudflare/cloudflared/releases/latest/download"
	maxCloudflaredReleaseJSONBytes = int64(2 << 20)   // 2 MiB
	maxCloudflaredBinaryBytes      = int64(128 << 20) // 128 MiB
	cloudflaredDownloadTimeout     = 120 * time.Second
)

var allowedSystemPackages = map[string]struct{}{
	"certbot":  {},
	"fail2ban": {},
}

// CloudflaredInstallOptions configures downloading and verifying the official cloudflared binary.
type CloudflaredInstallOptions struct {
	DestPath      string
	Arch          string
	ReleaseAPIURL string
	URL           string
	HTTPClient    *http.Client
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
		aptArgs := []string{"install", "-y", "-o", "Dpkg::Options::=--force-confold", pkgName}
		if pkgName == "fail2ban" {
			aptArgs = append(aptArgs, "python3-systemd")
		}
		if _, err := runner.Run(installCtx, "apt-get", aptArgs...); err != nil {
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

func resolveCloudflaredReleaseAsset(ctx context.Context, client *http.Client, apiURL, arch string) (string, string, error) {
	if _, err := cloudflaredDownloadURL(arch); err != nil {
		return "", "", err
	}
	assetName := "cloudflared-linux-" + arch

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("sysops: build cloudflared release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vextunnel-installer")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("sysops: query cloudflared release metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("sysops: query cloudflared release metadata: unexpected HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudflaredReleaseJSONBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("sysops: read cloudflared release metadata: %w", err)
	}
	if int64(len(body)) > maxCloudflaredReleaseJSONBytes {
		return "", "", fmt.Errorf("sysops: cloudflared release metadata exceeds %d bytes", maxCloudflaredReleaseJSONBytes)
	}

	var payload struct {
		Body   string `json:"body"`
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", "", fmt.Errorf("sysops: decode cloudflared release JSON: %w", err)
	}

	for _, asset := range payload.Assets {
		if asset.Name != assetName {
			continue
		}
		var expectedSHA string
		digest := strings.TrimSpace(asset.Digest)
		if digest != "" {
			if !strings.HasPrefix(strings.ToLower(digest), "sha256:") {
				return "", "", fmt.Errorf("%w: unsupported cloudflared asset digest %q", ErrInvalidInput, digest)
			}
			cand := strings.ToLower(strings.TrimSpace(digest[len("sha256:"):]))
			if !sha256HexRe.MatchString(cand) {
				return "", "", fmt.Errorf("%w: malformed cloudflared sha256 digest %q", ErrInvalidInput, digest)
			}
			expectedSHA = cand
		}
		if expectedSHA == "" {
			expectedSHA = parseCloudflaredBodySHA256(payload.Body, assetName)
		}
		if expectedSHA == "" {
			return "", "", fmt.Errorf("%w: missing SHA-256 checksum for %s in release metadata", ErrInvalidInput, assetName)
		}
		dlURL := strings.TrimSpace(asset.BrowserDownloadURL)
		if dlURL == "" {
			return "", "", fmt.Errorf("%w: missing browser_download_url for %s", ErrInvalidInput, assetName)
		}
		return dlURL, expectedSHA, nil
	}
	return "", "", fmt.Errorf("%w: asset %s not found in cloudflared release", ErrInvalidInput, assetName)
}

func parseCloudflaredBodySHA256(body, assetName string) string {
	for _, rawLine := range strings.Split(body, "\n") {
		clean := strings.NewReplacer("`", "", "*", "").Replace(rawLine)
		idx := strings.Index(clean, assetName)
		if idx < 0 {
			continue
		}
		if idx > 0 {
			prev := clean[idx-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
				(prev >= '0' && prev <= '9') || prev == '_' || prev == '-' || prev == '/' {
				continue
			}
		}
		rest := strings.TrimSpace(clean[idx+len(assetName):])
		if !strings.HasPrefix(rest, ":") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(rest[1:]))
		if len(fields) == 0 {
			continue
		}
		cand := strings.ToLower(strings.Trim(fields[0], ".,;)"))
		if sha256HexRe.MatchString(cand) {
			return cand
		}
	}
	return ""
}

// InstallCloudflaredBinary downloads the official cloudflared Linux release binary,
// verifies its SHA-256 checksum and ELF header, writes it atomically to destPath, and checks cloudflared --version.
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
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}
	apiURL := strings.TrimSpace(opts.ReleaseAPIURL)
	if apiURL == "" {
		apiURL = DefaultCloudflaredReleaseAPIURL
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

	downloadURL, expectedSHA, err := resolveCloudflaredReleaseAsset(dlCtx, client, apiURL, arch)
	if err != nil {
		return err
	}
	if overrideURL := strings.TrimSpace(opts.URL); overrideURL != "" {
		downloadURL = overrideURL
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

	hasher := sha256.New()
	mw := io.MultiWriter(tmp, hasher)
	if _, err := mw.Write(magic[:]); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: write ELF header to %q: %w", tmpName, err)
	}
	n, err := io.Copy(mw, io.LimitReader(resp.Body, maxCloudflaredBinaryBytes-int64(len(magic))+1))
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: stream cloudflared binary: %w", err)
	}
	if n > maxCloudflaredBinaryBytes-int64(len(magic)) {
		_ = tmp.Close()
		return fmt.Errorf("sysops: downloaded cloudflared binary exceeds %d bytes", maxCloudflaredBinaryBytes)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(expectedSHA)) != 1 {
		_ = tmp.Close()
		return fmt.Errorf("%w: cloudflared sha256 mismatch: got %s, want %s", ErrInvalidInput, gotSHA, expectedSHA)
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
