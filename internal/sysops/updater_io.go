package sysops

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func resolveLatestTag(ctx context.Context, client *http.Client, apiBase, repo string) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("sysops: build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vextunnel-updater")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("sysops: query latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sysops: query latest release: unexpected HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsBytes+1))
	if err != nil {
		return "", fmt.Errorf("sysops: read latest release response: %w", err)
	}
	if int64(len(body)) > maxChecksumsBytes {
		return "", fmt.Errorf("sysops: latest release response exceeds %d bytes", maxChecksumsBytes)
	}

	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("sysops: decode latest release JSON: %w", err)
	}
	if err := ValidateReleaseTag(payload.TagName); err != nil {
		return "", fmt.Errorf("sysops: invalid latest release tag: %w", err)
	}
	return strings.TrimSpace(payload.TagName), nil
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, downloadBase, repo, tag, assetName string) (string, error) {
	url := fmt.Sprintf("%s/%s/releases/download/%s/checksums.txt", downloadBase, repo, tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("sysops: build checksums request: %w", err)
	}
	req.Header.Set("User-Agent", "vextunnel-updater")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("sysops: download checksums.txt: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sysops: download checksums.txt: unexpected HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsBytes+1))
	if err != nil {
		return "", fmt.Errorf("sysops: read checksums.txt: %w", err)
	}
	if int64(len(body)) > maxChecksumsBytes {
		return "", fmt.Errorf("sysops: checksums.txt exceeds %d bytes", maxChecksumsBytes)
	}

	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		if !sha256HexRe.MatchString(digest) {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./")
		if name == assetName {
			return digest, nil
		}
	}
	return "", fmt.Errorf("sysops: checksum for %q not found in checksums.txt", assetName)
}

func downloadAndVerifyBinary(ctx context.Context, client *http.Client, url, destDir, expectedSHA string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", fmt.Errorf("sysops: build binary request: %w", err)
	}
	req.Header.Set("User-Agent", "vextunnel-updater")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("sysops: download release binary: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("sysops: download release binary: unexpected HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", "", fmt.Errorf("sysops: create dir %q: %w", destDir, err)
	}

	tmp, err := os.CreateTemp(destDir, ".vextunnel-update-*")
	if err != nil {
		return "", "", fmt.Errorf("sysops: create temp file in %q: %w", destDir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, maxUpdateBinaryBytes+1))
	if err != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("sysops: stream release binary: %w", err)
	}
	if n == 0 {
		_ = tmp.Close()
		return "", "", fmt.Errorf("sysops: downloaded binary is empty")
	}
	if n > maxUpdateBinaryBytes {
		_ = tmp.Close()
		return "", "", fmt.Errorf("sysops: downloaded binary exceeds %d bytes", maxUpdateBinaryBytes)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("sysops: chmod temp binary %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return "", "", fmt.Errorf("sysops: close temp binary %q: %w", tmpName, err)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(strings.ToLower(expectedSHA))) != 1 {
		return "", "", fmt.Errorf("sysops: sha256 mismatch: got %s, want %s", gotSHA, expectedSHA)
	}
	cleanup = false
	return tmpName, gotSHA, nil
}

func copyFileAtomic(src, dst string, mode fs.FileMode) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return fmt.Errorf("source %q must be a non-empty regular file", src)
	}
	if info.Size() > maxUpdateBinaryBytes {
		return fmt.Errorf("source %q exceeds %d bytes", src, maxUpdateBinaryBytes)
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dstDir := filepath.Dir(dst)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dstDir, ".vextunnel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	n, err := io.Copy(tmp, io.LimitReader(in, maxUpdateBinaryBytes+1))
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n == 0 || n > maxUpdateBinaryBytes {
		_ = tmp.Close()
		return fmt.Errorf("copied unexpected byte count %d from %q", n, src)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = in.Close()
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func waitForServiceActive(ctx context.Context, r Runner, wait time.Duration) (string, error) {
	const checks = 3
	step := wait / checks
	if step < time.Millisecond {
		step = time.Millisecond
	}

	lastState := "unknown"
	var lastErr error
	consecutiveActive := 0
	for i := 0; i < checks; i++ {
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return lastState, ctx.Err()
		case <-timer.C:
		}
		active, state, err := CheckSystemdService(ctx, r, DefaultServiceName)
		lastState = state
		lastErr = err
		norm := strings.ToLower(strings.TrimSpace(state))
		if norm == "failed" || norm == "activating" || norm == "deactivating" {
			if err != nil {
				return state, fmt.Errorf("service state is %q: %w", state, err)
			}
			return state, fmt.Errorf("service state is %q", state)
		}
		if active && norm == "active" && err == nil {
			consecutiveActive++
		} else {
			consecutiveActive = 0
		}
	}
	if consecutiveActive >= 2 {
		return lastState, nil
	}
	if lastErr != nil {
		return lastState, lastErr
	}
	return lastState, fmt.Errorf("service state is %q", lastState)
}
