package sysops

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultUpdateRepo is the GitHub owner/repo slug for official VexTunnel releases.
	DefaultUpdateRepo = "VoxelVoid-0/vextunnel"
	// DefaultGitHubAPIBase is the GitHub REST API base URL.
	DefaultGitHubAPIBase = "https://api.github.com"
	// DefaultGitHubDownloadBase is the GitHub release asset download base URL.
	DefaultGitHubDownloadBase = "https://github.com"
	// DefaultBackupBinaryPath stores the previous binary for crash-safe rollback.
	DefaultBackupBinaryPath = "/var/lib/vextunnel/backups/vextunnel.prev"
	// DefaultUpdateHealthWait is the post-restart health polling window.
	DefaultUpdateHealthWait = 3 * time.Second

	defaultUpdateHTTPTimeout = 60 * time.Second
	maxUpdateBinaryBytes     = int64(64 << 20) // 64 MiB
	maxChecksumsBytes        = int64(64 << 10) // 64 KiB
)

var (
	releaseTagRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`)
	repoSlugRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	sha256HexRe  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// UpdateOptions configures crash-safe binary self-updates and rollbacks.
type UpdateOptions struct {
	Repo           string
	APIBase        string
	DownloadBase   string
	BinaryPath     string
	BackupPath     string
	TargetVersion  string
	CurrentVersion string
	Force          bool
	Arch           string
	HTTPClient     *http.Client
	HealthWait     time.Duration
}

// UpdateResult summarizes the outcome of ApplyUpdate.
type UpdateResult struct {
	PreviousVersion string
	TargetVersion   string
	BinaryPath      string
	BackupPath      string
	SHA256          string
	BackupCreated   bool
	ServiceActive   bool
	RolledBack      bool
	AlreadyUpToDate bool
}

// ValidateReleaseTag validates a semantic release tag (e.g., v2.0.1) against traversal.
func ValidateReleaseTag(tag string) error {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" || strings.Contains(trimmed, "..") || !releaseTagRe.MatchString(trimmed) {
		return fmt.Errorf("%w: invalid release tag %q (expected vX.Y.Z)", ErrInvalidInput, tag)
	}
	return nil
}

// ApplyUpdate downloads, verifies, backs up, and atomically installs a release binary.
// If r is non-nil and the restarted service fails health checks, ApplyUpdate automatically
// restores the previous binary from BackupPath and restarts the service.
func ApplyUpdate(ctx context.Context, r Runner, opts UpdateOptions) (UpdateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := normalizeUpdateOptions(opts)
	if err != nil {
		return UpdateResult{}, err
	}

	result := UpdateResult{
		PreviousVersion: cfg.CurrentVersion,
		BinaryPath:      cfg.BinaryPath,
		BackupPath:      cfg.BackupPath,
	}

	targetTag := cfg.TargetVersion
	if targetTag == "" || strings.EqualFold(targetTag, "latest") {
		targetTag, err = resolveLatestTag(ctx, cfg.HTTPClient, cfg.APIBase, cfg.Repo)
		if err != nil {
			return result, err
		}
	}
	result.TargetVersion = targetTag
	if !cfg.Force && sameNormalizedVersionTag(cfg.CurrentVersion, targetTag) {
		result.AlreadyUpToDate = true
		return result, nil
	}

	assetName := "vextunnel-linux-" + cfg.Arch
	expectedSHA, err := fetchExpectedSHA256(ctx, cfg.HTTPClient, cfg.DownloadBase, cfg.Repo, targetTag, assetName)
	if err != nil {
		return result, err
	}

	assetURL := fmt.Sprintf("%s/%s/releases/download/%s/%s", cfg.DownloadBase, cfg.Repo, targetTag, assetName)
	tmpPath, gotSHA, err := downloadAndVerifyBinary(ctx, cfg.HTTPClient, assetURL, filepath.Dir(cfg.BinaryPath), expectedSHA)
	if err != nil {
		return result, err
	}
	result.SHA256 = gotSHA

	cleanupTmp := true
	defer func() {
		if cleanupTmp && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	if info, statErr := os.Stat(cfg.BinaryPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return result, fmt.Errorf("sysops: binary path %q is not a regular file", cfg.BinaryPath)
		}
		if info.Size() > 0 {
			if err := copyFileAtomic(cfg.BinaryPath, cfg.BackupPath, 0o755); err != nil {
				return result, fmt.Errorf("sysops: backup current binary: %w", err)
			}
			result.BackupCreated = true
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return result, fmt.Errorf("sysops: stat binary path %q: %w", cfg.BinaryPath, statErr)
	}

	if err := os.Rename(tmpPath, cfg.BinaryPath); err != nil {
		return result, fmt.Errorf("sysops: replace binary %q: %w", cfg.BinaryPath, err)
	}
	cleanupTmp = false

	if r == nil {
		return result, nil
	}

	if err := verifyOrRollbackRestart(ctx, r, cfg, &result); err != nil {
		return result, err
	}
	result.ServiceActive = true
	return result, nil
}

// RollbackBinary atomically restores BackupPath to BinaryPath and restarts the service.
func RollbackBinary(ctx context.Context, r Runner, opts UpdateOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = DefaultBinaryPath
	}
	backupPath := strings.TrimSpace(opts.BackupPath)
	if backupPath == "" {
		backupPath = DefaultBackupBinaryPath
	}
	healthWait := opts.HealthWait
	if healthWait <= 0 {
		healthWait = DefaultUpdateHealthWait
	}

	info, err := os.Stat(backupPath)
	if err != nil {
		return fmt.Errorf("sysops: backup binary %q unavailable: %w", backupPath, err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return fmt.Errorf("sysops: backup binary %q must be a non-empty regular file", backupPath)
	}

	if err := copyFileAtomic(backupPath, binPath, 0o755); err != nil {
		return fmt.Errorf("sysops: restore backup %q to %q: %w", backupPath, binPath, err)
	}

	if r == nil {
		return nil
	}
	if err := ServiceAction(ctx, r, "restart"); err != nil {
		return fmt.Errorf("sysops: restart %s after rollback: %w", DefaultServiceName, err)
	}
	state, err := waitForServiceActive(ctx, r, healthWait)
	if err != nil {
		return fmt.Errorf("sysops: %s unhealthy after rollback (state=%s): %w", DefaultServiceName, state, err)
	}
	return nil
}

func verifyOrRollbackRestart(ctx context.Context, r Runner, cfg UpdateOptions, result *UpdateResult) error {
	var failErr error
	if err := ServiceAction(ctx, r, "restart"); err != nil {
		failErr = fmt.Errorf("restart %s: %w", DefaultServiceName, err)
	} else if state, err := waitForServiceActive(ctx, r, cfg.HealthWait); err != nil {
		failErr = fmt.Errorf("%s not active (state=%s): %w", DefaultServiceName, state, err)
	}
	if failErr == nil {
		return nil
	}

	if !result.BackupCreated {
		return fmt.Errorf("sysops: update to %s failed (%v); no previous backup available for automatic rollback",
			result.TargetVersion, failErr)
	}

	restoreErr := copyFileAtomic(cfg.BackupPath, cfg.BinaryPath, 0o755)
	if restoreErr != nil {
		return fmt.Errorf("sysops: update to %s failed (%v); automatic rollback failed to restore %q: %w",
			result.TargetVersion, failErr, cfg.BinaryPath, restoreErr)
	}
	result.RolledBack = true
	if restartErr := ServiceAction(ctx, r, "restart"); restartErr != nil {
		return fmt.Errorf("sysops: update to %s failed (%v); automatic rollback restored %q but service restart failed: %w",
			result.TargetVersion, failErr, cfg.BinaryPath, restartErr)
	}
	return fmt.Errorf("sysops: update to %s failed (%v); automatic rollback restored previous binary and restarted %s",
		result.TargetVersion, failErr, DefaultServiceName)
}

func normalizeUpdateOptions(opts UpdateOptions) (UpdateOptions, error) {
	if strings.TrimSpace(opts.Repo) == "" {
		opts.Repo = DefaultUpdateRepo
	} else {
		opts.Repo = strings.TrimSpace(opts.Repo)
	}
	if strings.Contains(opts.Repo, "..") || !repoSlugRe.MatchString(opts.Repo) {
		return opts, fmt.Errorf("%w: invalid repository %q", ErrInvalidInput, opts.Repo)
	}

	if strings.TrimSpace(opts.APIBase) == "" {
		opts.APIBase = DefaultGitHubAPIBase
	}
	opts.APIBase = strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")

	if strings.TrimSpace(opts.DownloadBase) == "" {
		opts.DownloadBase = DefaultGitHubDownloadBase
	}
	opts.DownloadBase = strings.TrimRight(strings.TrimSpace(opts.DownloadBase), "/")

	if strings.TrimSpace(opts.BinaryPath) == "" {
		opts.BinaryPath = DefaultBinaryPath
	} else {
		opts.BinaryPath = strings.TrimSpace(opts.BinaryPath)
	}
	if strings.TrimSpace(opts.BackupPath) == "" {
		opts.BackupPath = DefaultBackupBinaryPath
	} else {
		opts.BackupPath = strings.TrimSpace(opts.BackupPath)
	}

	if strings.TrimSpace(opts.Arch) == "" {
		opts.Arch = runtime.GOARCH
	} else {
		opts.Arch = strings.TrimSpace(opts.Arch)
	}
	switch opts.Arch {
	case "amd64", "arm64":
	default:
		return opts, fmt.Errorf("%w: unsupported architecture %q (allowed: amd64, arm64)", ErrInvalidInput, opts.Arch)
	}

	opts.TargetVersion = strings.TrimSpace(opts.TargetVersion)
	if opts.TargetVersion != "" && !strings.EqualFold(opts.TargetVersion, "latest") {
		if err := ValidateReleaseTag(opts.TargetVersion); err != nil {
			return opts, err
		}
	}

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: defaultUpdateHTTPTimeout}
	}
	if opts.HealthWait <= 0 {
		opts.HealthWait = DefaultUpdateHealthWait
	}
	opts.CurrentVersion = strings.TrimSpace(opts.CurrentVersion)
	return opts, nil
}

func sameNormalizedVersionTag(current, target string) bool {
	cur := normalizeVersionTag(current)
	tgt := normalizeVersionTag(target)
	return cur != "" && tgt != "" && cur == tgt
}

func normalizeVersionTag(v string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "v") {
		return trimmed
	}
	if strings.HasPrefix(trimmed, "V") {
		return "v" + trimmed[1:]
	}
	return "v" + trimmed
}
