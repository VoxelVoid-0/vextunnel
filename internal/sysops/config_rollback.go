package sysops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

const (
	defaultConfigRestartHealthWait = 5 * time.Second
	defaultHealthPollInterval      = 250 * time.Millisecond
	maxConfigFileBytes             = 1 << 20 // 1 MiB
)

// HealthProbeOptions configures post-restart verification for ApplyConfigWithRollbackOptions.
type HealthProbeOptions struct {
	AdminSocketPath string
	HealthCheckFn   func(context.Context) error
	Timeout         time.Duration
	PollInterval    time.Duration
}

// ApplyConfigWithRollback loads cfgPath, applies mutate, validates the resulting configuration
// before atomically replacing cfgPath, and if restartService is true restarts vextunnel.service
// with automatic rollback to the previous configuration if the service fails health verification.
func ApplyConfigWithRollback(ctx context.Context, runner Runner, cfgPath string, mutate func(*config.Config) error, restartService bool) error {
	return ApplyConfigWithRollbackOptions(ctx, runner, cfgPath, mutate, restartService, HealthProbeOptions{})
}

func applyConfigWithRollback(ctx context.Context, runner Runner, cfgPath string, mutate func(*config.Config) error, restartService bool, healthWait time.Duration) error {
	poll := defaultHealthPollInterval
	if healthWait > 0 && healthWait < 2*poll {
		poll = healthWait / 4
		if poll < time.Millisecond {
			poll = time.Millisecond
		}
	}
	return ApplyConfigWithRollbackOptions(ctx, runner, cfgPath, mutate, restartService, HealthProbeOptions{
		Timeout:      healthWait,
		PollInterval: poll,
	})
}

// ApplyConfigWithRollbackOptions performs atomic config update, daemon restart,
// fast-fail systemd + Admin API health verification, and verified rollback on failure.
func ApplyConfigWithRollbackOptions(ctx context.Context, runner Runner, cfgPath string, mutate func(*config.Config) error, restartService bool, opts HealthProbeOptions) error {
	if strings.TrimSpace(cfgPath) == "" {
		return fmt.Errorf("%w: config path must not be empty", ErrInvalidInput)
	}
	if mutate == nil {
		return fmt.Errorf("%w: config mutator must not be nil", ErrInvalidInput)
	}
	if restartService && runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	origBytes, err := readBoundedRegularFile(cfgPath, maxConfigFileBytes)
	if err != nil {
		return fmt.Errorf("sysops: read config %q: %w", cfgPath, err)
	}
	origMode := fs.FileMode(0o640)
	if info, statErr := os.Stat(cfgPath); statErr == nil {
		origMode = info.Mode().Perm()
	}
	origUID, origGID, hasOwner := statOwnership(cfgPath)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		if errors.Is(err, config.ErrNoEnabledListeners) {
			cfg, err = config.LoadRaw(cfgPath)
		}
		if err != nil {
			return fmt.Errorf("sysops: load config %q: %w", cfgPath, err)
		}
	}
	if err := mutate(&cfg); err != nil {
		return err
	}
	cfg.Portal.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.Portal.PublicBaseURL), "/")
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("sysops: mutated config is invalid: %w", err)
	}

	encoded, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("sysops: encode config: %w", err)
	}
	encoded = append(encoded, '\n')

	if err := writeValidatedConfigAtomic(cfgPath, encoded, origMode, origUID, origGID, hasOwner); err != nil {
		return err
	}
	if !restartService {
		return nil
	}

	if opts.Timeout <= 0 {
		opts.Timeout = defaultConfigRestartHealthWait
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultHealthPollInterval
	}

	var restartErr error
	if err := ServiceAction(ctx, runner, "restart"); err != nil {
		restartErr = fmt.Errorf("restart %s: %w", DefaultServiceName, err)
	} else if err := verifyServiceHealthy(ctx, runner, opts); err != nil {
		restartErr = fmt.Errorf("%s failed health check: %w", DefaultServiceName, err)
	}
	if restartErr == nil {
		return nil
	}

	errCtx, errCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	lastJournalErr := ReadLastServiceError(errCtx, runner)
	errCancel()
	detail := restartErr.Error()
	if lastJournalErr != "" {
		detail = fmt.Sprintf("%s (daemon log: %s)", detail, lastJournalErr)
	}

	if restoreErr := writeConfigAtomicPreserveOwner(cfgPath, origBytes, origMode, origUID, origGID, hasOwner); restoreErr != nil {
		return fmt.Errorf("sysops: %s; automatic rollback failed to restore %q: %w", detail, cfgPath, restoreErr)
	}
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	_, _ = runner.Run(restoreCtx, "systemctl", "reset-failed", DefaultServiceName)
	if recErr := ServiceAction(restoreCtx, runner, "restart"); recErr != nil {
		_ = ServiceAction(restoreCtx, runner, "stop")
		return fmt.Errorf("sysops: %s; restored previous config %q but recovery restart failed (%v); stopped %s to prevent crash-loop", detail, cfgPath, recErr, DefaultServiceName)
	}
	recOpts := opts
	if recOpts.Timeout > 3*time.Second {
		recOpts.Timeout = 3 * time.Second
	}
	if verErr := verifyServiceHealthy(restoreCtx, runner, recOpts); verErr != nil {
		_ = ServiceAction(restoreCtx, runner, "stop")
		return fmt.Errorf("sysops: %s; restored previous config %q but recovery health check failed (%v); stopped %s to prevent crash-loop", detail, cfgPath, verErr, DefaultServiceName)
	}
	return fmt.Errorf("sysops: %s; automatically rolled back %q and restored working %s", detail, cfgPath, DefaultServiceName)
}

func writeValidatedConfigAtomic(cfgPath string, encoded []byte, mode fs.FileMode, uid, gid int, hasOwner bool) error {
	dir := filepath.Dir(cfgPath)
	tmp, err := os.CreateTemp(dir, ".vextunnel-cfg-*")
	if err != nil {
		return fmt.Errorf("sysops: create temp config in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: write temp config %q: %w", tmpName, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: chmod temp config %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("sysops: close temp config %q: %w", tmpName, err)
	}
	if _, err := config.Load(tmpName); err != nil {
		return fmt.Errorf("sysops: validate staged config %q: %w", tmpName, err)
	}
	if hasOwner {
		restoreOwnership(tmpName, uid, gid)
	} else {
		_ = chownGroupVexTunnel(tmpName)
	}
	if err := os.Rename(tmpName, cfgPath); err != nil {
		return fmt.Errorf("sysops: replace config %q: %w", cfgPath, err)
	}
	cleanup = false
	return nil
}

func writeConfigAtomicPreserveOwner(cfgPath string, data []byte, mode fs.FileMode, uid, gid int, hasOwner bool) error {
	if err := writeFileAtomicOwned(cfgPath, data, mode, 0o750, !hasOwner); err != nil {
		return err
	}
	if hasOwner {
		restoreOwnership(cfgPath, uid, gid)
	}
	return nil
}
