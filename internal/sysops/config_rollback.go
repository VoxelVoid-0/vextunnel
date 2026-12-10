package sysops

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

const (
	defaultConfigRestartHealthWait = 2 * time.Second
	maxConfigFileBytes             = 1 << 20 // 1 MiB
)

// ApplyConfigWithRollback loads cfgPath, applies mutate, validates the resulting configuration
// before atomically replacing cfgPath, and if restartService is true restarts vextunnel.service
// with automatic rollback to the previous configuration if the service fails to stay active.
func ApplyConfigWithRollback(ctx context.Context, runner Runner, cfgPath string, mutate func(*config.Config) error, restartService bool) error {
	return applyConfigWithRollback(ctx, runner, cfgPath, mutate, restartService, defaultConfigRestartHealthWait)
}

func applyConfigWithRollback(ctx context.Context, runner Runner, cfgPath string, mutate func(*config.Config) error, restartService bool, healthWait time.Duration) error {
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
		return fmt.Errorf("sysops: load config %q: %w", cfgPath, err)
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

	var restartErr error
	if err := ServiceAction(ctx, runner, "restart"); err != nil {
		restartErr = fmt.Errorf("restart %s: %w", DefaultServiceName, err)
	} else if state, err := waitForServiceActive(ctx, runner, healthWait); err != nil {
		restartErr = fmt.Errorf("%s not active (state=%s): %w", DefaultServiceName, state, err)
	}
	if restartErr == nil {
		return nil
	}

	if restoreErr := writeConfigAtomicPreserveOwner(cfgPath, origBytes, origMode, origUID, origGID, hasOwner); restoreErr != nil {
		return fmt.Errorf("sysops: %v; automatic rollback failed to restore %q: %w", restartErr, cfgPath, restoreErr)
	}
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if recErr := ServiceAction(restoreCtx, runner, "restart"); recErr != nil {
		return fmt.Errorf("sysops: %v; restored previous config %q but recovery restart failed: %w", restartErr, cfgPath, recErr)
	}
	return fmt.Errorf("sysops: %v; automatically rolled back %q and restarted %s", restartErr, cfgPath, DefaultServiceName)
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
