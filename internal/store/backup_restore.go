package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// PendingRestorePath returns the staged restore candidate path adjacent to dbPath.
func PendingRestorePath(dbPath string) string {
	return dbPath + ".pending_restore"
}

// RollbackRestorePath returns the temporary rollback snapshot path adjacent to dbPath.
func RollbackRestorePath(dbPath string) string {
	return dbPath + ".rollback_restore"
}

// RestoreApplyResult reports the outcome of startup pending-restore processing.
type RestoreApplyResult struct {
	Attempted      bool
	Applied        bool
	RolledBack     bool
	PreservedCreds bool
	Preserved2FA   bool
	SchemaVersion  int
	UserCount      int
	RollbackErr    error
}

// ApplyPendingRestore checks for a staged <dbPath>.pending_restore snapshot prior
// to opening dbPath. When present, it atomically swaps the current DB to
// <dbPath>.rollback_restore, cleans stale -wal/-shm sidecars, validates and
// opens (migrating) the restored DB, preserves existing WebAdmin credentials
// and 2FA post-migration when absent in legacy v1/v2/v3 backups (Decision 1A),
// and automatically rolls back to .rollback_restore on any failure so the daemon
// never enters a startup crash-loop.
func ApplyPendingRestore(
	ctx context.Context,
	dbPath string,
	requireWebAdmin bool,
	logger *slog.Logger,
) (*Store, RestoreApplyResult, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, RestoreApplyResult{}, fmt.Errorf("%w: db path must not be empty", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.Default()
	}

	pendingPath := PendingRestorePath(dbPath)
	rollbackPath := RollbackRestorePath(dbPath)

	if _, err := os.Lstat(pendingPath); err != nil {
		if !os.IsNotExist(err) {
			return nil, RestoreApplyResult{}, fmt.Errorf("store: stat pending restore %q: %w", pendingPath, err)
		}
		recoverInterruptedRollback(dbPath, rollbackPath, logger)
		st, openErr := Open(ctx, dbPath)
		return st, RestoreApplyResult{}, openErr
	}

	res := RestoreApplyResult{Attempted: true}

	if _, err := verifySQLiteHeaderAndRegularFile(pendingPath, MaxWebRestoreDBBytes); err != nil {
		_ = os.Remove(pendingPath)
		res.RolledBack = true
		res.RollbackErr = err
		logger.Error("rejected invalid pending database restore before swap",
			"event", "db_restore_rolled_back",
			"db_path", dbPath,
			"err", err,
		)
		st, openErr := Open(ctx, dbPath)
		return st, res, openErr
	}

	hadOrig := false
	if origInfo, err := os.Lstat(dbPath); err == nil {
		if origInfo.Mode()&os.ModeSymlink != 0 || !origInfo.Mode().IsRegular() {
			return nil, res, fmt.Errorf("store: live db path %q is not a regular file", dbPath)
		}
		hadOrig = true
	} else if !os.IsNotExist(err) {
		return nil, res, fmt.Errorf("store: stat live db %q: %w", dbPath, err)
	}

	removeFileAndSidecars(rollbackPath)

	if hadOrig {
		if err := os.Rename(dbPath, rollbackPath); err != nil {
			return nil, res, fmt.Errorf("store: stage rollback db: %w", err)
		}
		moveOrRemoveSidecars(dbPath, rollbackPath)
	} else {
		removeSidecarsOnly(dbPath)
	}

	var st *Store
	rollbackAndReopen := func(cause error) (*Store, RestoreApplyResult, error) {
		if st != nil {
			_ = st.Close()
			st = nil
		}
		_ = os.Remove(pendingPath)
		removeFileAndSidecars(dbPath)
		res.RolledBack = true
		res.RollbackErr = cause

		if !hadOrig {
			logger.Error("pending database restore failed with no previous database to roll back",
				"event", "db_restore_rolled_back",
				"db_path", dbPath,
				"err", cause,
			)
			return nil, res, cause
		}

		if rbErr := os.Rename(rollbackPath, dbPath); rbErr != nil {
			logger.Error("critical failure restoring rollback database",
				"event", "db_restore_rollback_failed",
				"db_path", dbPath,
				"err", rbErr,
			)
			return nil, res, errors.Join(cause, rbErr)
		}
		restoreSidecars(rollbackPath, dbPath)
		logger.Error("pending database restore failed; rolled back to previous database",
			"event", "db_restore_rolled_back",
			"db_path", dbPath,
			"err", cause,
		)

		origSt, openErr := Open(ctx, dbPath)
		return origSt, res, openErr
	}

	if err := os.Rename(pendingPath, dbPath); err != nil {
		return rollbackAndReopen(fmt.Errorf("store: swap pending restore into place: %w", err))
	}

	meta, err := ValidateBackupFile(ctx, dbPath, MaxWebRestoreDBBytes)
	if err != nil {
		return rollbackAndReopen(err)
	}

	st, err = Open(ctx, dbPath)
	if err != nil {
		return rollbackAndReopen(err)
	}

	hasCreds, err := HasWebAdminCredentials(ctx, st)
	if err != nil {
		return rollbackAndReopen(err)
	}
	if !hasCreds && hadOrig {
		preservedCreds, preserved2FA, presErr := preserveOperatorAuthFromRollback(ctx, st, rollbackPath)
		if presErr != nil {
			return rollbackAndReopen(presErr)
		}
		res.PreservedCreds = preservedCreds
		res.Preserved2FA = preserved2FA
	}

	if requireWebAdmin {
		readyOK, readyErr := HasWebAdminCredentials(ctx, st)
		if readyErr != nil {
			return rollbackAndReopen(readyErr)
		}
		if !readyOK {
			return rollbackAndReopen(errors.New("store: restored database lacks initialized web_admin credentials"))
		}
	}

	removeFileAndSidecars(rollbackPath)

	res.Applied = true
	res.SchemaVersion = meta.SchemaVersion
	res.UserCount = meta.UserCount
	detail := fmt.Sprintf("schema_v=%d users=%d preserved_creds=%t preserved_2fa=%t",
		meta.SchemaVersion, meta.UserCount, res.PreservedCreds, res.Preserved2FA)
	_ = st.RecordAudit(ctx, "db_restore_applied", "", "local", detail)
	logger.Info("applied staged database restore",
		"event", "db_restore_applied",
		"db_path", dbPath,
		"schema_version", meta.SchemaVersion,
		"users", meta.UserCount,
		"preserved_creds", res.PreservedCreds,
		"preserved_2fa", res.Preserved2FA,
	)
	return st, res, nil
}

func recoverInterruptedRollback(dbPath, rollbackPath string, logger *slog.Logger) {
	if _, err := os.Lstat(dbPath); err == nil || !os.IsNotExist(err) {
		return
	}
	if _, err := os.Lstat(rollbackPath); err != nil {
		return
	}
	if err := os.Rename(rollbackPath, dbPath); err == nil {
		restoreSidecars(rollbackPath, dbPath)
		logger.Warn("recovered interrupted database restore from rollback file",
			"event", "db_restore_recovered",
			"db_path", dbPath,
		)
	}
}

func moveOrRemoveSidecars(srcBase, dstBase string) {
	for _, suffix := range []string{"-wal", "-shm"} {
		src := srcBase + suffix
		if _, err := os.Lstat(src); err == nil {
			if rErr := os.Rename(src, dstBase+suffix); rErr != nil {
				_ = os.Remove(src)
			}
		}
	}
}

func restoreSidecars(srcBase, dstBase string) {
	for _, suffix := range []string{"-wal", "-shm"} {
		src := srcBase + suffix
		if _, err := os.Lstat(src); err == nil {
			_ = os.Rename(src, dstBase+suffix)
		}
	}
}

func removeSidecarsOnly(base string) {
	_ = os.Remove(base + "-wal")
	_ = os.Remove(base + "-shm")
}

func removeFileAndSidecars(base string) {
	_ = os.Remove(base + "-wal")
	_ = os.Remove(base + "-shm")
	_ = os.Remove(base)
}
