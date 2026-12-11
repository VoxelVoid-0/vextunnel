package sysops

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	// ServiceUserName is the unprivileged system user running the VexTunnel daemon.
	ServiceUserName = "vextunnel"

	defaultRestoreHealthWait = 1 * time.Second
	maxRestoreDBBytes        = int64(1 << 30) // 1 GiB
	sqliteHeaderMagic        = "SQLite format 3\x00"
)

// RestoreSQLiteBackup verifies backupPath via SQLite PRAGMA integrity_check, snapshots
// any existing targetDBPath to a temporary .pre-restore file on the same filesystem,
// stops vextunnel.service if active, cleans stale -wal/-shm files, atomically installs
// backupPath with 0600 vextunnel:vextunnel ownership, and restarts vextunnel.service
// (rolling back to .pre-restore if restart fails).
func RestoreSQLiteBackup(ctx context.Context, runner Runner, backupPath, targetDBPath string) error {
	return restoreSQLiteBackup(ctx, runner, backupPath, targetDBPath, defaultRestoreHealthWait)
}

func restoreSQLiteBackup(ctx context.Context, runner Runner, backupPath, targetDBPath string, healthWait time.Duration) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	src := strings.TrimSpace(backupPath)
	dst := strings.TrimSpace(targetDBPath)
	if src == "" || dst == "" {
		return fmt.Errorf("%w: backup path and target database path are required", ErrInvalidInput)
	}
	if filepath.Clean(src) == filepath.Clean(dst) {
		return fmt.Errorf("%w: backup path and target database path must differ", ErrInvalidInput)
	}
	if healthWait <= 0 {
		healthWait = defaultRestoreHealthWait
	}

	bInfo, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("sysops: stat backup %q: %w", src, err)
	}
	if !bInfo.Mode().IsRegular() || bInfo.Size() <= 0 {
		return fmt.Errorf("%w: backup %q must be a non-empty regular file", ErrInvalidInput, src)
	}
	if tInfo, tErr := os.Stat(dst); tErr == nil && os.SameFile(bInfo, tInfo) {
		return fmt.Errorf("%w: backup %q refers to the live target database", ErrInvalidInput, src)
	}

	if err := verifySQLiteIntegrity(ctx, src); err != nil {
		return err
	}

	origUID, origGID, hasOrigOwner := statOwnership(dst)
	targetDir := filepath.Dir(dst)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return fmt.Errorf("sysops: create database directory %q: %w", targetDir, err)
	}

	preRestorePath := ""
	hadPreRestore := false
	if tInfo, statErr := os.Stat(dst); statErr == nil {
		if !tInfo.Mode().IsRegular() {
			return fmt.Errorf("%w: target database %q is not a regular file", ErrInvalidInput, dst)
		}
		tmpPre, tmpErr := os.CreateTemp(targetDir, "."+filepath.Base(dst)+"-*.pre-restore")
		if tmpErr != nil {
			return fmt.Errorf("sysops: create pre-restore snapshot in %q: %w", targetDir, tmpErr)
		}
		preRestorePath = tmpPre.Name()
		_ = tmpPre.Close()
		if tInfo.Size() > 0 {
			if cpErr := copyDBFileAtomic(dst, preRestorePath, 0o600, origUID, origGID, hasOrigOwner); cpErr != nil {
				_ = os.Remove(preRestorePath)
				return fmt.Errorf("sysops: snapshot pre-restore database: %w", cpErr)
			}
		}
		hadPreRestore = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("sysops: stat target database %q: %w", dst, statErr)
	}
	defer func() {
		if preRestorePath != "" {
			_ = os.Remove(preRestorePath)
		}
	}()

	wasActive, _, _ := CheckSystemdService(ctx, runner, DefaultServiceName)
	if wasActive {
		if err := ServiceAction(ctx, runner, "stop"); err != nil {
			return fmt.Errorf("sysops: stop %s before database restore: %w", DefaultServiceName, err)
		}
		if tInfo, statErr := os.Stat(dst); statErr == nil && tInfo.Mode().IsRegular() && tInfo.Size() > 0 && preRestorePath != "" {
			// Refresh snapshot post-stop so checkpointed WAL frames are captured.
			if cpErr := copyDBFileAtomic(dst, preRestorePath, 0o600, origUID, origGID, hasOrigOwner); cpErr != nil {
				return fmt.Errorf("sysops: refresh pre-restore database snapshot: %w", cpErr)
			}
			hadPreRestore = true
		}
	}

	if err := removeSQLiteSidecars(dst); err != nil {
		return err
	}
	if err := copyDBFileAtomic(src, dst, 0o600, origUID, origGID, hasOrigOwner); err != nil {
		if hadPreRestore {
			_ = copyDBFileAtomic(preRestorePath, dst, 0o600, origUID, origGID, hasOrigOwner)
		}
		if wasActive {
			_ = ServiceAction(context.WithoutCancel(ctx), runner, "start")
		}
		return fmt.Errorf("sysops: install restored database %q: %w", dst, err)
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

	_ = removeSQLiteSidecars(dst)
	if hadPreRestore {
		if rbErr := copyDBFileAtomic(preRestorePath, dst, 0o600, origUID, origGID, hasOrigOwner); rbErr != nil {
			return fmt.Errorf("sysops: %v; rollback to pre-restore snapshot failed: %w", restartErr, rbErr)
		}
	}
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if recErr := ServiceAction(recCtx, runner, "restart"); recErr != nil {
		return fmt.Errorf("sysops: %v; restored pre-restore database but recovery restart failed: %w", restartErr, recErr)
	}
	return fmt.Errorf("sysops: %v; rolled back %q to pre-restore snapshot and restarted %s", restartErr, dst, DefaultServiceName)
}

func verifySQLiteIntegrity(ctx context.Context, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("sysops: stat sqlite backup %q: %w", path, err)
	}
	if info.Size() < int64(len(sqliteHeaderMagic)) {
		return fmt.Errorf("%w: backup %q is not a valid SQLite database (too small)", ErrInvalidInput, path)
	}
	if info.Size() > maxRestoreDBBytes {
		return fmt.Errorf("%w: backup %q exceeds maximum restore size (%d bytes)", ErrInvalidInput, path, maxRestoreDBBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("sysops: open sqlite backup %q: %w", path, err)
	}
	var hdr [16]byte
	_, hdrErr := io.ReadFull(f, hdr[:])
	_ = f.Close()
	if hdrErr != nil || !bytes.Equal(hdr[:], []byte(sqliteHeaderMagic)) {
		return fmt.Errorf("%w: backup %q is not a valid SQLite 3 file", ErrInvalidInput, path)
	}

	slashed := filepath.ToSlash(path)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slashed)
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(3000)", escaped)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("%w: open sqlite backup %q: %v", ErrInvalidInput, path, err)
	}
	defer db.Close()

	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: sqlite integrity_check on %q failed: %v", ErrInvalidInput, path, err)
	}
	defer rows.Close()

	count := 0
	var first string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("%w: scan integrity_check on %q: %v", ErrInvalidInput, path, err)
		}
		count++
		if count == 1 {
			first = strings.TrimSpace(line)
		} else {
			return fmt.Errorf("%w: sqlite integrity_check failed on %q: %s", ErrInvalidInput, path, strings.TrimSpace(line))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: iterate integrity_check on %q: %v", ErrInvalidInput, path, err)
	}
	if count != 1 || !strings.EqualFold(first, "ok") {
		return fmt.Errorf("%w: sqlite integrity_check failed on %q: %q", ErrInvalidInput, path, first)
	}
	return nil
}

func removeSQLiteSidecars(dbPath string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("sysops: remove stale %q: %w", dbPath+suffix, err)
		}
	}
	return nil
}

func copyDBFileAtomic(src, dst string, mode fs.FileMode, uid, gid int, hasOwner bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dstDir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dstDir, ".vextunnel-db-*")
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

	n, err := io.Copy(tmp, io.LimitReader(in, maxRestoreDBBytes+1))
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n > maxRestoreDBBytes {
		_ = tmp.Close()
		return fmt.Errorf("database %q exceeds %d bytes", src, maxRestoreDBBytes)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = in.Close()

	chowned, _ := chownVexTunnelUserAndGroup(tmpName)
	if !chowned && hasOwner {
		restoreOwnership(tmpName, uid, gid)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
