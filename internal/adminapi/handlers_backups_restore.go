package adminapi

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Filename string `json:"filename"`
		Confirm  string `json:"confirm"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Confirm) != confirmRestoreWord &&
		strings.TrimSpace(r.Header.Get(confirmRestoreHeader)) != confirmRestoreWord {
		writeError(w, http.StatusBadRequest, "confirmation required: set confirm to RESTORE")
		return
	}

	srcPath, srcInfo, err := s.resolveSafeBackupPath(req.Filename)
	if err != nil {
		s.writeBackupPathError(w, err)
		return
	}
	if srcInfo.Size() > store.MaxWebRestoreDBBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "backup file exceeds 64 MiB web restore limit")
		return
	}
	if srcInfo.Size() < store.MinSQLiteDBBytes {
		writeError(w, http.StatusBadRequest, "backup file is not a valid SQLite database")
		return
	}

	if !s.tryBeginRestore() {
		writeError(w, http.StatusConflict, "database restore already in progress")
		return
	}
	staged := false
	defer func() { s.endRestore(staged) }()

	dbPath := strings.TrimSpace(s.opts.Store.Path())
	if dbPath == "" {
		writeError(w, http.StatusInternalServerError, "live database path unavailable")
		return
	}

	tmpPath, err := copyRegularFileToTemp(srcPath, srcInfo, filepath.Dir(dbPath), ".restore-stage-*.tmp")
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read backup file safely")
		return
	}
	defer func() {
		if !staged && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	staged = s.stageValidatedRestoreCandidate(w, r, tmpPath, "file:"+strings.TrimSpace(req.Filename))
}

func (s *Server) handleUploadRestoreBackup(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get(confirmRestoreHeader)) != confirmRestoreWord {
		writeError(w, http.StatusBadRequest, "confirmation required: set X-Vex-Confirm: RESTORE")
		return
	}
	if r.ContentLength > store.MaxWebRestoreDBBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "backup upload exceeds 64 MiB limit")
		return
	}
	if r.ContentLength == 0 {
		writeError(w, http.StatusBadRequest, "empty upload body")
		return
	}

	if !s.tryBeginRestore() {
		writeError(w, http.StatusConflict, "database restore already in progress")
		return
	}
	staged := false
	defer func() { s.endRestore(staged) }()

	rc := http.NewResponseController(w)
	deadline := time.Now().Add(transferDeadline)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)

	dbPath := strings.TrimSpace(s.opts.Store.Path())
	if dbPath == "" {
		writeError(w, http.StatusInternalServerError, "live database path unavailable")
		return
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(dbPath), ".restore-upload-*.tmp")
	if err != nil {
		s.logger.Error("failed to create restore upload temp file", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	tmpPath := tmpFile.Name()
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			_ = tmpFile.Close()
		}
		if !staged {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		s.logger.Error("failed to chmod restore temp file", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	limited := http.MaxBytesReader(w, r.Body, store.MaxWebRestoreDBBytes)
	written, copyErr := io.Copy(tmpFile, limited)
	if copyErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "backup upload exceeds 64 MiB limit")
			return
		}
		writeError(w, http.StatusBadRequest, "failed to read uploaded backup stream")
		return
	}
	if written < store.MinSQLiteDBBytes {
		writeError(w, http.StatusBadRequest, "uploaded file is smaller than a valid SQLite header")
		return
	}
	if err := tmpFile.Sync(); err != nil {
		s.logger.Error("failed to sync restore upload temp file", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := tmpFile.Close(); err != nil {
		s.logger.Error("failed to close restore upload temp file", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	tmpClosed = true

	staged = s.stageValidatedRestoreCandidate(w, r, tmpPath, "upload")
}

func (s *Server) stageValidatedRestoreCandidate(
	w http.ResponseWriter,
	r *http.Request,
	tmpPath string,
	sourceLabel string,
) bool {
	ctx := r.Context()
	meta, err := store.ValidateBackupFile(ctx, tmpPath, store.MaxWebRestoreDBBytes)
	if err != nil {
		if errors.Is(err, store.ErrBackupTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "backup file exceeds 64 MiB limit")
			return false
		}
		writeError(w, http.StatusBadRequest, sanitizeValidationError(err))
		return false
	}

	if s.opts.Accounting != nil {
		if err := s.opts.Accounting.FlushNow(ctx); err != nil {
			s.logger.Error("pre-restore accounting flush failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to flush live accounting before restore")
			return false
		}
	}

	if err := s.ensureSafeBackupDir(); err != nil {
		s.logger.Error("pre-restore backup dir preparation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to prepare backup directory for safety snapshot")
		return false
	}
	safetyName := uniqueBackupFilename(s.opts.BackupDir, backupPrefixPreRestore, s.now().UTC())
	safetyPath := filepath.Join(s.opts.BackupDir, safetyName)
	if err := s.opts.Store.Backup(ctx, safetyPath); err != nil {
		s.logger.Error("mandatory pre-restore safety snapshot failed; aborting restore", "err", err)
		writeError(w, http.StatusInternalServerError, "pre-restore safety snapshot failed; restore aborted")
		return false
	}

	pendingPath := store.PendingRestorePath(s.opts.Store.Path())
	if err := os.Rename(tmpPath, pendingPath); err != nil {
		s.logger.Error("failed to stage pending restore file", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to stage pending restore file")
		return false
	}

	preserveCreds := !meta.HasWebAdminCreds
	detail := fmt.Sprintf("source=%s pre_restore=%s schema_v=%d users=%d preserve_creds=%t",
		sourceLabel, safetyName, meta.SchemaVersion, meta.UserCount, preserveCreds)
	_ = s.opts.Store.RecordAudit(ctx, "admin_backup_restore_staged", "", auditClientIP(ctx), detail)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":                  "restarting",
		"pre_restore_backup":      safetyName,
		"schema_version":          meta.SchemaVersion,
		"user_count":              meta.UserCount,
		"preserve_operator_creds": preserveCreds,
	})
	s.scheduleRestart("db_restore")
	return true
}

func (s *Server) tryBeginRestore() bool {
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	if s.restoreInFlight || s.restoreStaged {
		return false
	}
	s.restoreInFlight = true
	return true
}

func (s *Server) endRestore(staged bool) {
	s.restoreMu.Lock()
	s.restoreInFlight = false
	if staged {
		s.restoreStaged = true
	}
	s.restoreMu.Unlock()
}

func (s *Server) isRestoreActive() bool {
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	return s.restoreInFlight || s.restoreStaged
}

func (s *Server) scheduleRestart(reason string) {
	if s.opts.RequestRestart == nil {
		return
	}
	fn := s.opts.RequestRestart
	time.AfterFunc(restartFlushDelay, func() {
		fn(reason)
	})
}

func copyRegularFileToTemp(srcPath string, expectedInfo os.FileInfo, dstDir, pattern string) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()

	openedInfo, err := src.Stat()
	if err != nil {
		return "", err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(expectedInfo, openedInfo) {
		return "", errBackupUnsafe
	}
	if openedInfo.Size() > store.MaxWebRestoreDBBytes {
		return "", store.ErrBackupTooLarge
	}

	dst, err := os.CreateTemp(dstDir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := dst.Name()
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := dst.Chmod(0o600); err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, io.LimitReader(src, store.MaxWebRestoreDBBytes+1)); err != nil {
		return "", err
	}
	if err := dst.Sync(); err != nil {
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmpPath, nil
}

func sanitizeValidationError(err error) string {
	msg := strings.TrimPrefix(err.Error(), store.ErrInvalidBackup.Error()+": ")
	switch {
	case strings.Contains(msg, "invalid SQLite format 3 header"):
		return "invalid backup: file is not a SQLite 3 database"
	case strings.Contains(msg, "smaller than"):
		return "invalid backup: file is too small to be a SQLite database"
	case strings.Contains(msg, "integrity_check"):
		return "invalid backup: SQLite integrity_check failed"
	case strings.Contains(msg, "missing required table"):
		return "invalid backup: " + msg
	case strings.Contains(msg, "unsupported schema version"):
		return "invalid backup: " + msg
	case strings.Contains(msg, "regular non-symlink"):
		return "invalid backup: file must be a regular non-symlink file"
	default:
		return "invalid VexTunnel SQLite backup file"
	}
}
