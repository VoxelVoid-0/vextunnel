package adminapi

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	backupPrefixManual     = "vextunnel-"
	backupPrefixAuto       = "auto-vextunnel-"
	backupPrefixPreRestore = "pre-restore-"
	confirmRestoreWord     = "RESTORE"
	confirmRestoreHeader   = "X-Vex-Confirm"
)

var (
	errBackupBadName  = errors.New("invalid backup filename")
	errBackupNotFound = errors.New("backup not found")
	errBackupUnsafe   = errors.New("backup target is not a safe regular file")
)

// BackupFileItem describes a single SQLite snapshot in BackupDir.
type BackupFileItem struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

func isValidBackupFilename(name string) bool {
	if name == "" || strings.Contains(name, "..") || filepath.Base(name) != name {
		return false
	}
	return validBackupFileRe.MatchString(name)
}

func classifyBackupKind(name string) string {
	switch {
	case strings.HasPrefix(name, backupPrefixAuto):
		return "auto"
	case strings.HasPrefix(name, backupPrefixPreRestore):
		return "pre_restore"
	default:
		return "manual"
	}
}

func uniqueBackupFilename(dir, prefix string, ts time.Time) string {
	stamp := ts.UTC().Format("20060102-150405")
	base := prefix + stamp + ".db"
	if _, err := os.Lstat(filepath.Join(dir, base)); os.IsNotExist(err) {
		return base
	}
	for seq := 2; seq <= 999; seq++ {
		candidate := fmt.Sprintf("%s%s-%d.db", prefix, stamp, seq)
		if _, err := os.Lstat(filepath.Join(dir, candidate)); os.IsNotExist(err) {
			return candidate
		}
	}
	return base
}

func (s *Server) ensureSafeBackupDir() error {
	cleanDir := filepath.Clean(s.opts.BackupDir)
	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("adminapi: backup_dir is a symlink or not a directory")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.MkdirAll(cleanDir, 0o700)
}

func (s *Server) isSameAsLiveDBPath(targetPath string) bool {
	livePath := strings.TrimSpace(s.opts.Store.Path())
	if livePath == "" {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)
	cleanLive := filepath.Clean(livePath)
	if cleanTarget == cleanLive ||
		cleanTarget == cleanLive+"-wal" ||
		cleanTarget == cleanLive+"-shm" ||
		cleanTarget == store.PendingRestorePath(cleanLive) ||
		cleanTarget == store.RollbackRestorePath(cleanLive) {
		return true
	}
	liveInfo, err := os.Lstat(cleanLive)
	if err != nil {
		return false
	}
	targetInfo, err := os.Lstat(cleanTarget)
	if err != nil {
		return false
	}
	return os.SameFile(liveInfo, targetInfo)
}

func (s *Server) isSameAsLiveDBInfo(targetPath string, targetInfo os.FileInfo) bool {
	if s.isSameAsLiveDBPath(targetPath) {
		return true
	}
	livePath := strings.TrimSpace(s.opts.Store.Path())
	if livePath == "" || targetInfo == nil {
		return false
	}
	liveInfo, err := os.Lstat(filepath.Clean(livePath))
	if err != nil {
		return false
	}
	return os.SameFile(liveInfo, targetInfo)
}

func (s *Server) resolveSafeBackupPath(rawName string) (string, os.FileInfo, error) {
	name := strings.TrimSpace(rawName)
	if !isValidBackupFilename(name) {
		return "", nil, errBackupBadName
	}
	cleanDir := filepath.Clean(s.opts.BackupDir)
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil, errBackupNotFound
		}
		return "", nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return "", nil, errBackupUnsafe
	}

	fullPath := filepath.Join(cleanDir, name)
	if filepath.Dir(fullPath) != cleanDir {
		return "", nil, errBackupBadName
	}
	info, err := os.Lstat(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil, errBackupNotFound
		}
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", nil, errBackupUnsafe
	}
	if s.isSameAsLiveDBInfo(fullPath, info) {
		return "", nil, errBackupUnsafe
	}
	return fullPath, info, nil
}

func (s *Server) listBackupFiles() ([]BackupFileItem, error) {
	cleanDir := filepath.Clean(s.opts.BackupDir)
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupFileItem{}, nil
		}
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errBackupUnsafe
	}

	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return nil, err
	}

	items := make([]BackupFileItem, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !isValidBackupFilename(name) {
			continue
		}
		fullPath := filepath.Join(cleanDir, name)
		info, lErr := os.Lstat(fullPath)
		if lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if s.isSameAsLiveDBInfo(fullPath, info) {
			continue
		}
		items = append(items, BackupFileItem{
			Name:      name,
			Kind:      classifyBackupKind(name),
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().UTC(),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].Name > items[j].Name
	})
	return items, nil
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	items, err := s.listBackupFiles()
	if err != nil {
		s.logger.Error("failed to list backups", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	autoState, err := s.loadAutoBackupStatus(r.Context())
	if err != nil {
		s.logger.Error("failed to load auto-backup schedule", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backups": items,
		"auto":    autoState,
	})
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	fullPath, linfo, err := s.resolveSafeBackupPath(name)
	if err != nil {
		s.writeBackupPathError(w, err)
		return
	}

	f, err := os.Open(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "backup not found")
			return
		}
		s.logger.Error("failed to open backup for download", "file", name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		writeError(w, http.StatusBadRequest, "backup target is not a regular file")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(transferDeadline))

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Header().Set("Content-Length", strconv.FormatInt(finfo.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, finfo.Size()))
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if s.isRestoreActive() {
		writeError(w, http.StatusConflict, "cannot delete backups while a restore is in progress")
		return
	}

	fullPath, _, err := s.resolveSafeBackupPath(name)
	if err != nil {
		s.writeBackupPathError(w, err)
		return
	}
	if err := os.Remove(fullPath); err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "backup not found")
			return
		}
		s.logger.Error("failed to delete backup", "file", name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_backup_delete", "", auditClientIP(r.Context()), name)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "deleted",
		"file":   name,
	})
}

func (s *Server) writeBackupPathError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBackupBadName):
		writeError(w, http.StatusBadRequest, "invalid backup filename")
	case errors.Is(err, errBackupNotFound):
		writeError(w, http.StatusNotFound, "backup not found")
	case errors.Is(err, errBackupUnsafe):
		writeError(w, http.StatusBadRequest, "backup target is not a regular file")
	default:
		s.logger.Error("backup path inspection failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}
