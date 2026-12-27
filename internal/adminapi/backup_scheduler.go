package adminapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	defaultAutoBackupIntervalHours = 24
	minAutoBackupIntervalHours     = 1
	maxAutoBackupIntervalHours     = 720
	defaultAutoBackupRetention     = 7
	minAutoBackupRetention         = 1
	maxAutoBackupRetention         = 100
	defaultAutoBackupCheckTick     = 30 * time.Second
)

// AutoBackupStatus represents the persisted auto-backup schedule and runtime timestamps.
type AutoBackupStatus struct {
	Enabled        bool       `json:"enabled"`
	IntervalHours  int        `json:"interval_hours"`
	RetentionCount int        `json:"retention_count"`
	LastAutoAt     *time.Time `json:"last_auto_at"`
	NextDueAt      *time.Time `json:"next_due_at"`
}

func (s *Server) loadAutoBackupStatus(ctx context.Context) (AutoBackupStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	st := AutoBackupStatus{
		IntervalHours:  defaultAutoBackupIntervalHours,
		RetentionCount: defaultAutoBackupRetention,
	}

	if raw, err := s.opts.Store.GetSetting(ctx, store.SettingBackupAutoEnabled); err == nil {
		trimmed := strings.TrimSpace(raw)
		st.Enabled = strings.EqualFold(trimmed, "true") || trimmed == "1"
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		return st, err
	}

	if raw, err := s.opts.Store.GetSetting(ctx, store.SettingBackupIntervalHours); err == nil {
		if v, pErr := strconv.Atoi(strings.TrimSpace(raw)); pErr == nil && v >= minAutoBackupIntervalHours && v <= maxAutoBackupIntervalHours {
			st.IntervalHours = v
		}
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		return st, err
	}

	if raw, err := s.opts.Store.GetSetting(ctx, store.SettingBackupRetentionCount); err == nil {
		if v, pErr := strconv.Atoi(strings.TrimSpace(raw)); pErr == nil && v >= minAutoBackupRetention && v <= maxAutoBackupRetention {
			st.RetentionCount = v
		}
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		return st, err
	}

	if raw, err := s.opts.Store.GetSetting(ctx, store.SettingBackupLastAutoAt); err == nil {
		if unixSec, pErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); pErr == nil && unixSec > 0 {
			t := time.Unix(unixSec, 0).UTC()
			st.LastAutoAt = &t
		}
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		return st, err
	}

	if st.Enabled {
		next := s.now().UTC()
		if st.LastAutoAt != nil {
			next = st.LastAutoAt.Add(time.Duration(st.IntervalHours) * time.Hour).UTC()
		}
		st.NextDueAt = &next
	}
	return st, nil
}

func (s *Server) handlePutBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled        bool `json:"enabled"`
		IntervalHours  int  `json:"interval_hours"`
		RetentionCount int  `json:"retention_count"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.IntervalHours < minAutoBackupIntervalHours || req.IntervalHours > maxAutoBackupIntervalHours {
		writeError(w, http.StatusBadRequest, "interval_hours must be between 1 and 720")
		return
	}
	if req.RetentionCount < minAutoBackupRetention || req.RetentionCount > maxAutoBackupRetention {
		writeError(w, http.StatusBadRequest, "retention_count must be between 1 and 100")
		return
	}

	ctx := r.Context()
	for _, kv := range [][2]string{
		{store.SettingBackupAutoEnabled, strconv.FormatBool(req.Enabled)},
		{store.SettingBackupIntervalHours, strconv.Itoa(req.IntervalHours)},
		{store.SettingBackupRetentionCount, strconv.Itoa(req.RetentionCount)},
	} {
		if err := s.opts.Store.UpsertSetting(ctx, kv[0], kv[1]); err != nil {
			s.handleStoreError(w, "save "+kv[0], err)
			return
		}
	}

	detail := fmt.Sprintf("enabled=%t interval_hours=%d retention_count=%d", req.Enabled, req.IntervalHours, req.RetentionCount)
	_ = s.opts.Store.RecordAudit(ctx, "admin_backup_schedule_update", "", auditClientIP(ctx), detail)
	if req.Enabled {
		s.wakeBackupScheduler()
	}

	updated, err := s.loadAutoBackupStatus(ctx)
	if err != nil {
		s.handleStoreError(w, "reload backup schedule", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"enabled":         updated.Enabled,
		"interval_hours":  updated.IntervalHours,
		"retention_count": updated.RetentionCount,
		"last_auto_at":    updated.LastAutoAt,
		"next_due_at":     updated.NextDueAt,
		"auto":            updated,
	})
}

// StartBackupScheduler starts the background automatic backup ticker loop.
func (s *Server) StartBackupScheduler(ctx context.Context) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	if s.schedCancel != nil {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.schedCancel = cancel
	s.schedWG.Add(1)
	go s.backupSchedulerLoop(runCtx)
}

// StopBackupScheduler halts the background automatic backup loop and waits for completion.
func (s *Server) StopBackupScheduler() {
	if s == nil {
		return
	}
	s.schedMu.Lock()
	cancel := s.schedCancel
	s.schedCancel = nil
	s.schedMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.schedWG.Wait()
}

func (s *Server) wakeBackupScheduler() {
	if s != nil && s.schedWake != nil {
		select {
		case s.schedWake <- struct{}{}:
		default:
		}
	}
}

func (s *Server) backupSchedulerLoop(ctx context.Context) {
	defer s.schedWG.Done()
	tickDur := s.opts.AutoBackupTick
	if tickDur <= 0 {
		tickDur = defaultAutoBackupCheckTick
	}
	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	s.checkAndRunAutoBackup(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.checkAndRunAutoBackup(ctx)
		case <-s.schedWake:
			s.checkAndRunAutoBackup(ctx)
		}
	}
}

func (s *Server) checkAndRunAutoBackup(ctx context.Context) {
	if ctx.Err() != nil || s.isRestoreActive() {
		return
	}
	st, err := s.loadAutoBackupStatus(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Warn("auto-backup schedule check failed", "err", err)
		}
		return
	}
	if !st.Enabled {
		return
	}

	now := s.now().UTC()
	if st.LastAutoAt != nil && now.Before(st.LastAutoAt.Add(time.Duration(st.IntervalHours)*time.Hour)) {
		return
	}

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if err := s.ensureSafeBackupDir(); err != nil {
		s.logger.Error("auto-backup directory check failed", "err", err)
		return
	}
	if s.opts.Accounting != nil {
		if err := s.opts.Accounting.FlushNow(runCtx); err != nil && runCtx.Err() == nil {
			s.logger.Warn("pre-auto-backup accounting flush incomplete", "err", err)
		}
	}

	name := uniqueBackupFilename(s.opts.BackupDir, backupPrefixAuto, now)
	dest := filepath.Join(s.opts.BackupDir, name)
	if s.isSameAsLiveDBPath(dest) {
		s.logger.Error("auto-backup destination conflicts with live db", "dest", dest)
		return
	}
	if err := s.opts.Store.Backup(runCtx, dest); err != nil {
		if runCtx.Err() == nil {
			s.logger.Error("scheduled auto-backup failed", "err", err)
		}
		return
	}

	_ = s.opts.Store.UpsertSetting(runCtx, store.SettingBackupLastAutoAt, strconv.FormatInt(now.Unix(), 10))
	pruned := s.pruneAutoBackups(st.RetentionCount)

	_ = s.opts.Store.RecordAudit(runCtx, "auto_backup_created", "", "scheduler", fmt.Sprintf("file=%s pruned=%d", name, pruned))
	s.logger.Info("scheduled sqlite auto-backup created", "event", "auto_backup_created", "file", name, "pruned", pruned)
	if s.opts.Notifier != nil {
		s.opts.Notifier.Notify(notify.Event{
			Type:     notify.EventBackupComplete,
			Severity: "info",
			Subject:  "Scheduled SQLite auto-backup created",
			Message:  "Automatic snapshot written to " + name,
			Key:      name,
		})
	}
	cancel()

	// Derive a dedicated 2m upload context strictly AFTER the 30s VACUUM INTO finishes.
	if s.opts.Bot != nil && ctx.Err() == nil {
		s.pushAutoBackupToTelegram(ctx, dest, name)
	}
}

func (s *Server) pushAutoBackupToTelegram(ctx context.Context, dest, name string) {
	notifyCfg, err := s.loadNotifyConfig(ctx)
	if err != nil || !notifyCfg.AutoBackupTelegram || strings.TrimSpace(notifyCfg.TelegramBotToken) == "" || notifyCfg.AdminChatID <= 0 {
		return
	}
	info, err := os.Lstat(dest)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return
	}
	uploadCtx, uploadCancel := context.WithTimeout(ctx, 2*time.Minute)
	defer uploadCancel()
	if err := s.opts.Bot.SendAutoBackup(uploadCtx, dest, name, info.Size()); err != nil && ctx.Err() == nil {
		s.logger.Warn("scheduled auto-backup telegram upload failed",
			"file", name,
			"err", notify.Redact(err.Error(), notifyCfg.TelegramBotToken))
	}
}

// pruneAutoBackups deletes excess auto-vextunnel-*.db files beyond retentionCount.
// It strictly ignores manual snapshots, custom-named snapshots, and pre-restore-*.db snapshots.
func (s *Server) pruneAutoBackups(retentionCount int) int {
	if retentionCount < minAutoBackupRetention {
		retentionCount = minAutoBackupRetention
	}
	cleanDir := filepath.Clean(s.opts.BackupDir)
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return 0
	}

	type autoCandidate struct {
		name    string
		path    string
		modTime time.Time
	}
	var candidates []autoCandidate
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, backupPrefixAuto) || !strings.HasSuffix(name, ".db") || !isValidBackupFilename(name) {
			continue
		}
		fullPath := filepath.Join(cleanDir, name)
		info, lErr := os.Lstat(fullPath)
		if lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || s.isSameAsLiveDBInfo(fullPath, info) {
			continue
		}
		candidates = append(candidates, autoCandidate{name: name, path: fullPath, modTime: info.ModTime().UTC()})
	}
	if len(candidates) <= retentionCount {
		return 0
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].modTime.After(candidates[j].modTime)
		}
		return candidates[i].name > candidates[j].name
	})

	pruned := 0
	for _, old := range candidates[retentionCount:] {
		if os.Remove(old.path) == nil {
			pruned++
		}
	}
	return pruned
}
