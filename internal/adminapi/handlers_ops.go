package adminapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbStats, err := s.opts.Store.Stats(r.Context())
	if err != nil {
		s.handleStoreError(w, "health stats", err)
		return
	}
	var sessions []accounting.SessionInfo
	var pendUp, pendDown int64
	if s.opts.Accounting != nil {
		sessions = s.opts.Accounting.ActiveSessions()
		pendUp, pendDown = s.opts.Accounting.TotalPendingBytes()
	}
	uptime := int64(time.Since(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"version":            s.opts.Version,
		"uptime_sec":         uptime,
		"active_sessions":    len(sessions),
		"pending_up_bytes":   pendUp,
		"pending_down_bytes": pendDown,
		"db":                 dbStats,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	type sessionOut struct {
		ID          uint64    `json:"id"`
		Username    string    `json:"username"`
		ClientIP    string    `json:"client_ip"`
		Proto       string    `json:"proto,omitempty"`
		InboundID   string    `json:"inbound_id,omitempty"`
		ConnectedAt time.Time `json:"connected_at"`
		UpBytes     int64     `json:"up_bytes"`
		DownBytes   int64     `json:"down_bytes"`
	}
	type userSpeedOut struct {
		UpBPS   int64 `json:"up_bps"`
		DownBPS int64 `json:"down_bps"`
	}
	var raw []accounting.SessionInfo
	var metrics map[string]accounting.UserLiveMetrics
	if s.opts.Accounting != nil {
		raw = s.opts.Accounting.ActiveSessions()
		metrics = s.opts.Accounting.AllUserLiveMetrics()
	}
	out := make([]sessionOut, 0, len(raw))
	userSpeeds := make(map[string]userSpeedOut)
	for _, sess := range raw {
		out = append(out, sessionOut{
			ID:          sess.ID,
			Username:    sess.Username,
			ClientIP:    sess.ClientIP.String(),
			Proto:       string(sess.Proto),
			InboundID:   sess.InboundID,
			ConnectedAt: sess.ConnectedAt,
			UpBytes:     sess.UpBytes,
			DownBytes:   sess.DownBytes,
		})
		if sess.Username != "" {
			if _, ok := userSpeeds[sess.Username]; !ok {
				m := metrics[sess.Username]
				userSpeeds[sess.Username] = userSpeedOut{
					UpBPS:   m.LiveUpBPS,
					DownBPS: m.LiveDownBPS,
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions":    out,
		"user_speeds": userSpeeds,
	})
}

func (s *Server) handleKickSession(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	clean := strings.TrimPrefix(rawID, "sess-")
	idNum, err := strconv.ParseUint(clean, 10, 64)
	if err != nil || idNum == 0 {
		writeError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	if s.opts.Accounting == nil || !s.opts.Accounting.KickSession(rawID) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_session_kick", "", auditClientIP(r.Context()), "session="+rawID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "kicked": true, "id": rawID})
}

func (s *Server) handleDailyUsage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	username := strings.TrimSpace(q.Get("username"))
	days := 30
	if rawDays := strings.TrimSpace(q.Get("days")); rawDays != "" {
		v, err := strconv.Atoi(rawDays)
		if err != nil || v < 1 || v > 365 {
			writeError(w, http.StatusBadRequest, "days must be between 1 and 365")
			return
		}
		days = v
	}
	items, err := s.opts.Store.ListDailyUsage(r.Context(), username, days)
	if err != nil {
		s.handleStoreError(w, "list daily usage", err)
		return
	}
	if items == nil {
		items = []store.DailyUsage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"daily_usage": items})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	username := strings.TrimSpace(q.Get("username"))
	limit := 50
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = v
	}
	logs, err := s.opts.Store.ListAuditLogs(r.Context(), username, limit)
	if err != nil {
		s.handleStoreError(w, "list audit logs", err)
		return
	}
	if logs == nil {
		logs = []store.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

// handleListLogs returns recent in-memory daemon logs in chronological order
// (oldest to newest of the most recent limit entries, default 50, max 200).
func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	limit := DefaultLogListLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > MaxLogListLimit {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = v
	}
	entries := []LogEntry{}
	if s.opts.LogBuffer != nil {
		entries = s.opts.LogBuffer.Recent(limit)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":  entries,
		"order": "chronological",
	})
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Filename string `json:"filename"`
	}
	if r.ContentLength != 0 {
		if !decodeJSONBody(w, r, &req) {
			return
		}
	}

	if err := s.ensureSafeBackupDir(); err != nil {
		s.logger.Error("failed to prepare backup dir", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	name := strings.TrimSpace(req.Filename)
	if name == "" {
		name = uniqueBackupFilename(s.opts.BackupDir, "vextunnel-", s.now().UTC())
	} else if !isValidBackupFilename(name) {
		writeError(w, http.StatusBadRequest, "invalid backup filename")
		return
	}

	dest := filepath.Join(s.opts.BackupDir, name)
	if s.isSameAsLiveDBPath(dest) {
		writeError(w, http.StatusBadRequest, "backup filename conflicts with live database")
		return
	}
	if _, err := os.Lstat(dest); err == nil {
		writeError(w, http.StatusConflict, "backup file already exists")
		return
	} else if !os.IsNotExist(err) {
		s.logger.Error("failed to stat backup target", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if s.opts.Accounting != nil {
		if err := s.opts.Accounting.FlushNow(r.Context()); err != nil {
			s.logger.Warn("pre-backup accounting flush incomplete", "err", err)
		}
	}
	if err := s.opts.Store.Backup(r.Context(), dest); err != nil {
		s.handleStoreError(w, "backup store", err)
		return
	}
	var sizeBytes int64
	if info, err := os.Lstat(dest); err == nil && info.Mode().IsRegular() {
		sizeBytes = info.Size()
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_backup", "", auditClientIP(r.Context()), name)
	if s.opts.Notifier != nil {
		s.opts.Notifier.Notify(notify.Event{
			Type:     notify.EventBackupComplete,
			Severity: "info",
			Subject:  "SQLite backup created",
			Message:  "Online snapshot written to " + name,
			Key:      name,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"file":       name,
		"size_bytes": sizeBytes,
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return false
	}
	return true
}

func (s *Server) handleStoreError(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, store.ErrUserNotFound):
		writeError(w, http.StatusNotFound, "user not found")
	case errors.Is(err, store.ErrUserExists):
		writeError(w, http.StatusConflict, "user already exists")
	case errors.Is(err, store.ErrPlanNotFound):
		writeError(w, http.StatusNotFound, "plan not found")
	case errors.Is(err, store.ErrPlanExists):
		writeError(w, http.StatusConflict, "plan already exists")
	case errors.Is(err, store.ErrPlanLimitReached):
		writeError(w, http.StatusConflict, "maximum number of plans reached")
	case errors.Is(err, store.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid input")
	default:
		s.logger.Error("adminapi store error", "op", op, "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
