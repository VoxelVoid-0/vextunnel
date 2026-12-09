package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type dailyView struct {
	DayUTC     string `json:"day_utc"`
	UpBytes    int64  `json:"up_bytes"`
	DownBytes  int64  `json:"down_bytes"`
	TotalHuman string `json:"total_human"`
	Percent    int    `json:"-"`
}

type subJSONResponse struct {
	Username       string      `json:"username"`
	Status         string      `json:"status"`
	QuotaBytes     int64       `json:"quota_bytes"`
	UsedUpBytes    int64       `json:"used_up_bytes"`
	UsedDownBytes  int64       `json:"used_down_bytes"`
	UsedBytes      int64       `json:"used_bytes"`
	RemainingBytes int64       `json:"remaining_bytes"`
	UsagePercent   int         `json:"usage_percent"`
	UsedHuman      string      `json:"used_human"`
	QuotaHuman     string      `json:"quota_human"`
	UpHuman        string      `json:"up_human"`
	DownHuman      string      `json:"down_human"`
	RemainingHuman string      `json:"remaining_human"`
	ActiveSessions int         `json:"active_sessions"`
	MaxDevices     int         `json:"max_devices"`
	ExpiresAt      *time.Time  `json:"expires_at,omitempty"`
	Daily          []dailyView `json:"daily_usage"`
}

type pageView struct {
	CSPNonce       string
	Title          string
	IsSubPage      bool
	Username       string
	Status         string
	BarClass       string
	UsagePercent   int
	UsedHuman      string
	QuotaHuman     string
	UpHuman        string
	DownHuman      string
	RemainingHuman string
	ActiveSessions int
	MaxDevices     int
	ExpiresText    string
	Note           string
	PublicHost     string
	PublicPort     int
	PayloadSnippet string
	Daily          []dailyView
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	s.renderHTML(w, r, pageView{
		CSPNonce: nonceFromContext(r.Context()),
		Title:    s.opts.Title,
	})
}

func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	if !subTokenRe.MatchString(token) {
		http.NotFound(w, r)
		return
	}

	u, err := s.opts.Store.GetUserBySubToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			http.NotFound(w, r)
			return
		}
		s.logger.Error("portal user lookup failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	var pendUp, pendDown int64
	var activeSess int
	if s.opts.Accounting != nil {
		pendUp, pendDown = s.opts.Accounting.PendingUsage(u.Username)
		activeSess = s.opts.Accounting.ActiveSessionCount(u.Username)
	}
	totalUp := u.UsedUpBytes + pendUp
	totalDown := u.UsedDownBytes + pendDown
	totalUsed := u.UsedBytes + pendUp + pendDown

	var remaining int64
	pct := 0
	quotaHuman := "Unlimited"
	remHuman := "Unlimited"
	if u.QuotaBytes > 0 {
		quotaHuman = formatBytes(u.QuotaBytes)
		remaining = u.QuotaBytes - totalUsed
		if remaining < 0 {
			remaining = 0
		}
		remHuman = formatBytes(remaining)
		pct = int((totalUsed * 100) / u.QuotaBytes)
		if pct > 100 {
			pct = 100
		}
	}

	dailyRows, err := s.opts.Store.ListDailyUsage(r.Context(), u.Username, 14)
	if err != nil {
		s.logger.Warn("portal daily usage query failed", "err", err)
	}
	dailyViews := buildDailyViews(dailyRows)

	if strings.EqualFold(r.URL.Query().Get("format"), "json") {
		var exp *time.Time
		if !u.ExpiresAt.IsZero() {
			t := u.ExpiresAt.UTC()
			exp = &t
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(subJSONResponse{
			Username:       u.Username,
			Status:         u.Status,
			QuotaBytes:     u.QuotaBytes,
			UsedUpBytes:    totalUp,
			UsedDownBytes:  totalDown,
			UsedBytes:      totalUsed,
			RemainingBytes: remaining,
			UsagePercent:   pct,
			UsedHuman:      formatBytes(totalUsed),
			QuotaHuman:     quotaHuman,
			UpHuman:        formatBytes(totalUp),
			DownHuman:      formatBytes(totalDown),
			RemainingHuman: remHuman,
			ActiveSessions: activeSess,
			MaxDevices:     u.MaxDevices,
			ExpiresAt:      exp,
			Daily:          dailyViews,
		})
		return
	}

	expText := "Never"
	if !u.ExpiresAt.IsZero() {
		expText = u.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	barClass := ""
	if pct >= 95 {
		barClass = "danger"
	} else if pct >= 80 {
		barClass = "warn"
	}

	payload := fmt.Sprintf("GET / HTTP/1.1[crlf]Host: %s[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]", s.opts.PublicHost)
	s.renderHTML(w, r, pageView{
		CSPNonce:       nonceFromContext(r.Context()),
		Title:          s.opts.Title,
		IsSubPage:      true,
		Username:       u.Username,
		Status:         u.Status,
		BarClass:       barClass,
		UsagePercent:   pct,
		UsedHuman:      formatBytes(totalUsed),
		QuotaHuman:     quotaHuman,
		UpHuman:        formatBytes(totalUp),
		DownHuman:      formatBytes(totalDown),
		RemainingHuman: remHuman,
		ActiveSessions: activeSess,
		MaxDevices:     u.MaxDevices,
		ExpiresText:    expText,
		Note:           u.Note,
		PublicHost:     s.opts.PublicHost,
		PublicPort:     s.opts.PublicPort,
		PayloadSnippet: payload,
		Daily:          dailyViews,
	})
}

func (s *Server) renderHTML(w http.ResponseWriter, _ *http.Request, view pageView) {
	var buf bytes.Buffer
	if err := s.tmpl.Execute(&buf, view); err != nil {
		s.logger.Error("portal template render failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func buildDailyViews(rows []store.DailyUsage) []dailyView {
	if len(rows) == 0 {
		return []dailyView{}
	}
	var maxTotal int64
	for _, row := range rows {
		if t := row.UpBytes + row.DownBytes; t > maxTotal {
			maxTotal = t
		}
	}
	out := make([]dailyView, 0, len(rows))
	for _, row := range rows {
		tot := row.UpBytes + row.DownBytes
		pct := 0
		if maxTotal > 0 {
			pct = int((tot * 100) / maxTotal)
		}
		out = append(out, dailyView{
			DayUTC:     row.DayUTC,
			UpBytes:    row.UpBytes,
			DownBytes:  row.DownBytes,
			TotalHuman: formatBytes(tot),
			Percent:    pct,
		})
	}
	return out
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	return fmt.Sprintf("%.2f %s", float64(n)/float64(div), suffixes[exp])
}
