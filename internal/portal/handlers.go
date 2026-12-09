package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	Percent    int    `json:"percent"`
}

type subJSONResponse struct {
	Username          string      `json:"username"`
	Status            string      `json:"status"`
	StatusLabel       string      `json:"status_label"`
	HasQuota          bool        `json:"has_quota"`
	QuotaBytes        int64       `json:"quota_bytes"`
	UsedUpBytes       int64       `json:"used_up_bytes"`
	UsedDownBytes     int64       `json:"used_down_bytes"`
	UsedBytes         int64       `json:"used_bytes"`
	RemainingBytes    int64       `json:"remaining_bytes"`
	UsagePercent      int         `json:"usage_percent"`
	UsagePercentExact float64     `json:"usage_percent_exact"`
	UsedHuman         string      `json:"used_human"`
	QuotaHuman        string      `json:"quota_human"`
	UpHuman           string      `json:"up_human"`
	DownHuman         string      `json:"down_human"`
	RemainingHuman    string      `json:"remaining_human"`
	ActiveSessions    int         `json:"active_sessions"`
	MaxDevices        int         `json:"max_devices"`
	ExpiresAt         *time.Time  `json:"expires_at,omitempty"`
	ExpiresText       string      `json:"expires_text"`
	DaysLeftText      string      `json:"days_left_text"`
	Daily             []dailyView `json:"daily_usage"`
}

type pageView struct {
	Nonce            string
	Title            string
	Username         string
	Status           string
	StatusLabel      string
	RingClass        string
	HasQuota         bool
	UsagePercent     float64
	UsagePercentText string
	UsedHuman        string
	QuotaHuman       string
	UpHuman          string
	DownHuman        string
	RemainingText    string
	ActiveSessions   int
	MaxDevices       int
	ExpiresText      string
	DaysLeftText     string
	Note             string
	PublicHost       string
	PublicPort       int
	UDPGWEnabled     bool
	UDPGWPort        int
	SubPath          string
	PayloadSnippet   string
	Daily            []dailyView
}

type usageSummary struct {
	hasQuota         bool
	remaining        int64
	pctInt           int
	pctFloat         float64
	pctText          string
	ringClass        string
	quotaHuman       string
	remainingHuman   string
	usedHuman        string
	upHuman          string
	downHuman        string
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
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

	usage := computeUsage(u.QuotaBytes, totalUp, totalDown, totalUsed)
	statusKey, statusLabel := formatStatusLabel(u.Status)
	expText, daysLeftText := formatExpiry(u.ExpiresAt, s.opts.Now())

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
			Username:          u.Username,
			Status:            statusKey,
			StatusLabel:       statusLabel,
			HasQuota:          usage.hasQuota,
			QuotaBytes:        u.QuotaBytes,
			UsedUpBytes:       totalUp,
			UsedDownBytes:     totalDown,
			UsedBytes:         totalUsed,
			RemainingBytes:    usage.remaining,
			UsagePercent:      usage.pctInt,
			UsagePercentExact: usage.pctFloat,
			UsedHuman:         usage.usedHuman,
			QuotaHuman:        usage.quotaHuman,
			UpHuman:           usage.upHuman,
			DownHuman:         usage.downHuman,
			RemainingHuman:    usage.remainingHuman,
			ActiveSessions:    activeSess,
			MaxDevices:        u.MaxDevices,
			ExpiresAt:         exp,
			ExpiresText:       expText,
			DaysLeftText:      daysLeftText,
			Daily:             dailyViews,
		})
		return
	}

	udpgwPort := s.opts.UDPGWPort
	if udpgwPort <= 0 {
		udpgwPort = 7300
	}
	payload := fmt.Sprintf("GET / HTTP/1.1[crlf]Host: %s[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]", s.opts.PublicHost)
	s.renderHTML(w, r, pageView{
		Nonce:            nonceFromContext(r.Context()),
		Title:            s.opts.Title,
		Username:         u.Username,
		Status:           statusKey,
		StatusLabel:      statusLabel,
		RingClass:        usage.ringClass,
		HasQuota:         usage.hasQuota,
		UsagePercent:     usage.pctFloat,
		UsagePercentText: usage.pctText,
		UsedHuman:        usage.usedHuman,
		QuotaHuman:       usage.quotaHuman,
		UpHuman:          usage.upHuman,
		DownHuman:        usage.downHuman,
		RemainingText:    usage.remainingHuman,
		ActiveSessions:   activeSess,
		MaxDevices:       u.MaxDevices,
		ExpiresText:      expText,
		DaysLeftText:     daysLeftText,
		Note:             u.Note,
		PublicHost:       s.opts.PublicHost,
		PublicPort:       s.opts.PublicPort,
		UDPGWEnabled:     !s.opts.UDPGWDisabled,
		UDPGWPort:        udpgwPort,
		SubPath:          "/sub/" + token,
		PayloadSnippet:   payload,
		Daily:            dailyViews,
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

func computeUsage(quotaBytes, totalUp, totalDown, totalUsed int64) usageSummary {
	summary := usageSummary{
		usedHuman:      formatBytes(totalUsed),
		upHuman:        formatBytes(totalUp),
		downHuman:      formatBytes(totalDown),
		quotaHuman:     "Unlimited",
		remainingHuman: "Unlimited",
		pctText:        "∞",
		ringClass:      "ring-unlimited",
	}
	if quotaBytes <= 0 {
		return summary
	}

	summary.hasQuota = true
	summary.quotaHuman = formatBytes(quotaBytes)
	rem := quotaBytes - totalUsed
	if rem < 0 {
		rem = 0
	}
	summary.remaining = rem
	summary.remainingHuman = formatBytes(rem)

	pctFloat := 0.0
	if totalUsed > 0 {
		pctFloat = (float64(totalUsed) * 100.0) / float64(quotaBytes)
	}
	if math.IsNaN(pctFloat) || math.IsInf(pctFloat, 0) || pctFloat < 0 {
		pctFloat = 0
	} else if pctFloat > 100 {
		pctFloat = 100
	}
	summary.pctFloat = math.Round(pctFloat*10) / 10
	summary.pctInt = int(pctFloat)
	summary.pctText = fmt.Sprintf("%.1f%%", summary.pctFloat)

	switch {
	case summary.pctFloat >= 95:
		summary.ringClass = "ring-danger"
	case summary.pctFloat >= 80:
		summary.ringClass = "ring-warn"
	default:
		summary.ringClass = "ring-ok"
	}
	return summary
}

func formatStatusLabel(raw string) (string, string) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return "unknown", "Unknown"
	}
	return key, strings.ToUpper(key[:1]) + key[1:]
}

func formatExpiry(expiresAt, now time.Time) (string, string) {
	if expiresAt.IsZero() {
		return "Never", "Never expires"
	}
	expUTC := expiresAt.UTC()
	expText := expUTC.Format("2006-01-02 15:04")
	rem := expUTC.Sub(now.UTC())
	switch {
	case rem <= 0:
		return expText, "Expired"
	case rem < 24*time.Hour:
		return expText, "< 1 day"
	case rem < 48*time.Hour:
		return expText, "1 day"
	default:
		return expText, fmt.Sprintf("%d days", int(rem/(24*time.Hour)))
	}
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
