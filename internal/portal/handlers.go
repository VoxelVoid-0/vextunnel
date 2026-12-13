package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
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
	Username          string         `json:"username"`
	Protocols         []string       `json:"protocols,omitempty"`
	Status            string         `json:"status"`
	StatusLabel       string         `json:"status_label"`
	HasQuota          bool           `json:"has_quota"`
	QuotaBytes        int64          `json:"quota_bytes"`
	UsedUpBytes       int64          `json:"used_up_bytes"`
	UsedDownBytes     int64          `json:"used_down_bytes"`
	UsedBytes         int64          `json:"used_bytes"`
	RemainingBytes    int64          `json:"remaining_bytes"`
	UsagePercent      int            `json:"usage_percent"`
	UsagePercentExact float64        `json:"usage_percent_exact"`
	UsedHuman         string         `json:"used_human"`
	QuotaHuman        string         `json:"quota_human"`
	UpHuman           string         `json:"up_human"`
	DownHuman         string         `json:"down_human"`
	RemainingHuman    string         `json:"remaining_human"`
	ActiveSessions    int            `json:"active_sessions"`
	MaxDevices        int            `json:"max_devices"`
	ExpiresAt         *time.Time     `json:"expires_at,omitempty"`
	ExpiresText       string         `json:"expires_text"`
	DaysLeftText      string         `json:"days_left_text"`
	Endpoints         []endpointView `json:"endpoints,omitempty"`
	VLESSLinks        []VLESSLink    `json:"vless_links,omitempty"`
	Daily             []dailyView    `json:"daily_usage"`
}

type pageView struct {
	Nonce                string
	Title                string
	Username             string
	Status               string
	StatusLabel          string
	ShowAlert            bool
	AlertClass           string
	AlertTitle           string
	AlertBody            string
	RingClass            string
	HasQuota             bool
	UsagePercent         float64
	UsagePercentText     string
	UsedHuman            string
	QuotaHuman           string
	UpHuman              string
	DownHuman            string
	RemainingText        string
	ActiveSessions       int
	MaxDevices           int
	ExpiresText          string
	DaysLeftText         string
	Note                 string
	PublicHost           string
	PublicPort           int
	Endpoints            []endpointView
	ActiveEndpoint       endpointView
	HasMultipleEndpoints bool
	UDPGWEnabled         bool
	UDPGWPort            int
	SubPath              string
	PayloadSnippet       string
	HasSSH               bool
	HasVLESS             bool
	HasVLESSProto        bool
	IsCombo              bool
	VLESSUUID            string
	VLESSPath            string
	VLESSSNI             string
	VLESSIsIP            bool
	VLESSLinks           []VLESSLink
	Daily                []dailyView
}

type usageSummary struct {
	hasQuota       bool
	remaining      int64
	pctInt         int
	pctFloat       float64
	pctText        string
	ringClass      string
	quotaHuman     string
	remainingHuman string
	usedHuman      string
	upHuman        string
	downHuman      string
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
		m := s.opts.Accounting.UserLiveMetrics(u.Username)
		pendUp = m.PendingUp
		pendDown = m.PendingDown
		activeSess = m.ActiveDevices
		if activeSess == 0 && m.ActiveSessions > 0 {
			activeSess = m.ActiveSessions
		}
	}
	totalUp := u.UsedUpBytes + pendUp
	totalDown := u.UsedDownBytes + pendDown
	totalUsed := u.UsedBytes + pendUp + pendDown

	vlessLinks := BuildVLESSURIs(*u, s.opts.PublicHost, s.opts.Title, s.opts.VLESS, s.opts.Listeners)
	if v2rayFmt, ok := wantsV2RaySub(r); ok {
		serveV2RaySub(w, r, v2rayFmt, u, s.opts.Title, totalUp, totalDown, vlessLinks)
		return
	}

	now := s.opts.Now()
	usage := computeUsage(u.QuotaBytes, totalUp, totalDown, totalUsed)
	effectiveStatus := u.EffectiveStatus(now, pendUp+pendDown)
	statusKey, statusLabel := formatStatusLabel(effectiveStatus)
	expText, daysLeftText := formatExpiryForUser(u, now)
	endpoints := resolvePortalEndpoints(s.opts)
	activeEp := endpoints[0]

	dailyRows, err := s.opts.Store.ListDailyUsage(r.Context(), u.Username, 14)
	if err != nil {
		s.logger.Warn("portal daily usage query failed", "err", err)
	}
	dailyViews := buildDailyViews(dailyRows)

	protos := store.SplitProtocols(u.Protocols)
	if len(protos) == 0 {
		protos = []string{store.ProtoSSH}
	}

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
			Protocols:         protos,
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
			Endpoints:         endpoints,
			VLESSLinks:        vlessLinks,
			Daily:             dailyViews,
		})
		return
	}

	for i := range vlessLinks {
		if svg, qrErr := RenderQRSVG(vlessLinks[i].URI); qrErr == nil {
			vlessLinks[i].QRSvg = template.HTML(svg)
		} else {
			s.logger.Warn("portal qr encode failed", "id", vlessLinks[i].ID, "err", qrErr)
		}
	}

	udpgwPort := s.opts.UDPGWPort
	if udpgwPort <= 0 {
		udpgwPort = 7300
	}
	hasSSH := u.HasProtocol(store.ProtoSSH)
	hasVLESSProto := u.HasProtocol(store.ProtoVLESSTCP) || u.HasProtocol(store.ProtoVLESSWS)
	hasVLESS := hasVLESSProto && len(vlessLinks) > 0
	wsPath := strings.TrimSpace(s.opts.VLESS.WSPath)
	if wsPath == "" {
		wsPath = "/vless"
	}
	isIP := isIPv4Literal(s.opts.PublicHost)
	vlessSNI := s.opts.PublicHost
	if isIP {
		vlessSNI = ""
	}
	subPath := "/sub/" + token
	if base := strings.TrimRight(strings.TrimSpace(s.opts.PublicBaseURL), "/"); base != "" {
		subPath = base + subPath
	}
	showAlert, alertClass, alertTitle, alertBody := buildStatusBanner(statusKey, usage)
	s.renderHTML(w, r, pageView{
		Nonce:                nonceFromContext(r.Context()),
		Title:                s.opts.Title,
		Username:             u.Username,
		Status:               statusKey,
		StatusLabel:          statusLabel,
		ShowAlert:            showAlert,
		AlertClass:           alertClass,
		AlertTitle:           alertTitle,
		AlertBody:            alertBody,
		RingClass:            usage.ringClass,
		HasQuota:             usage.hasQuota,
		UsagePercent:         usage.pctFloat,
		UsagePercentText:     usage.pctText,
		UsedHuman:            usage.usedHuman,
		QuotaHuman:           usage.quotaHuman,
		UpHuman:              usage.upHuman,
		DownHuman:            usage.downHuman,
		RemainingText:        usage.remainingHuman,
		ActiveSessions:       activeSess,
		MaxDevices:           u.MaxDevices,
		ExpiresText:          expText,
		DaysLeftText:         daysLeftText,
		Note:                 u.Note,
		PublicHost:           s.opts.PublicHost,
		PublicPort:           activeEp.Port,
		Endpoints:            endpoints,
		ActiveEndpoint:       activeEp,
		HasMultipleEndpoints: len(endpoints) > 1,
		UDPGWEnabled:         !s.opts.UDPGWDisabled,
		UDPGWPort:            udpgwPort,
		SubPath:              subPath,
		PayloadSnippet:       activeEp.Payload,
		HasSSH:               hasSSH,
		HasVLESS:             hasVLESS,
		HasVLESSProto:        hasVLESSProto,
		IsCombo:              hasSSH && hasVLESS,
		VLESSUUID:            u.UUID,
		VLESSPath:            wsPath,
		VLESSSNI:             vlessSNI,
		VLESSIsIP:            isIP,
		VLESSLinks:           vlessLinks,
		Daily:                dailyViews,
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
