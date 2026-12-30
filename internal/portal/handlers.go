package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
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
	Title             string         `json:"title,omitempty"`
	Notice            string         `json:"notice,omitempty"`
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
	MaxSpeedMbps      int            `json:"max_speed_mbps,omitempty"`
	SpeedCapText      string         `json:"speed_cap_text,omitempty"`
	QuotaResetCycle   string         `json:"quota_reset_cycle,omitempty"`
	NextQuotaResetAt  *time.Time     `json:"next_quota_reset_at,omitempty"`
	QuotaResetText    string         `json:"quota_reset_text,omitempty"`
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
	Notice               string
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
	HasSpeedCap          bool
	SpeedCapText         string
	HasQuotaReset        bool
	QuotaResetText       string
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

	portalTitle, portalNotice := ResolvePortalBranding(r.Context(), s.opts.Store, s.opts.Title, "")
	vlessLinks := BuildVLESSURIs(*u, s.opts.PublicHost, portalTitle, s.opts.VLESS, s.opts.Listeners)
	if subFmt, ok := resolveMachineSubFormat(r); ok {
		s.serveMachineSub(w, r, subFmt, u, portalTitle, totalUp, totalDown, vlessLinks)
		return
	}

	now := s.opts.Now()
	usage := computeUsage(u.QuotaBytes, totalUp, totalDown, totalUsed)
	effectiveStatus := u.EffectiveStatus(now, pendUp+pendDown)
	statusKey, statusLabel := formatStatusLabel(effectiveStatus)
	expText, daysLeftText := formatExpiryForUser(u, now)
	policyMeta := formatPortalPolicyMeta(u, now)
	endpoints := resolvePortalEndpointsForUser(s.opts, *u)
	var activeEp endpointView
	if len(endpoints) > 0 {
		activeEp = endpoints[0]
	}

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
		s.writeSubProfileHeaders(w, u, portalTitle, "json", totalUp, totalDown)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(subJSONResponse{
			Title:             portalTitle,
			Notice:            portalNotice,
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
			MaxSpeedMbps:      policyMeta.MaxSpeedMbps,
			SpeedCapText:      policyMeta.SpeedCapText,
			QuotaResetCycle:   policyMeta.QuotaResetCycle,
			NextQuotaResetAt:  policyMeta.NextQuotaResetAt,
			QuotaResetText:    policyMeta.QuotaResetText,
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
	hasSSH := u.HasProtocol(store.ProtoSSH) && len(endpoints) > 0
	hasVLESSProto := u.HasProtocol(store.ProtoVLESSTCP) || u.HasProtocol(store.ProtoVLESSWS)
	hasVLESS := hasVLESSProto && len(vlessLinks) > 0
	wsPath := strings.TrimSpace(s.opts.VLESS.WSPath)
	if wsPath == "" {
		wsPath = "/vless"
	}
	vlessSNI := s.opts.PublicHost
	isIP := isIPv4Literal(vlessSNI)
	if len(vlessLinks) > 0 {
		for _, l := range vlessLinks {
			if l.Path != "" {
				wsPath = l.Path
				break
			}
		}
		vlessSNI = ""
		isIP = true
		for _, l := range vlessLinks {
			if l.SNI != "" {
				vlessSNI = l.SNI
				isIP = false
				break
			}
		}
	} else if isIP {
		vlessSNI = ""
	}
	displayHost := s.opts.PublicHost
	if activeEp.Host != "" {
		displayHost = activeEp.Host
	}
	subPath := "/sub/" + token
	if base := strings.TrimRight(strings.TrimSpace(s.opts.PublicBaseURL), "/"); base != "" {
		subPath = base + subPath
	}
	showAlert, alertClass, alertTitle, alertBody := buildStatusBanner(statusKey, usage)
	s.renderHTML(w, r, pageView{
		Nonce:                nonceFromContext(r.Context()),
		Title:                portalTitle,
		Notice:               portalNotice,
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
		HasSpeedCap:          policyMeta.SpeedCapText != "",
		SpeedCapText:         policyMeta.SpeedCapText,
		HasQuotaReset:        policyMeta.QuotaResetText != "",
		QuotaResetText:       policyMeta.QuotaResetText,
		ExpiresText:          expText,
		DaysLeftText:         daysLeftText,
		Note:                 u.Note,
		PublicHost:           displayHost,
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
