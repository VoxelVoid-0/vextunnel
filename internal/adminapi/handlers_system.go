package adminapi

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

// VLESSRuntimeSummary describes active VLESS transport settings reported by GET /v1/system.
type VLESSRuntimeSummary struct {
	Enabled           bool   `json:"enabled"`
	WSPath            string `json:"ws_path"`
	AllowWSTLS        bool   `json:"allow_ws_tls"`
	AllowTCPTLS       bool   `json:"allow_tcp_tls"`
	AllowWSPlain      bool   `json:"allow_ws_plain"`
	UDPEnabled        bool   `json:"udp_enabled"`
	MaxStreamsPerUser int    `json:"max_streams_per_user"`
}

// ListenerRuntimeSummary describes a configured ingress listener reported by GET /v1/system.
type ListenerRuntimeSummary struct {
	ID             string   `json:"id"`
	Addr           string   `json:"addr"`
	Port           int      `json:"port"`
	Mode           string   `json:"mode"`
	Enabled        bool     `json:"enabled"`
	Label          string   `json:"label,omitempty"`
	Protocols      []string `json:"protocols,omitempty"`
	WSPath         string   `json:"ws_path,omitempty"`
	PublicHost     string   `json:"public_host,omitempty"`
	SNI            string   `json:"sni,omitempty"`
	ExposePortal   bool     `json:"expose_portal"`
	ExposeWebAdmin bool     `json:"expose_web_admin"`
	Egress         string   `json:"egress,omitempty"`
	ActiveSessions int      `json:"active_sessions"`
}

// SystemResponse represents the typed payload returned by GET /v1/system.
type SystemResponse struct {
	Status           string                   `json:"status"`
	Version          string                   `json:"version"`
	UptimeSec        int64                    `json:"uptime_sec"`
	Host             telemetry.Snapshot       `json:"host"`
	OnlineUsers      int                      `json:"online_users"`
	ActiveDevices    int                      `json:"active_devices"`
	ActiveSessions   int                      `json:"active_sessions"`
	ActiveTCPConns   int64                    `json:"active_tcp_conns"`
	ActiveUDPStreams int64                    `json:"active_udp_streams"`
	LiveUpBPS        int64                    `json:"live_up_bps"`
	LiveDownBPS      int64                    `json:"live_down_bps"`
	PublicHost       string                   `json:"public_host"`
	PortalEnabled    bool                     `json:"portal_enabled"`
	PortalURL        string                   `json:"portal_url"`
	Listeners        []ListenerRuntimeSummary `json:"listeners"`
	VLESS            VLESSRuntimeSummary      `json:"vless"`
	DB               store.DBStats            `json:"db"`
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	dbStats, err := s.opts.Store.Stats(r.Context())
	if err != nil {
		s.handleStoreError(w, "system db stats", err)
		return
	}

	var hostSnap telemetry.Snapshot
	if s.opts.Telemetry != nil {
		hostSnap = s.opts.Telemetry.Collect()
	}

	var (
		onlineUsers      int
		activeDevices    int
		activeSessions   int
		activeTCPConns   int64
		activeUDPStreams int64
		liveUpBPS        int64
		liveDownBPS      int64
	)
	if s.opts.Accounting != nil {
		for _, m := range s.opts.Accounting.AllUserLiveMetrics() {
			if m.ActiveSessions > 0 {
				onlineUsers++
			}
			activeDevices += m.ActiveDevices
			activeSessions += m.ActiveSessions
		}
		activeTCPConns = s.opts.Accounting.ActiveTCPConns()
		activeUDPStreams = s.opts.Accounting.ActiveUDPStreams()
		liveUpBPS = s.opts.Accounting.GlobalUpBPS()
		liveDownBPS = s.opts.Accounting.GlobalDownBPS()
	}

	uptime := int64(time.Since(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	wsPath := s.opts.VLESS.WSPath
	if wsPath == "" {
		wsPath = "/vless"
	}

	listeners := s.buildListenerSummaries()

	publicHost, portalURL := resolveSystemPortalMeta(s.opts.Portal)
	if s.publicIP != nil {
		hostSnap.HostIPv4, hostSnap.HostIPv4Scope = s.publicIP.Resolve(hostSnap.HostIPv4, publicHost)
	} else if hostSnap.HostIPv4 != "" && hostSnap.HostIPv4Scope == "" {
		hostSnap.HostIPv4Scope = telemetry.ClassifyIPv4Scope(hostSnap.HostIPv4)
	}

	writeJSON(w, http.StatusOK, SystemResponse{
		Status:           "ok",
		Version:          s.opts.Version,
		UptimeSec:        uptime,
		Host:             hostSnap,
		OnlineUsers:      onlineUsers,
		ActiveDevices:    activeDevices,
		ActiveSessions:   activeSessions,
		ActiveTCPConns:   activeTCPConns,
		ActiveUDPStreams: activeUDPStreams,
		LiveUpBPS:        liveUpBPS,
		LiveDownBPS:      liveDownBPS,
		PublicHost:       publicHost,
		PortalEnabled:    s.opts.Portal.Enabled,
		PortalURL:        portalURL,
		Listeners:        listeners,
		VLESS: VLESSRuntimeSummary{
			Enabled:           s.opts.VLESS.Enabled,
			WSPath:            wsPath,
			AllowWSTLS:        s.opts.VLESS.AllowWSTLS,
			AllowTCPTLS:       s.opts.VLESS.AllowTCPTLS,
			AllowWSPlain:      s.opts.VLESS.AllowWSPlain,
			UDPEnabled:        s.opts.VLESS.UDPEnabled,
			MaxStreamsPerUser: s.opts.VLESS.MaxStreamsPerUser,
		},
		DB: dbStats,
	})
}

// resolveSystemPortalMeta derives safe public host and base portal URL without exposing any user token.
func resolveSystemPortalMeta(cfg config.PortalConfig) (publicHost, portalURL string) {
	publicHost = strings.TrimSpace(cfg.PublicHost)
	rawBase := strings.TrimSpace(cfg.PublicBaseURL)
	if rawBase != "" {
		if u, err := url.Parse(rawBase); err == nil && u.Scheme != "" && u.Host != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			if idx := strings.Index(u.Path, "/sub/"); idx >= 0 {
				u.Path = u.Path[:idx]
			}
			u.Path = strings.TrimRight(u.Path, "/")
			portalURL = strings.TrimRight(u.String(), "/")
			if publicHost == "" {
				publicHost = u.Hostname()
			}
			return publicHost, portalURL
		}
		portalURL = strings.TrimRight(rawBase, "/")
		return publicHost, portalURL
	}
	if publicHost != "" {
		switch cfg.PublicPort {
		case 80:
			portalURL = "http://" + publicHost
		case 0, 443:
			portalURL = "https://" + publicHost
		default:
			portalURL = fmt.Sprintf("https://%s:%d", publicHost, cfg.PublicPort)
		}
	}
	return publicHost, portalURL
}
