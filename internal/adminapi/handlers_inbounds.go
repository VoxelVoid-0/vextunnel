package adminapi

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// InboundSummary describes a configured named inbound listener enriched with live
// session telemetry and explicit user binding counts.
type InboundSummary struct {
	ID              string   `json:"id"`
	Label           string   `json:"label,omitempty"`
	Addr            string   `json:"addr"`
	Port            int      `json:"port"`
	Mode            string   `json:"mode"`
	Protocols       []string `json:"protocols"`
	WSPath          string   `json:"ws_path,omitempty"`
	PublicHost      string   `json:"public_host,omitempty"`
	SNI             string   `json:"sni,omitempty"`
	ExposePortal    bool     `json:"expose_portal"`
	ExposeWebAdmin  bool     `json:"expose_web_admin"`
	Egress          string   `json:"egress"`
	Enabled         bool     `json:"enabled"`
	ActiveSessions  int      `json:"active_sessions"`
	OnlineUsers     int      `json:"online_users"`
	BoundUsersCount int      `json:"bound_users_count"`
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	users, err := s.opts.Store.ListUsers(r.Context())
	if err != nil {
		s.handleStoreError(w, "list users for inbound counts", err)
		return
	}
	boundCounts := make(map[string]int)
	for i := range users {
		for _, id := range store.SplitInbounds(users[i].AllowedInbounds) {
			boundCounts[id]++
		}
	}

	var liveStats map[string]accounting.InboundLiveStats
	if s.opts.Accounting != nil {
		liveStats = s.opts.Accounting.ActiveInboundStats()
	}

	cfg := s.inboundConfigSnapshot()
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	out := make([]InboundSummary, 0, len(s.opts.Listeners))

	for i, ln := range s.opts.Listeners {
		id := resolvedInboundID(ln, resolvedIDs, i)
		port := parseInboundPort(ln.Addr)
		protos := effectiveInboundProtocols(ln, s.opts.VLESS)
		pubHost := ln.EffectivePublicHost(s.opts.Portal.PublicHost)
		sni := ""
		wsPath := ""
		if ln.Mode == config.ModeWSS || ln.Mode == config.ModeWS {
			sni = ln.EffectiveSNI(pubHost)
			if ln.AllowsVLESSWS(s.opts.VLESS) || strings.TrimSpace(ln.WSPath) != "" {
				wsPath = ln.EffectiveWSPath(s.opts.VLESS.WSPath)
			}
		}
		st := liveStats[id]
		out = append(out, InboundSummary{
			ID:              id,
			Label:           strings.TrimSpace(ln.Label),
			Addr:            ln.Addr,
			Port:            port,
			Mode:            ln.Mode,
			Protocols:       protos,
			WSPath:          wsPath,
			PublicHost:      pubHost,
			SNI:             sni,
			ExposePortal:    cfg.ResolvesExposePortal(ln),
			ExposeWebAdmin:  cfg.ResolvesExposeWebAdmin(ln),
			Egress:          ln.EffectiveEgress(),
			Enabled:         ln.Enabled,
			ActiveSessions:  st.ActiveSessions,
			OnlineUsers:     st.OnlineUsers,
			BoundUsersCount: boundCounts[id],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
}

func (s *Server) buildListenerSummaries() []ListenerRuntimeSummary {
	var liveStats map[string]accounting.InboundLiveStats
	if s.opts.Accounting != nil {
		liveStats = s.opts.Accounting.ActiveInboundStats()
	}

	cfg := s.inboundConfigSnapshot()
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	out := make([]ListenerRuntimeSummary, 0, len(s.opts.Listeners))

	for i, ln := range s.opts.Listeners {
		id := resolvedInboundID(ln, resolvedIDs, i)
		var protos []string
		if len(ln.Protocols) > 0 {
			protos = append([]string(nil), ln.Protocols...)
		}
		pubHost := ln.EffectivePublicHost(s.opts.Portal.PublicHost)
		sni := ""
		wsPath := ""
		if ln.Mode == config.ModeWSS || ln.Mode == config.ModeWS {
			sni = ln.EffectiveSNI(pubHost)
			if ln.AllowsVLESSWS(s.opts.VLESS) || strings.TrimSpace(ln.WSPath) != "" {
				wsPath = ln.EffectiveWSPath(s.opts.VLESS.WSPath)
			}
		}
		out = append(out, ListenerRuntimeSummary{
			ID:             id,
			Addr:           ln.Addr,
			Port:           parseInboundPort(ln.Addr),
			Mode:           ln.Mode,
			Enabled:        ln.Enabled,
			Label:          ln.Label,
			Protocols:      protos,
			WSPath:         wsPath,
			PublicHost:     pubHost,
			SNI:            sni,
			ExposePortal:   cfg.ResolvesExposePortal(ln),
			ExposeWebAdmin: cfg.ResolvesExposeWebAdmin(ln),
			Egress:         ln.EffectiveEgress(),
			ActiveSessions: liveStats[id].ActiveSessions,
		})
	}
	return out
}

func (s *Server) inboundConfigSnapshot() config.Config {
	return config.Config{
		Portal:    s.opts.Portal,
		VLESS:     s.opts.VLESS,
		WebAdmin:  s.opts.WebAdmin,
		Listeners: s.opts.Listeners,
	}
}

func (s *Server) configuredInboundSets() (configured map[string]struct{}, enabled map[string]struct{}) {
	configured = make(map[string]struct{}, len(s.opts.Listeners))
	enabled = make(map[string]struct{}, len(s.opts.Listeners))
	resolvedIDs, _ := s.inboundConfigSnapshot().ResolveInboundIDs()
	for i, ln := range s.opts.Listeners {
		id := resolvedInboundID(ln, resolvedIDs, i)
		if id == "" {
			continue
		}
		configured[id] = struct{}{}
		if ln.Enabled {
			enabled[id] = struct{}{}
		}
	}
	return configured, enabled
}

// validateAllowedInbounds normalizes tokens and verifies every specified inbound
// exists in configured listeners (including disabled listeners for pre-staging).
func (s *Server) validateAllowedInbounds(tokens []string) (string, error) {
	norm, err := store.NormalizeInbounds(tokens)
	if err != nil {
		return "", err
	}
	if norm == "" {
		return "", nil
	}
	configured, _ := s.configuredInboundSets()
	for _, id := range store.SplitInbounds(norm) {
		if _, ok := configured[id]; !ok {
			return "", fmt.Errorf("unknown inbound id %q", id)
		}
	}
	return norm, nil
}

func (s *Server) orphanedInboundsFor(allowed []string) []string {
	if len(allowed) == 0 {
		return nil
	}
	_, enabled := s.configuredInboundSets()
	var orphaned []string
	for _, id := range allowed {
		if _, ok := enabled[id]; !ok {
			orphaned = append(orphaned, id)
		}
	}
	return orphaned
}

func resolvedInboundID(ln config.ListenerConfig, resolvedIDs []string, idx int) string {
	if idx >= 0 && idx < len(resolvedIDs) && resolvedIDs[idx] != "" {
		return resolvedIDs[idx]
	}
	return ln.EffectiveID()
}

func parseInboundPort(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func effectiveInboundProtocols(ln config.ListenerConfig, vlessCfg config.VLESSConfig) []string {
	out := make([]string, 0, 3)
	if ln.AllowsProtocol(config.ProtoSSH) {
		out = append(out, config.ProtoSSH)
	}
	if ln.AllowsVLESSTCP(vlessCfg) {
		out = append(out, config.ProtoVLESSTCP)
	}
	if ln.AllowsVLESSWS(vlessCfg) {
		out = append(out, config.ProtoVLESSWS)
	}
	return out
}
