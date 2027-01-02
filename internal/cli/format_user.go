package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// WriteUserDetail renders a single user's details and allowed client connection info.
func WriteUserDetail(w io.Writer, cfg config.Config, u *adminapi.UserResponse, now time.Time) {
	st := styleFor(w)
	quota := "unlimited"
	if u.QuotaBytes > 0 {
		quota = FormatBytes(u.QuotaBytes)
	}
	host := strings.TrimSpace(cfg.Portal.PublicHost)
	if host == "" {
		host = "<server-host>"
	}
	endpoints := allowedDetailEndpointsForUser(cfg, host, u)
	vlessURIs := filteredVLESSURIsForUser(cfg, u)

	udpgwStr := "disabled"
	if cfg.UDPGWEnabled {
		udpgwStr = fmt.Sprintf("127.0.0.1:%d", cfg.UDPGWPort)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Username:\t%s\n", u.Username)
	protosStr := strings.Join(u.Protocols, ", ")
	if protosStr == "" {
		protosStr = store.ProtoSSH
	}
	fmt.Fprintf(tw, "Protocols:\t%s\n", protosStr)
	inboundsStr := formatAllowedInbounds(u.AllowedInbounds)
	if len(u.OrphanedInbounds) > 0 {
		inboundsStr += fmt.Sprintf(" (orphaned: %s)", strings.Join(u.OrphanedInbounds, ", "))
	}
	fmt.Fprintf(tw, "Inbounds:\t%s\n", inboundsStr)
	fmt.Fprintf(tw, "Egress Mode:\t%s\n", formatUserEgressMode(u.EgressMode))
	if hasVLESSProtocol(u.Protocols) && strings.TrimSpace(u.UUID) != "" {
		fmt.Fprintf(tw, "VLESS UUID:\t%s\n", u.UUID)
	}
	fmt.Fprintf(tw, "Status:\t%s (locked=%v)\n", st.statusBadge(u.Status), u.Locked)
	fmt.Fprintf(tw, "Live Usage:\t%s / %s (DB: %s, Pending: +%s)\n",
		FormatBytes(u.LiveUsedBytes), quota, FormatBytes(u.UsedBytes),
		FormatBytes(u.PendingUpBytes+u.PendingDnBytes))
	speedStr := "Unlimited"
	if u.MaxSpeedMbps > 0 {
		speedStr = fmt.Sprintf("%d Mbps", u.MaxSpeedMbps)
	}
	fmt.Fprintf(tw, "Speed Cap:\t%s\n", speedStr)
	if u.QuotaResetCycle == store.QuotaResetWeekly || u.QuotaResetCycle == store.QuotaResetMonthly {
		resetStr := u.QuotaResetCycle + " (starts on first connect)"
		if u.NextQuotaResetAt != nil && !u.NextQuotaResetAt.IsZero() {
			resetStr = fmt.Sprintf("%s (next: %s)", u.QuotaResetCycle, u.NextQuotaResetAt.UTC().Format("2006-01-02 15:04 UTC"))
		}
		fmt.Fprintf(tw, "Quota Reset:\t%s\n", resetStr)
	}
	activeDev := userActiveDevices(*u)
	if u.ActiveSessions > 0 && u.ActiveSessions != activeDev {
		fmt.Fprintf(tw, "Devices:\t%d active / %d max (streams: %d)\n", activeDev, u.MaxDevices, u.ActiveSessions)
	} else {
		fmt.Fprintf(tw, "Devices:\t%d active / %d max\n", activeDev, u.MaxDevices)
	}
	expiryStr := FormatExpiry(u.ExpiresAt, now)
	if u.StartAfterFirstUse && (u.ExpiresAt == nil || u.ExpiresAt.IsZero()) && u.ExpiryDays > 0 {
		expiryStr = fmt.Sprintf("starts on first connect (%dd)", u.ExpiryDays)
	}
	fmt.Fprintf(tw, "Expiry:\t%s\n", expiryStr)
	fmt.Fprintf(tw, "Note:\t%s\n", fallbackDash(u.Note))
	fmt.Fprintf(tw, "Portal URL:\t%s\n", BuildPortalURL(cfg, u.SubToken))
	fmt.Fprintf(tw, "Ingress Endpoints:\t%s\n", fallbackDash(strings.Join(endpoints, ", ")))
	for _, uri := range vlessURIs {
		fmt.Fprintf(tw, "VLESS URI:\t%s\n", uri)
	}
	fmt.Fprintf(tw, "UDPGW Target:\t%s\n", udpgwStr)
	_ = tw.Flush()
}

func hasVLESSProtocol(protos []string) bool {
	for _, p := range protos {
		if p == store.ProtoVLESSTCP || p == store.ProtoVLESSWS {
			return true
		}
	}
	return false
}

func userAllowsSSH(u *adminapi.UserResponse) bool {
	if u == nil || len(u.Protocols) == 0 {
		return true
	}
	return userHasProtocol(u, store.ProtoSSH)
}

func userHasProtocol(u *adminapi.UserResponse, proto string) bool {
	if u == nil {
		return false
	}
	for _, p := range u.Protocols {
		if p == proto {
			return true
		}
	}
	return false
}

func userAllowsInbound(allowed []string, inboundID string) bool {
	if len(allowed) == 0 {
		return true
	}
	id := strings.ToLower(strings.TrimSpace(inboundID))
	if id == "" {
		return false
	}
	for _, tok := range allowed {
		if strings.ToLower(strings.TrimSpace(tok)) == id {
			return true
		}
	}
	return false
}

func formatAllowedInbounds(allowed []string) string {
	if len(allowed) == 0 {
		return "All"
	}
	return strings.Join(allowed, ", ")
}

func formatUserEgressMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", store.EgressModeInherit:
		return store.EgressModeInherit
	case store.EgressModeDirect:
		return "direct (Force Direct)"
	case store.EgressModeWARP:
		return "warp (Force WARP — fail-closed)"
	case store.EgressModeAIStreaming:
		return "ai_streaming (AI & Streaming via WARP)"
	default:
		return mode
	}
}

func listenerMatchesUserProtocols(ln config.ListenerConfig, cfg config.Config, u *adminapi.UserResponse) bool {
	if userAllowsSSH(u) && ln.AllowsProtocol(config.ProtoSSH) {
		return true
	}
	if userHasProtocol(u, store.ProtoVLESSTCP) && ln.AllowsVLESSTCP(cfg.VLESS) {
		return true
	}
	if userHasProtocol(u, store.ProtoVLESSWS) && ln.AllowsVLESSWS(cfg.VLESS) {
		return true
	}
	return false
}

func allowedDetailEndpointsForUser(cfg config.Config, fallbackHost string, u *adminapi.UserResponse) []string {
	resolved, _ := cfg.ResolveInboundIDs()
	var endpoints []string
	for i, ln := range cfg.Listeners {
		if !ln.Enabled {
			continue
		}
		id := ln.EffectiveID()
		if i < len(resolved) && resolved[i] != "" {
			id = resolved[i]
		}
		if !userAllowsInbound(u.AllowedInbounds, id) {
			continue
		}
		if !listenerMatchesUserProtocols(ln, cfg, u) {
			continue
		}
		lnHost := ln.EffectivePublicHost(fallbackHost)
		if lnHost == "" {
			lnHost = fallbackHost
		}
		endpoints = append(endpoints, fmt.Sprintf("%s (%s)", formatClientEndpoint(lnHost, ln.Addr), ln.Mode))
	}
	return endpoints
}

func filteredVLESSURIsForUser(cfg config.Config, u *adminapi.UserResponse) []string {
	if u == nil || !hasVLESSProtocol(u.Protocols) {
		return nil
	}
	if len(u.VLESSURIs) > 0 {
		return u.VLESSURIs
	}
	if !cfg.VLESS.Enabled || strings.TrimSpace(u.UUID) == "" {
		return nil
	}
	su := store.User{
		Username:        u.Username,
		UUID:            u.UUID,
		Protocols:       strings.Join(u.Protocols, ","),
		AllowedInbounds: strings.Join(u.AllowedInbounds, ","),
	}
	links := portal.BuildVLESSURIs(su, cfg.Portal.PublicHost, cfg.Portal.Title, cfg.VLESS, cfg.Listeners)
	out := make([]string, 0, len(links))
	for _, l := range links {
		out = append(out, l.URI)
	}
	return out
}
