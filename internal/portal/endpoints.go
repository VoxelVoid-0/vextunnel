package portal

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type endpointView struct {
	ID        string `json:"id"`
	InboundID string `json:"inbound_id,omitempty"`
	Host      string `json:"host,omitempty"`
	Mode      string `json:"mode"`
	Port      int    `json:"port"`
	TLS       bool   `json:"tls"`
	SNI       string `json:"sni,omitempty"`
	Label     string `json:"label"`
	Protocol  string `json:"protocol"`
	Payload   string `json:"payload,omitempty"`
}

func resolvePortalEndpointsForUser(opts Options, u store.User) []endpointView {
	defaultHost := strings.TrimSpace(opts.PublicHost)
	if defaultHost == "" {
		defaultHost = "your-server-host"
	}

	resolvedIDs, _ := (config.Config{Listeners: opts.Listeners}).ResolveInboundIDs()
	seen := make(map[string]struct{})
	var out []endpointView
	for i, ln := range opts.Listeners {
		if !ln.Enabled || !ln.AllowsProtocol(config.ProtoSSH) {
			continue
		}
		inboundID := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			inboundID = resolvedIDs[i]
		}
		if !u.AllowsInbound(inboundID) {
			continue
		}
		port, ok := parseListenerPort(ln.Addr)
		if !ok {
			continue
		}
		lnHost := ln.EffectivePublicHost(defaultHost)
		lnSNI := ln.EffectiveSNI(lnHost)
		ep, valid := makeEndpointView(inboundID, ln.Mode, port, lnHost, lnSNI, strings.TrimSpace(ln.Label))
		if !valid {
			continue
		}
		if _, dup := seen[ep.ID]; dup {
			continue
		}
		seen[ep.ID] = struct{}{}
		out = append(out, ep)
	}

	if len(out) == 0 && strings.TrimSpace(u.AllowedInbounds) == "" && len(opts.Listeners) == 0 {
		port := opts.PublicPort
		if port <= 0 {
			port = 80
		}
		mode := config.ModeWS
		if isLikelyTLSPort(port) {
			mode = config.ModeWSS
		}
		ep, _ := makeEndpointView("", mode, port, defaultHost, defaultHost, "")
		return []endpointView{ep}
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := endpointModeRank(out[i].Mode), endpointModeRank(out[j].Mode)
		if ri != rj {
			return ri < rj
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].InboundID < out[j].InboundID
	})
	return out
}

func makeEndpointView(inboundID, rawMode string, port int, host, sni, customLabel string) (endpointView, bool) {
	if sni == "" {
		sni = host
	}
	idPrefix := func(mode string) string {
		if inboundID != "" {
			return inboundID
		}
		return fmt.Sprintf("%s:%d", mode, port)
	}
	formatLabel := func(base string) string {
		if customLabel != "" {
			return customLabel + " · " + base
		}
		return base
	}
	switch strings.ToLower(strings.TrimSpace(rawMode)) {
	case config.ModeWSS:
		return endpointView{
			ID:        idPrefix("wss"),
			InboundID: inboundID,
			Host:      host,
			Mode:      "wss",
			Port:      port,
			TLS:       true,
			SNI:       sni,
			Label:     formatLabel(fmt.Sprintf("WSS :%d · TLS/SNI", port)),
			Protocol:  "SSH-2 over WebSocket (TLS/WSS)",
			Payload:   buildWSPayload(sni),
		}, true
	case config.ModeWS:
		return endpointView{
			ID:        idPrefix("ws"),
			InboundID: inboundID,
			Host:      host,
			Mode:      "ws",
			Port:      port,
			TLS:       false,
			Label:     formatLabel(fmt.Sprintf("WS :%d · HTTP", port)),
			Protocol:  "SSH-2 over WebSocket (HTTP)",
			Payload:   buildWSPayload(sni),
		}, true
	case config.ModeDirectSSH, "ssh":
		return endpointView{
			ID:        idPrefix("ssh"),
			InboundID: inboundID,
			Host:      host,
			Mode:      "ssh",
			Port:      port,
			TLS:       false,
			Label:     formatLabel(fmt.Sprintf("SSH :%d · Direct", port)),
			Protocol:  "Direct SSH-2",
		}, true
	default:
		return endpointView{}, false
	}
}

func buildWSPayload(host string) string {
	return fmt.Sprintf("GET / HTTP/1.1[crlf]Host: %s[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]", host)
}

func parseListenerPort(addr string) (int, bool) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func endpointModeRank(mode string) int {
	switch mode {
	case "wss":
		return 0
	case "ws":
		return 1
	default:
		return 2
	}
}

func isLikelyTLSPort(port int) bool {
	switch port {
	case 443, 2053, 2083, 2087, 2096, 8443:
		return true
	default:
		return false
	}
}

func buildStatusBanner(statusKey string, usage usageSummary) (show bool, className, title, body string) {
	switch statusKey {
	case store.StatusLocked:
		return true, "alert-danger", "Account Locked",
			"Your VPN account has been locked by your administrator. Please contact support to restore access."
	case store.StatusExpired:
		return true, "alert-danger", "Subscription Expired",
			"Your subscription period has ended. Please renew with your administrator to reconnect."
	case store.StatusExhausted:
		return true, "alert-danger", "Data Quota Exhausted",
			"You have used 100% of your data allowance. Contact your administrator to reset or upgrade your quota."
	}
	if usage.hasQuota && usage.pctFloat >= 90 {
		return true, "alert-warn", "Data Quota Almost Full",
			fmt.Sprintf("You have used %s of your data allowance (%s remaining).", usage.pctText, usage.remainingHuman)
	}
	return false, "", "", ""
}

func formatStatusLabel(raw string) (string, string) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return "unknown", "Unknown"
	}
	return key, strings.ToUpper(key[:1]) + key[1:]
}

func formatExpiryForUser(u *store.User, now time.Time) (string, string) {
	if u != nil && u.StartAfterFirstUse && u.ExpiresAt.IsZero() && u.ExpiryDays > 0 {
		return fmt.Sprintf("Starts on first connect (%d days)", u.ExpiryDays), fmt.Sprintf("%d days (pending)", u.ExpiryDays)
	}
	var exp time.Time
	if u != nil {
		exp = u.ExpiresAt
	}
	return formatExpiry(exp, now)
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
