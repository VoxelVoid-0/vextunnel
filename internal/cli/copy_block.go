package cli

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

// WriteClientCopyBlock prints a clean, copy-paste-ready client credentials block
// suitable for Telegram or WhatsApp delivery, filtered strictly to the user's
// allowed inbounds and protocols.
func WriteClientCopyBlock(w io.Writer, cfg config.Config, u *adminapi.UserResponse, plainPassword string, now time.Time) {
	if u == nil {
		return
	}
	st := styleFor(w)
	host := strings.TrimSpace(cfg.Portal.PublicHost)
	if host == "" {
		host = "<server-host>"
	}
	displayHost := primaryAllowedHostForUser(cfg, host, u)
	portTLS := formatCopyBlockEndpointsForUser(cfg, host, u)
	vlessURIs := filteredVLESSURIsForUser(cfg, u)
	udpgw := "Disabled"
	if cfg.UDPGWEnabled {
		port := cfg.UDPGWPort
		if port <= 0 {
			port = 7300
		}
		udpgw = fmt.Sprintf("127.0.0.1:%d", port)
	}
	quota := "Unlimited"
	if u.QuotaBytes > 0 {
		quota = FormatBytes(u.QuotaBytes)
	}
	subURL := BuildPortalURL(cfg, u.SubToken)
	if subURL == "-" {
		subURL = "(not configured)"
	}

	const title = " Client Copy Block "
	const width = 72
	side := (width - len(title)) / 2
	topRule := strings.Repeat("─", side) + title + strings.Repeat("─", width-side-len(title))
	botRule := strings.Repeat("─", width)

	fmt.Fprintln(w, st.cyan(topRule))
	fmt.Fprintf(w, "Host             : %s\n", displayHost)
	fmt.Fprintf(w, "Inbounds         : %s\n", formatAllowedInbounds(u.AllowedInbounds))
	fmt.Fprintf(w, "Port / TLS       : %s\n", portTLS)
	fmt.Fprintf(w, "Username         : %s\n", u.Username)
	fmt.Fprintf(w, "Password         : %s\n", plainPassword)
	for _, uri := range vlessURIs {
		fmt.Fprintf(w, "VLESS URI        : %s\n", uri)
	}
	fmt.Fprintf(w, "UDPGW            : %s\n", udpgw)
	fmt.Fprintf(w, "Quota            : %s\n", quota)
	fmt.Fprintf(w, "Expiry           : %s\n", FormatExpiry(u.ExpiresAt, now))
	fmt.Fprintf(w, "Subscription URL : %s\n", subURL)
	fmt.Fprintln(w, st.cyan(botRule))
}

func formatCopyBlockEndpointsForUser(cfg config.Config, host string, u *adminapi.UserResponse) string {
	if !userAllowsSSH(u) {
		return "None (VLESS-only account)"
	}
	resolved, _ := cfg.ResolveInboundIDs()
	var parts []string
	for i, ln := range cfg.Listeners {
		if !ln.Enabled || !ln.AllowsProtocol(config.ProtoSSH) {
			continue
		}
		id := ln.EffectiveID()
		if i < len(resolved) && resolved[i] != "" {
			id = resolved[i]
		}
		if !userAllowsInbound(u.AllowedInbounds, id) {
			continue
		}
		_, port, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil || port == "" {
			continue
		}
		lnHost := ln.EffectivePublicHost(host)
		if lnHost == "" {
			lnHost = host
		}
		sni := ln.EffectiveSNI(lnHost)
		if sni == "" {
			sni = lnHost
		}
		switch ln.Mode {
		case config.ModeWSS:
			parts = append(parts, fmt.Sprintf("%s (WSS · TLS/SNI: %s)", port, sni))
		case config.ModeWS:
			parts = append(parts, fmt.Sprintf("%s (WS · HTTP)", port))
		case config.ModeDirectSSH:
			parts = append(parts, fmt.Sprintf("%s (Direct SSH)", port))
		default:
			parts = append(parts, fmt.Sprintf("%s (%s)", port, ln.Mode))
		}
	}
	if len(parts) == 0 {
		if len(u.AllowedInbounds) > 0 {
			return "None (no enabled allowed SSH endpoints)"
		}
		p := cfg.Portal.PublicPort
		if p <= 0 {
			p = 80
		}
		if p == 443 || p == 8443 {
			return fmt.Sprintf("%d (WSS · TLS/SNI: %s)", p, host)
		}
		return fmt.Sprintf("%d (WS · HTTP)", p)
	}
	return strings.Join(parts, ", ")
}

func primaryAllowedHostForUser(cfg config.Config, fallbackHost string, u *adminapi.UserResponse) string {
	resolved, _ := cfg.ResolveInboundIDs()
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
		if h := ln.EffectivePublicHost(fallbackHost); h != "" {
			return h
		}
	}
	return fallbackHost
}
