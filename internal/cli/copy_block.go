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
// suitable for Telegram or WhatsApp delivery.
func WriteClientCopyBlock(w io.Writer, cfg config.Config, u *adminapi.UserResponse, plainPassword string, now time.Time) {
	if u == nil {
		return
	}
	st := styleFor(w)
	host := strings.TrimSpace(cfg.Portal.PublicHost)
	if host == "" {
		host = "<server-host>"
	}
	portTLS := formatCopyBlockEndpoints(cfg, host)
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
	fmt.Fprintf(w, "Host             : %s\n", host)
	fmt.Fprintf(w, "Port / TLS       : %s\n", portTLS)
	fmt.Fprintf(w, "Username         : %s\n", u.Username)
	fmt.Fprintf(w, "Password         : %s\n", plainPassword)
	fmt.Fprintf(w, "UDPGW            : %s\n", udpgw)
	fmt.Fprintf(w, "Quota            : %s\n", quota)
	fmt.Fprintf(w, "Expiry           : %s\n", FormatExpiry(u.ExpiresAt, now))
	fmt.Fprintf(w, "Subscription URL : %s\n", subURL)
	fmt.Fprintln(w, st.cyan(botRule))
}

func formatCopyBlockEndpoints(cfg config.Config, host string) string {
	var parts []string
	for _, ln := range cfg.Listeners {
		if !ln.Enabled {
			continue
		}
		_, port, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil || port == "" {
			continue
		}
		switch ln.Mode {
		case config.ModeWSS:
			parts = append(parts, fmt.Sprintf("%s (WSS · TLS/SNI: %s)", port, host))
		case config.ModeWS:
			parts = append(parts, fmt.Sprintf("%s (WS · HTTP)", port))
		case config.ModeDirectSSH:
			parts = append(parts, fmt.Sprintf("%s (Direct SSH)", port))
		default:
			parts = append(parts, fmt.Sprintf("%s (%s)", port, ln.Mode))
		}
	}
	if len(parts) == 0 {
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
