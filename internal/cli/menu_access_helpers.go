package cli

import (
	"bufio"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

const maxPEMInputBytes = 256 << 10 // 256 KiB

func detectAccessMode(cfg config.Config) string {
	hasWSS := hasEnabledListenerMode(cfg, config.ModeWSS)
	if cfg.Portal.ExposeViaIngress {
		if hasWSS {
			return "Single-Domain HTTPS"
		}
		return "Direct IP via Ingress (HTTP)"
	}
	if strings.TrimSpace(cfg.Portal.PublicBaseURL) != "" {
		return "Cloudflare Zero Trust / External"
	}
	return "Localhost Only"
}

func hasEnabledListenerMode(cfg config.Config, mode string) bool {
	for _, ln := range cfg.Listeners {
		if ln.Enabled && ln.Mode == mode {
			return true
		}
	}
	return false
}

func enabledWSSListeners(cfg config.Config) []config.ListenerConfig {
	var out []config.ListenerConfig
	for _, ln := range cfg.Listeners {
		if ln.Enabled && ln.Mode == config.ModeWSS {
			out = append(out, ln)
		}
	}
	return out
}

func subLinkBaseDisplay(cfg config.Config) string {
	if base := strings.TrimRight(strings.TrimSpace(cfg.Portal.PublicBaseURL), "/"); base != "" {
		return base
	}
	if host := strings.TrimSpace(cfg.Portal.PublicHost); host != "" {
		switch cfg.Portal.PublicPort {
		case 0, 443:
			return "https://" + host
		case 80:
			return "http://" + host
		default:
			return fmt.Sprintf("https://%s:%d", host, cfg.Portal.PublicPort)
		}
	}
	if addr := strings.TrimSpace(cfg.Portal.ListenAddr); addr != "" {
		return "http://" + addr
	}
	return "http://127.0.0.1:8088"
}

func upsertWSS443Listener(listeners []config.ListenerConfig, certPath, keyPath string) []config.ListenerConfig {
	out := make([]config.ListenerConfig, 0, len(listeners)+1)
	replaced := false
	for _, ln := range listeners {
		addr := strings.TrimSpace(ln.Addr)
		if ln.Mode == config.ModeWSS || addr == ":443" || addr == "0.0.0.0:443" {
			if !replaced && (addr == ":443" || addr == "0.0.0.0:443" || ln.Mode == config.ModeWSS) {
				targetAddr := addr
				if targetAddr == "" || ln.Mode != config.ModeWSS {
					targetAddr = "0.0.0.0:443"
				}
				out = append(out, config.ListenerConfig{
					Addr:        targetAddr,
					Mode:        config.ModeWSS,
					Enabled:     true,
					TLSCertFile: certPath,
					TLSKeyFile:  keyPath,
				})
				replaced = true
				continue
			}
		}
		out = append(out, ln)
	}
	if !replaced {
		out = append(out, config.ListenerConfig{
			Addr:        "0.0.0.0:443",
			Mode:        config.ModeWSS,
			Enabled:     true,
			TLSCertFile: certPath,
			TLSKeyFile:  keyPath,
		})
	}
	return out
}

func removeWSSListenersEnsureWS(listeners []config.ListenerConfig, stripWSS bool) []config.ListenerConfig {
	out := make([]config.ListenerConfig, 0, len(listeners)+1)
	hasEnabledWS := false
	for _, ln := range listeners {
		if stripWSS && ln.Mode == config.ModeWSS {
			continue
		}
		if ln.Enabled && ln.Mode == config.ModeWS {
			hasEnabledWS = true
		}
		out = append(out, ln)
	}
	if !hasEnabledWS {
		out = append(out, config.ListenerConfig{
			Addr:    ":80",
			Mode:    config.ModeWS,
			Enabled: true,
		})
	}
	return out
}

func ensureLoopbackListenAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "127.0.0.1:8088"
	}
	return trimmed
}

func defaultIPv4Host(host string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return ""
	}
	return ip.String()
}

func validateAndParseBaseURL(raw string) (baseURL, host string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("sub link base URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" || u.Opaque != "" {
		return "", "", fmt.Errorf("URL must be http:// or https:// with a valid host")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", "", fmt.Errorf("base URL must not include a query string or fragment")
	}
	return strings.TrimRight(trimmed, "/"), u.Host, nil
}

func readPEMBlock(sc *bufio.Scanner, expectedKind string) ([]byte, error) {
	var b strings.Builder
	total := 0
	foundEnd := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		total += len(line) + 1
		if total > maxPEMInputBytes {
			return nil, fmt.Errorf("PEM input exceeds %d bytes", maxPEMInputBytes)
		}
		if b.Len() == 0 && trimmed == "" {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
		if strings.HasPrefix(trimmed, "-----END ") && strings.HasSuffix(trimmed, "-----") {
			if expectedKind == "" || strings.Contains(trimmed, expectedKind) {
				foundEnd = true
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read PEM input: %w", err)
	}
	if !foundEnd || b.Len() == 0 {
		return nil, fmt.Errorf("incomplete PEM block (expected -----END %s-----)", expectedKind)
	}
	return []byte(b.String()), nil
}
