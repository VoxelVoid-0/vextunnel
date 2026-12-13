package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

const (
	maxPEMInputBytes = 64 << 10 // 64 KiB
	maxPEMInputLines = 1024
)

// ErrCancelled signals that the operator aborted an interactive prompt cleanly.
var ErrCancelled = errors.New("operation cancelled")

func hasEnabledListenerMode(cfg config.Config, mode string) bool {
	for _, ln := range cfg.Listeners {
		if ln.Enabled && ln.Mode == mode {
			return true
		}
	}
	return false
}

func countEnabledListenersExceptMode(listeners []config.ListenerConfig, excludeMode string) int {
	n := 0
	for _, ln := range listeners {
		if ln.Enabled && ln.Mode != excludeMode {
			n++
		}
	}
	return n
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

func findWSSListenerWithCert(listeners []config.ListenerConfig) (config.ListenerConfig, bool) {
	var fallback config.ListenerConfig
	hasFallback := false
	for _, ln := range listeners {
		if ln.Mode != config.ModeWSS || strings.TrimSpace(ln.TLSCertFile) == "" || strings.TrimSpace(ln.TLSKeyFile) == "" {
			continue
		}
		if ln.Enabled {
			return ln, true
		}
		if !hasFallback {
			fallback = ln
			hasFallback = true
		}
	}
	return fallback, hasFallback
}

func defaultWSPort(cfg config.Config) int {
	if p, ok := firstEnabledListenerPort(cfg.Listeners, config.ModeWS); ok {
		return p
	}
	return 80
}

func hostForBaseURLUpdate(p config.PortalConfig) string {
	if base := strings.TrimSpace(p.PublicBaseURL); base != "" {
		if u, err := url.Parse(base); err == nil && strings.TrimSpace(u.Hostname()) != "" {
			return u.Hostname()
		}
	}
	return strings.TrimSpace(p.PublicHost)
}

// normalizeDomainInput strips http(s):// prefixes, whitespace, and trailing slashes.
func normalizeDomainInput(raw string) string {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		s = s[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		s = s[len("http://"):]
	}
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
}

// normalizeBaseURLInput trims slashes and prepends https:// if no scheme was entered.
func normalizeBaseURLInput(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return s
}

func parseWSSPort(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 443, nil
	}
	port, err := strconv.Atoi(trimmed)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid WSS/HTTPS port %q: must be between 1 and 65535", raw)
	}
	return port, nil
}

func parseWSPort(raw string, defaultPort int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if defaultPort <= 0 {
			return 80, nil
		}
		return defaultPort, nil
	}
	port, err := strconv.Atoi(trimmed)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid WS/HTTP port %q: must be between 1 and 65535", raw)
	}
	return port, nil
}

func formatHTTPSBaseURL(domain string, port int) string {
	if port == 0 || port == 443 {
		return "https://" + domain
	}
	return fmt.Sprintf("https://%s:%d", domain, port)
}

func formatHTTPBaseURL(host string, port int) string {
	if port == 0 || port == 80 {
		return "http://" + host
	}
	return fmt.Sprintf("http://%s:%d", host, port)
}

func upsertWSSListener(listeners []config.ListenerConfig, port int, certPath, keyPath string) []config.ListenerConfig {
	if port <= 0 {
		port = 443
	}
	targetAddr := fmt.Sprintf("0.0.0.0:%d", port)
	shortAddr := fmt.Sprintf(":%d", port)
	desired := config.ListenerConfig{
		Addr:        targetAddr,
		Mode:        config.ModeWSS,
		Enabled:     true,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
	}

	out := make([]config.ListenerConfig, 0, len(listeners)+1)
	replaced := false
	for _, ln := range listeners {
		addr := strings.TrimSpace(ln.Addr)
		if ln.Mode == config.ModeWSS || addr == targetAddr || addr == shortAddr {
			if !replaced {
				out = append(out, desired)
				replaced = true
			}
			continue
		}
		out = append(out, ln)
	}
	if !replaced {
		out = append(out, desired)
	}
	return out
}

func upsertWSListener(listeners []config.ListenerConfig, port int) []config.ListenerConfig {
	if port <= 0 {
		port = 80
	}
	targetAddr := fmt.Sprintf(":%d", port)
	fullAddr := fmt.Sprintf("0.0.0.0:%d", port)
	desired := config.ListenerConfig{Addr: targetAddr, Mode: config.ModeWS, Enabled: true}

	out := make([]config.ListenerConfig, 0, len(listeners)+1)
	replaced := false
	for _, ln := range listeners {
		addr := strings.TrimSpace(ln.Addr)
		if ln.Mode == config.ModeWS || addr == targetAddr || addr == fullAddr {
			if !replaced {
				out = append(out, desired)
				replaced = true
			}
			continue
		}
		out = append(out, ln)
	}
	if !replaced {
		out = append(out, desired)
	}
	return out
}

func removeWSSListenersEnsureWS(listeners []config.ListenerConfig, stripWSS bool, wsPort int) []config.ListenerConfig {
	out := make([]config.ListenerConfig, 0, len(listeners)+1)
	for _, ln := range listeners {
		if stripWSS && ln.Mode == config.ModeWSS {
			continue
		}
		out = append(out, ln)
	}
	return upsertWSListener(out, wsPort)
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
	trimmed := normalizeBaseURLInput(raw)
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

func isYes(s string) bool {
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes")
}

func (a *App) applyConfigChange(ctx context.Context, mutate func(*config.Config) error) error {
	cfgPath := strings.TrimSpace(a.ConfigPath)
	if cfgPath == "" {
		cfgPath = sysops.DefaultConfigFile
	}
	restart := a.Runner != nil || runtime.GOOS == "linux"
	if restart {
		fmt.Fprintln(a.out(), "Applying config and verifying daemon health...")
	}
	probeOpts := sysops.HealthProbeOptions{}
	if a.Config.AdminAPI.Enabled {
		if a.Client != nil {
			client := a.Client
			probeOpts.HealthCheckFn = func(pCtx context.Context) error {
				_, err := client.HealthStatus(pCtx)
				return err
			}
		} else if strings.TrimSpace(a.Config.AdminAPI.ListenAddr) != "" {
			if client, err := NewClientFromConfig(a.Config); err == nil {
				probeOpts.HealthCheckFn = func(pCtx context.Context) error {
					_, hErr := client.HealthStatus(pCtx)
					return hErr
				}
			}
		} else if sock := strings.TrimSpace(a.Config.AdminAPI.SocketPath); sock != "" {
			probeOpts.AdminSocketPath = sock
		}
	}
	if err := sysops.ApplyConfigWithRollbackOptions(ctx, a.runner(), cfgPath, mutate, restart, probeOpts); err != nil {
		return err
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("reload updated config %q: %w", cfgPath, err)
	}
	a.Config = reloaded
	return nil
}
