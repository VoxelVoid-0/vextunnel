package cli

import (
	"bufio"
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

func formatHTTPSBaseURL(domain string, port int) string {
	if port == 0 || port == 443 {
		return "https://" + domain
	}
	return fmt.Sprintf("https://%s:%d", domain, port)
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

func isYes(s string) bool {
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes")
}

func isPrivateKeyPEMMarker(trimmed string) bool {
	if !(strings.HasPrefix(trimmed, "-----BEGIN ") || strings.HasPrefix(trimmed, "-----END ")) {
		return false
	}
	return strings.HasSuffix(trimmed, "-----") && strings.Contains(trimmed, "PRIVATE KEY")
}

func isCertPEMMarker(trimmed string) bool {
	return trimmed == "-----BEGIN CERTIFICATE-----" || trimmed == "-----END CERTIFICATE-----"
}

func readPEMBlock(sc *bufio.Scanner, expectedKind string) ([]byte, error) {
	var b strings.Builder
	total := 0
	lines := 0
	foundEnd := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		switch strings.ToLower(trimmed) {
		case "cancel", "q", "0":
			return nil, ErrCancelled
		}
		if expectedKind == "CERTIFICATE" && isPrivateKeyPEMMarker(trimmed) {
			return nil, fmt.Errorf("detected PRIVATE KEY instead of CERTIFICATE — paste the Origin Certificate PEM first")
		}
		if expectedKind == "PRIVATE KEY" && isCertPEMMarker(trimmed) {
			return nil, fmt.Errorf("detected CERTIFICATE instead of PRIVATE KEY — paste the Private Key PEM now")
		}
		lines++
		if lines > maxPEMInputLines {
			return nil, fmt.Errorf("PEM input exceeds %d lines", maxPEMInputLines)
		}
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
		return nil, ErrCancelled
	}
	return []byte(b.String()), nil
}

func (a *App) promptSingleDomainPEM(sc *bufio.Scanner, domain string) (string, string, error) {
	out := a.out()
	fmt.Fprintln(out, "Paste Certificate PEM (ends with -----END CERTIFICATE-----; type cancel, q, or 0 on a new line to abort):")
	certPEM, err := readPEMBlock(sc, "CERTIFICATE")
	if err != nil {
		return "", "", err
	}
	fmt.Fprintln(out, "Paste Private Key PEM (ends with -----END ... PRIVATE KEY-----; type cancel, q, or 0 on a new line to abort):")
	keyPEM, err := readPEMBlock(sc, "PRIVATE KEY")
	if err != nil {
		return "", "", err
	}
	return sysops.SaveKeyPair(a.certDir(), domain, certPEM, keyPEM)
}

func (a *App) ensureCertbotInstalled(ctx context.Context, sc *bufio.Scanner) (bool, error) {
	if sysops.CheckCommandAvailable(ctx, a.runner(), "certbot") {
		return true, nil
	}
	confirm, ok := a.promptLine(sc, "certbot is not installed. Install official certbot package now? [y/N]: ")
	if !ok || !isYes(confirm) {
		fmt.Fprintln(a.out(), "Cancelled.")
		return false, nil
	}
	fmt.Fprintln(a.out(), "Installing certbot...")
	if err := sysops.InstallSystemPackage(ctx, a.runner(), "certbot"); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) issueLetsEncryptCert(ctx context.Context, domain, email string) (string, string, error) {
	if a.LetsEncryptOpts != nil {
		opts := *a.LetsEncryptOpts
		opts.Domain = domain
		opts.Email = email
		if strings.TrimSpace(opts.CertDir) == "" {
			opts.CertDir = a.certDir()
		}
		return sysops.IssueLetsEncryptCertWithOptions(ctx, a.runner(), opts)
	}
	return sysops.IssueLetsEncryptCert(ctx, a.runner(), domain, email, a.certDir())
}

func (a *App) ensureCloudflaredInstalled(ctx context.Context, sc *bufio.Scanner) (bool, error) {
	if sysops.CheckCommandAvailable(ctx, a.runner(), "cloudflared") {
		return true, nil
	}
	confirm, ok := a.promptLine(sc, "cloudflared is not installed. Download & install official cloudflared binary now? [y/N]: ")
	if !ok || !isYes(confirm) {
		fmt.Fprintln(a.out(), "Cancelled.")
		return false, nil
	}
	fmt.Fprintln(a.out(), "Downloading & installing official cloudflared binary...")
	if a.CloudflaredInstallOpts != nil {
		if err := sysops.InstallCloudflaredBinaryWithOptions(ctx, a.runner(), *a.CloudflaredInstallOpts); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := sysops.InstallCloudflaredBinary(ctx, a.runner(), sysops.DefaultCloudflaredPath); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) applyConfigChange(ctx context.Context, mutate func(*config.Config) error) error {
	cfgPath := strings.TrimSpace(a.ConfigPath)
	if cfgPath == "" {
		cfgPath = sysops.DefaultConfigFile
	}
	restart := a.Runner != nil || runtime.GOOS == "linux"
	if err := sysops.ApplyConfigWithRollback(ctx, a.runner(), cfgPath, mutate, restart); err != nil {
		return err
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("reload updated config %q: %w", cfgPath, err)
	}
	a.Config = reloaded
	return nil
}
