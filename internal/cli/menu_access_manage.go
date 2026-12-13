package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func defaultDomainHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || sysops.ValidateDomain(trimmed) != nil {
		return ""
	}
	return strings.ToLower(trimmed)
}

func defaultWSSPort(cfg config.Config) int {
	for _, ln := range enabledWSSListeners(cfg) {
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil {
			continue
		}
		if port, convErr := strconv.Atoi(portStr); convErr == nil && port >= 1 && port <= 65535 {
			return port
		}
	}
	return 443
}

func parseWSSPortWithDefault(raw string, defaultPort int) (int, error) {
	if strings.TrimSpace(raw) == "" {
		if defaultPort <= 0 {
			return 443, nil
		}
		return defaultPort, nil
	}
	return parseWSSPort(raw)
}

func (a *App) promptWithDefault(sc *bufio.Scanner, label, example, current string) (string, bool) {
	prompt := fmt.Sprintf("%s (%s): ", label, example)
	if strings.TrimSpace(current) != "" {
		prompt = fmt.Sprintf("%s [%s]: ", label, current)
	}
	val, ok := a.promptLine(sc, prompt)
	if !ok {
		return "", false
	}
	if val == "" && strings.TrimSpace(current) != "" {
		return strings.TrimSpace(current), true
	}
	return val, true
}

func warnWSSCertHostnameMismatch(out io.Writer, cfg config.Config) {
	publicHost := strings.TrimSpace(cfg.Portal.PublicHost)
	if publicHost == "" || sysops.ValidateDomain(publicHost) != nil {
		return
	}
	st := styleFor(out)
	for _, ln := range enabledWSSListeners(cfg) {
		matched, err := sysops.CertMatchesHostname(ln.TLSCertFile, publicHost)
		if err == nil && !matched {
			fmt.Fprintf(out, "  %s Active WSS cert (%s) does not cover %s (Cloudflare Full Strict may return Error 526; use a wildcard cert or Option 4 -> 2 to update cert).\n",
				st.amber("[WARN]"), ln.TLSCertFile, publicHost)
		}
	}
}

func (a *App) promptAndAcquireWSSCert(ctx context.Context, sc *bufio.Scanner, domain string) (certPath, keyPath string, cancelled bool, err error) {
	out := a.out()
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select SSL Certificate Method:")
	fmt.Fprintln(out, "   1. Auto Let's Encrypt (Certbot standalone)")
	fmt.Fprintln(out, "   2. Cloudflare Origin Certificate (Paste Cert & Key PEM)")
	fmt.Fprintln(out, "   3. Existing Certificate & Key Paths on Disk")
	fmt.Fprintln(out, "   0. Cancel")

	sslChoice, ok := a.promptLine(sc, "Select SSL method [0-3]: ")
	if !ok || sslChoice == "0" {
		return "", "", true, nil
	}

	switch sslChoice {
	case "1":
		installed, instErr := a.ensureCertbotInstalled(ctx, sc)
		if instErr != nil {
			return "", "", false, instErr
		}
		if !installed {
			return "", "", true, nil
		}
		email, emailOK := a.promptLine(sc, "Let's Encrypt email (optional, blank = no email): ")
		if !emailOK {
			return "", "", true, nil
		}
		certPath, keyPath, err = a.issueLetsEncryptCert(ctx, domain, email)
		return certPath, keyPath, false, err
	case "2":
		certPath, keyPath, err = a.promptSingleDomainPEM(sc, domain)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				fmt.Fprintln(out, "Cancelled.")
				return "", "", true, nil
			}
			return "", "", false, err
		}
		return certPath, keyPath, false, nil
	case "3":
		srcCertPath, ok := a.promptLine(sc, "Certificate PEM path: ")
		if !ok || srcCertPath == "" {
			return "", "", false, fmt.Errorf("certificate path is required")
		}
		srcKeyPath, ok := a.promptLine(sc, "Private key PEM path: ")
		if !ok || srcKeyPath == "" {
			return "", "", false, fmt.Errorf("private key path is required")
		}
		certPath, keyPath, err = a.importDiskKeyPair(srcCertPath, srcKeyPath, domain)
		return certPath, keyPath, false, err
	default:
		return "", "", false, fmt.Errorf("invalid SSL method %q", sslChoice)
	}
}

func (a *App) menuAccessManage(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	st := styleFor(out)
	fmt.Fprintln(out)
	fmt.Fprintln(out, st.breadcrumb("VexTunnel", "Monitor & Operations", "Domain, SSL & Access Setup", "Manage Current Access"))
	fmt.Fprintln(out, st.rule(dashboardBoxWidth(termWidth(out))))
	fmt.Fprintln(out)
	fmt.Fprintln(out, "   1. Update VPN Host / Sub Link URL Only")
	fmt.Fprintln(out, "   2. Enable or Rotate WSS (TLS) Listener & Certificate")
	fmt.Fprintln(out, "   3. Replace or Uninstall cloudflared Tunnel")
	fmt.Fprintln(out, "   4. Configure VLESS Engine (Enable / WS Path)")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select management action [0-4]: ")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		return a.menuAccessManageHosts(ctx, sc)
	case "2":
		return a.menuAccessManageRotateCert(ctx, sc)
	case "3":
		return a.menuAccessManageTunnel(ctx, sc)
	case "4":
		return a.menuAccessManageVLESS(ctx, sc)
	default:
		return fmt.Errorf("invalid management choice %q", choice)
	}
}

func (a *App) menuAccessManageHosts(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Update VPN Host / Sub Link URL Only")

	currentHost := strings.TrimSpace(a.Config.Portal.PublicHost)
	vpnInput, ok := a.promptWithDefault(sc, "VPN Host", "e.g. vpn.example.com or VPS IPv4", currentHost)
	if !ok {
		return nil
	}
	vpnHost, err := validateVPNHostInput(vpnInput)
	if err != nil {
		return err
	}

	currentSub := strings.TrimRight(strings.TrimSpace(a.Config.Portal.PublicBaseURL), "/")
	subInput, ok := a.promptWithDefault(sc, "Sub Link Base URL", "e.g. https://sub.example.com", currentSub)
	if !ok {
		return nil
	}
	subBaseURL, subHost, err := validateAndParseBaseURL(subInput)
	if err != nil {
		return err
	}

	var listenAddr string
	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Portal.PublicHost = vpnHost
		cfg.Portal.PublicBaseURL = subBaseURL
		listenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "Updated VPN Host and Sub Link Base URL.")
	fmt.Fprintf(out, "  VPN Host                 : %s\n", vpnHost)
	fmt.Fprintf(out, "  Sub Link Base            : %s\n", subBaseURL)
	warnWSSCertHostnameMismatch(out, a.Config)
	fmt.Fprintln(out, "  Cloudflare Checklist:")
	fmt.Fprintf(out, "    - Update DNS A record for %s to your VPS IP (if using a domain).\n", vpnHost)
	fmt.Fprintf(out, "    - Update Zero Trust Public Hostname to %s -> http://%s.\n\n", subHost, listenAddr)
	return nil
}

func validateVPNHostInput(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Unmap().Is4() {
		return addr.Unmap().String(), nil
	}
	if err := sysops.ValidateDomain(trimmed); err != nil {
		return "", err
	}
	return strings.ToLower(trimmed), nil
}

func (a *App) menuAccessManageRotateCert(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Enable or Rotate WSS (TLS) Listener & Certificate")

	defPort := defaultWSSPort(a.Config)
	portPrompt := fmt.Sprintf("WSS / HTTPS Port [%d] (CF CDN: 443, 2053, 2083, 2087, 2096, 8443): ", defPort)
	portInput, ok := a.promptLine(sc, portPrompt)
	if !ok {
		return nil
	}
	port, err := parseWSSPortWithDefault(portInput, defPort)
	if err != nil {
		return err
	}

	domainInput, ok := a.promptWithDefault(sc, "Certificate Domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	if err := sysops.ValidateDomain(domainInput); err != nil {
		return err
	}
	domain := strings.ToLower(domainInput)

	certPath, keyPath, cancelled, err := a.promptAndAcquireWSSCert(ctx, sc, domain)
	if err != nil || cancelled {
		return err
	}

	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Listeners = upsertWSSListener(cfg.Listeners, port, certPath, keyPath)
		syncPortalPublicPort(cfg)
		return nil
	})
	if err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Updated WSS TLS certificate for 0.0.0.0:%d.\n", port)
	fmt.Fprintf(out, "  Certificate      : %s\n", certPath)
	fmt.Fprintf(out, "  Private Key      : %s\n", keyPath)
	warnWSSCertHostnameMismatch(out, a.Config)
	return a.promptApplyFirewallNow(ctx, sc, port)
}

func (a *App) menuAccessManageTunnel(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Replace or Uninstall cloudflared Tunnel")

	fmt.Fprintln(out, "   1. Replace with a new Cloudflare Tunnel Token")
	fmt.Fprintln(out, "   2. Uninstall cloudflared service")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, ok := a.promptLine(sc, "Select tunnel action [0-2]: ")
	if !ok || choice == "0" {
		return nil
	}

	switch choice {
	case "1":
		token, ok := a.promptLine(sc, "New Cloudflare Tunnel Token: ")
		if !ok || token == "" {
			fmt.Fprintln(out, "Cancelled.")
			return nil
		}
		if err := sysops.ValidateCloudflaredToken(token); err != nil {
			return err
		}
		installed, err := a.ensureCloudflaredInstalled(ctx, sc)
		if err != nil || !installed {
			return err
		}
		if err := sysops.InstallCloudflaredTunnel(ctx, a.runner(), token); err != nil {
			return err
		}
		fmt.Fprintln(out, "\nReplaced cloudflared tunnel service cleanly.")
		return nil
	case "2":
		confirm, ok := a.promptLine(sc, "Uninstall cloudflared systemd service? [y/N]: ")
		if !ok || !isYes(confirm) {
			fmt.Fprintln(out, "Cancelled.")
			return nil
		}
		if err := sysops.UninstallCloudflaredTunnel(ctx, a.runner()); err != nil {
			return err
		}
		fmt.Fprintln(out, "\nUninstalled cloudflared service.")
		fmt.Fprintln(out, "  Reminder: Delete the old tunnel in your Cloudflare Zero Trust Dashboard if it is no longer needed.")
		return nil
	default:
		return fmt.Errorf("invalid tunnel action %q", choice)
	}
}
