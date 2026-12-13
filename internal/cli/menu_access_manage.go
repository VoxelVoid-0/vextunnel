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
	trimmed := normalizeDomainInput(host)
	if trimmed == "" || sysops.ValidateDomain(trimmed) != nil {
		return ""
	}
	return trimmed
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
	if !ok || isCancelToken(val) {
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
			fmt.Fprintf(out, "  %s Active WSS cert (%s) does not cover %s (Cloudflare Full Strict may return Error 526; use a wildcard cert or Option 15 -> 4 to update cert).\n",
				st.amber("[WARN]"), ln.TLSCertFile, publicHost)
		}
	}
}

func (a *App) menuAccessManageHosts(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Update Domain or Sub Link URL Only")
	a.printFormCancelHint()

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
	fmt.Fprintf(out, "  Sub Link URL             : %s\n", subBaseURL)
	warnWSSCertHostnameMismatch(out, a.Config)
	fmt.Fprintln(out, "  Cloudflare Checklist:")
	fmt.Fprintf(out, "    - Update DNS A record for %s to your VPS IP (if using a domain).\n", vpnHost)
	fmt.Fprintf(out, "    - Update Zero Trust Public Hostname to %s -> http://%s.\n\n", subHost, listenAddr)
	return nil
}

func validateVPNHostInput(raw string) (string, error) {
	trimmed := normalizeDomainInput(raw)
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Unmap().Is4() {
		return addr.Unmap().String(), nil
	}
	if err := sysops.ValidateDomain(trimmed); err != nil {
		return "", err
	}
	return trimmed, nil
}

func (a *App) menuAccessUpdateSSL(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Update SSL Certificates (Let's Encrypt / Cloudflare Origin / Disk)")
	a.printFormCancelHint()

	hadWSS := hasEnabledListenerMode(a.Config, config.ModeWSS)
	port := defaultWSSPort(a.Config)
	if hadWSS {
		fmt.Fprintf(out, "  Keeping active WSS port : 0.0.0.0:%d (change port via Option 15 -> 2)\n", port)
	} else {
		var err error
		port, err = a.promptFreeWSSPort(ctx, sc, port)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
	}

	domainInput, ok := a.promptWithDefault(sc, "Certificate Domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	domain := normalizeDomainInput(domainInput)
	if err := sysops.ValidateDomain(domain); err != nil {
		return err
	}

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
	if !hadWSS {
		return a.promptApplyFirewallNow(ctx, sc, port)
	}
	fmt.Fprintln(out)
	return nil
}

func (a *App) menuAccessManageTunnel(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Manage Cloudflare Tunnel (Install / Replace / Uninstall)")
	a.printFormCancelHint()

	fmt.Fprintln(out, "   1. Install or Replace Cloudflare Tunnel Token")
	fmt.Fprintln(out, "   2. Uninstall cloudflared service")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select tunnel action [0-2]: ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	switch choice {
	case "1":
		token, err := a.promptRequired(sc, "New Cloudflare Tunnel Token: ")
		if err != nil {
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
		confirmed, err := a.promptConfirm(sc, "Uninstall cloudflared systemd service? [y/N]: ", false)
		if err != nil || !confirmed {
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
