package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuAccessSetup(ctx context.Context, sc *bufio.Scanner) error {
	a.renderAccessStatusHeader(ctx)

	out := a.out()
	fmt.Fprintln(out, "   1. Setup / Switch Access Mode (Direct IP, Let's Encrypt, Cloudflare CDN, Zero Trust)")
	fmt.Fprintln(out, "   2. Change Listener Ports (1-Step WS / WSS Port Editor & 3X-UI Co-existence)")
	fmt.Fprintln(out, "   3. Update Domain or Sub Link URL Only")
	fmt.Fprintln(out, "   4. Update SSL Certificates (Let's Encrypt / Cloudflare Origin / Disk)")
	fmt.Fprintln(out, "   5. Configure VLESS Engine (Enable / WS Path / Transports)")
	fmt.Fprintln(out, "   6. Manage Cloudflare Tunnel (Install / Replace Token / Uninstall)")
	fmt.Fprintln(out, "   7. Manage Named Inbounds (Add / Edit / Protocols / Toggle / Delete Multi-Port)")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select action [0-7]: ")
	if err != nil {
		return err
	}

	switch choice {
	case "1":
		return a.menuAccessModeWizard(ctx, sc)
	case "2":
		return a.menuAccessChangePorts(ctx, sc)
	case "3":
		return a.menuAccessManageHosts(ctx, sc)
	case "4":
		return a.menuAccessUpdateSSL(ctx, sc)
	case "5":
		return a.menuAccessManageVLESS(ctx, sc)
	case "6":
		return a.menuAccessManageTunnel(ctx, sc)
	case "7":
		return a.menuManageInbounds(ctx, sc)
	default:
		return fmt.Errorf("invalid access setup choice %q", choice)
	}
}

func (a *App) renderAccessStatusHeader(ctx context.Context) {
	out := a.out()
	cfg := a.Config
	st := styleFor(out)

	host := strings.TrimSpace(cfg.Portal.PublicHost)
	if host == "" {
		host = "(not set)"
	}

	fmt.Fprintf(out, "  Access Mode   : %s\n", st.boldWhite(detectAccessMode(cfg)))
	fmt.Fprintf(out, "  VPN Host      : %s\n", host)
	fmt.Fprintf(out, "  Sub Link URL  : %s\n", subLinkBaseDisplay(cfg))
	fmt.Fprintf(out, "  VPN Listeners : %s\n", formatListenersSummary(cfg.Listeners))
	warnWSSCertHostnameMismatch(out, cfg)
	fmt.Fprintf(out, "  VLESS Engine  : %s\n", formatVLESSStatusSummary(cfg.VLESS))

	certbotStatus := "missing"
	if sysops.CheckCommandAvailable(ctx, a.runner(), "certbot") {
		certbotStatus = "available"
	}
	cfStatus := "missing"
	if sysops.CheckCommandAvailable(ctx, a.runner(), "cloudflared") {
		if sysops.IsCloudflaredServiceActive(ctx, a.runner()) {
			cfStatus = "active"
		} else {
			cfStatus = "installed"
		}
	}
	fmt.Fprintf(out, "  Host Tools    : certbot=%s   cloudflared=%s\n\n", certbotStatus, cfStatus)
}

func (a *App) menuAccessModeWizard(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Setup / Switch Access Mode")
	a.printFormCancelHint()

	fmt.Fprintln(out, "   1. Domain + Let's Encrypt        — Direct VPS HTTPS on :443 or custom port")
	fmt.Fprintln(out, "   2. Cloudflare CDN (Orange Cloud) — Proxied WSS on 443/2053/2083/2087/2096/8443 + Origin Cert")
	fmt.Fprintln(out, "   3. Cloudflare Zero Trust Tunnel  — cloudflared for /sub/ links + dedicated WS/WSS port for VPN")
	fmt.Fprintln(out, "   4. Direct IP Only (No Domain)    — Plain HTTP WS on :80/:8080")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select access mode [0-4]: ")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		return a.menuAccessLetsEncrypt(ctx, sc)
	case "2":
		return a.menuAccessCloudflareCDN(ctx, sc)
	case "3":
		return a.menuAccessCloudflareZT(ctx, sc)
	case "4":
		return a.menuAccessIPOnly(ctx, sc)
	default:
		return fmt.Errorf("invalid access mode %q", choice)
	}
}

func (a *App) menuAccessLetsEncrypt(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Domain + Let's Encrypt (Direct VPS HTTPS)")
	a.printFormCancelHint()

	port, err := a.promptFreeWSSPort(ctx, sc, defaultWSSPort(a.Config))
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	rawDomain, ok := a.promptWithDefault(sc, "Domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	domain := normalizeDomainInput(rawDomain)
	if err := sysops.ValidateDomain(domain); err != nil {
		return err
	}

	installed, instErr := a.ensureCertbotInstalled(ctx, sc)
	if instErr != nil {
		return instErr
	}
	if !installed {
		return nil
	}
	email, err := a.promptOptional(sc, "Let's Encrypt email (optional, blank = no email): ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}
	certPath, keyPath, err := a.issueLetsEncryptCert(ctx, domain, email)
	if err != nil {
		return err
	}

	return a.finishSingleDomainHTTPS(ctx, sc, "Domain + Let's Encrypt HTTPS", domain, port, certPath, keyPath)
}

func (a *App) menuAccessCloudflareCDN(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Cloudflare CDN (Orange Cloud) HTTPS")
	a.printFormCancelHint()

	port, err := a.promptFreeWSSPort(ctx, sc, defaultWSSPort(a.Config))
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	rawDomain, ok := a.promptWithDefault(sc, "Domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	domain := normalizeDomainInput(rawDomain)
	if err := sysops.ValidateDomain(domain); err != nil {
		return err
	}

	certPath, keyPath, cancelled, err := a.promptCloudflareCDNCert(ctx, sc, domain)
	if err != nil || cancelled {
		return err
	}

	return a.finishSingleDomainHTTPS(ctx, sc, "Cloudflare CDN HTTPS", domain, port, certPath, keyPath)
}

func (a *App) finishSingleDomainHTTPS(ctx context.Context, sc *bufio.Scanner, modeLabel, domain string, port int, certPath, keyPath string) error {
	out := a.out()
	baseURL := formatHTTPSBaseURL(domain, port)
	err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Listeners = upsertWSSListener(cfg.Listeners, port, certPath, keyPath)
		cfg.Portal.Enabled = true
		cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
		cfg.Portal.PublicHost = domain
		cfg.Portal.PublicPort = port
		cfg.Portal.PublicBaseURL = baseURL
		cfg.Portal.ExposeViaIngress = true
		return nil
	})
	if err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Configured %s mode for %s.\n", modeLabel, domain)
	fmt.Fprintf(out, "  WSS Listener     : 0.0.0.0:%d\n", port)
	fmt.Fprintf(out, "  Certificate      : %s\n", certPath)
	fmt.Fprintf(out, "  Private Key      : %s\n", keyPath)
	fmt.Fprintf(out, "  Sample Sub Link  : %s/sub/<token>\n", baseURL)
	fmt.Fprintf(out, "  Stealth Routing  : / returns 404 to browsers while VPN clients connect cleanly to %s\n", domain)
	return a.promptApplyFirewallNow(ctx, sc, port)
}

func detectAccessMode(cfg config.Config) string {
	hasWSS := hasEnabledListenerMode(cfg, config.ModeWSS)
	if cfg.Portal.ExposeViaIngress {
		if hasWSS {
			return "Single-Domain HTTPS"
		}
		return "Direct IP via Ingress (HTTP)"
	}
	base := strings.TrimSpace(cfg.Portal.PublicBaseURL)
	if base != "" && !isLoopbackBaseURL(base) {
		return "Cloudflare Zero Trust / External"
	}
	return "Localhost Only"
}

func isLoopbackBaseURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://127.0.0.1") ||
		strings.HasPrefix(lower, "https://127.0.0.1") ||
		strings.HasPrefix(lower, "http://localhost") ||
		strings.HasPrefix(lower, "https://localhost")
}

func formatListenersSummary(listeners []config.ListenerConfig) string {
	if len(listeners) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(listeners))
	for _, ln := range listeners {
		label := strings.ToUpper(ln.Mode)
		if ln.Mode == config.ModeDirectSSH {
			label = "DirectSSH"
		}
		addr := strings.TrimSpace(ln.Addr)
		if !ln.Enabled {
			parts = append(parts, fmt.Sprintf("%s %s (disabled)", label, addr))
			continue
		}
		if ln.Mode == config.ModeWSS {
			note := "TLS, cert unreadable"
			if _, daysLeft, err := sysops.InspectCertExpiry(ln.TLSCertFile); err == nil {
				if daysLeft >= 0 {
					note = fmt.Sprintf("TLS, %dd left", daysLeft)
				} else {
					note = fmt.Sprintf("TLS, EXPIRED %dd ago", -daysLeft)
				}
			}
			parts = append(parts, fmt.Sprintf("%s %s (%s)", label, addr, note))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s (enabled)", label, addr))
	}
	return strings.Join(parts, " · ")
}

func subLinkBaseDisplay(cfg config.Config) string {
	if base := strings.TrimRight(strings.TrimSpace(cfg.Portal.PublicBaseURL), "/"); base != "" {
		return base
	}
	if cfg.Portal.Enabled && !cfg.Portal.ExposeViaIngress {
		if addr := strings.TrimSpace(cfg.Portal.ListenAddr); addr != "" {
			return "http://" + addr + " (localhost only)"
		}
		return "http://127.0.0.1:8088 (localhost only)"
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
