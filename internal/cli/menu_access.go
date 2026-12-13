package cli

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuAccessSetup(ctx context.Context, sc *bufio.Scanner) error {
	a.renderAccessStatusHeader(ctx)

	out := a.out()
	fmt.Fprintln(out, "   1. Cloudflare Zero Trust (cloudflared Tunnel) [Recommended]")
	fmt.Fprintln(out, "   2. Single-Domain All-in-One (HTTPS VPN + Public Sub Link)")
	fmt.Fprintln(out, "   3. No-Domain / IP-Only Mode")
	fmt.Fprintln(out, "   4. Manage / Update Current Access (Change Domains, Rotate Cert, Tunnel)")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select access mode [0-4]: ")
	if err != nil {
		return err
	}

	switch choice {
	case "1":
		return a.menuAccessCloudflareZT(ctx, sc)
	case "2":
		return a.menuAccessSingleDomain(ctx, sc)
	case "3":
		return a.menuAccessIPOnly(ctx, sc)
	case "4":
		return a.menuAccessManage(ctx, sc)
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
	ingressState := "disabled"
	if cfg.Portal.ExposeViaIngress {
		ingressState = "enabled"
	}

	fmt.Fprintf(out, "  Access Mode     : %s\n", st.boldWhite(detectAccessMode(cfg)))
	fmt.Fprintf(out, "  VPN Host        : %s\n", host)
	fmt.Fprintf(out, "  Sub Link Base   : %s\n", subLinkBaseDisplay(cfg))
	fmt.Fprintf(out, "  Ingress /sub/   : %s\n", ingressState)
	fmt.Fprintf(out, "  VLESS Engine    : %s\n", formatVLESSStatusSummary(cfg.VLESS))

	wssList := enabledWSSListeners(cfg)
	if len(wssList) == 0 {
		fmt.Fprintf(out, "  WSS Listeners   : none\n")
	} else {
		for _, ln := range wssList {
			expiryNote := "cert unreadable"
			if _, daysLeft, err := sysops.InspectCertExpiry(ln.TLSCertFile); err == nil {
				if daysLeft >= 0 {
					expiryNote = fmt.Sprintf("%d days left", daysLeft)
				} else {
					expiryNote = fmt.Sprintf("EXPIRED %d days ago", -daysLeft)
				}
			}
			fmt.Fprintf(out, "  WSS Listener    : %s (%s, %s)\n", ln.Addr, ln.TLSCertFile, expiryNote)
		}
		warnWSSCertHostnameMismatch(out, cfg)
	}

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
	fmt.Fprintf(out, "  Host Tools      : certbot=%s   cloudflared=%s\n\n", certbotStatus, cfStatus)
}

func (a *App) menuAccessSingleDomain(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Single-Domain All-in-One (HTTPS VPN + Public Sub Link)")

	domain, ok := a.promptWithDefault(sc, "Domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	if err := sysops.ValidateDomain(domain); err != nil {
		return err
	}
	domain = strings.ToLower(domain)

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

	certPath, keyPath, cancelled, err := a.promptAndAcquireWSSCert(ctx, sc, domain)
	if err != nil || cancelled {
		return err
	}

	baseURL := formatHTTPSBaseURL(domain, port)
	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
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
	fmt.Fprintf(out, "Configured Single-Domain HTTPS mode for %s.\n", domain)
	fmt.Fprintf(out, "  WSS Listener     : 0.0.0.0:%d\n", port)
	fmt.Fprintf(out, "  Certificate      : %s\n", certPath)
	fmt.Fprintf(out, "  Private Key      : %s\n", keyPath)
	fmt.Fprintf(out, "  Sample Sub Link  : %s/sub/<token>\n", baseURL)
	fmt.Fprintf(out, "  Stealth Routing  : / returns 404 to browsers while VPN clients connect cleanly to %s\n", domain)
	return a.promptApplyFirewallNow(ctx, sc, port)
}

func (a *App) menuAccessCloudflareZT(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Cloudflare Zero Trust (cloudflared Tunnel)")

	vpnHost, ok := a.promptWithDefault(sc, "VPN Host domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	if err := sysops.ValidateDomain(vpnHost); err != nil {
		return err
	}
	vpnHost = strings.ToLower(vpnHost)

	currentSub := strings.TrimRight(strings.TrimSpace(a.Config.Portal.PublicBaseURL), "/")
	subInput, ok := a.promptWithDefault(sc, "Sub Link Base URL", "e.g. https://sub.example.com", currentSub)
	if !ok {
		return nil
	}
	subBaseURL, subHost, err := validateAndParseBaseURL(subInput)
	if err != nil {
		return err
	}

	fmt.Fprintln(out, "  Note: Leave Tunnel Token blank to keep the existing cloudflared service untouched")
	fmt.Fprintln(out, "        (ideal when only changing a subdomain on the same Cloudflare account).")
	fmt.Fprintln(out, "        Pasting a new token automatically replaces any existing cloudflared service.")
	token, ok := a.promptLine(sc, "Cloudflare Tunnel Token (blank = keep existing / configure VexTunnel only): ")
	if !ok {
		return nil
	}
	if token != "" {
		if err := sysops.ValidateCloudflaredToken(token); err != nil {
			return err
		}
		installed, err := a.ensureCloudflaredInstalled(ctx, sc)
		if err != nil {
			return err
		}
		if !installed {
			return nil
		}
		if err := sysops.InstallCloudflaredTunnel(ctx, a.runner(), token); err != nil {
			return err
		}
		fmt.Fprintln(out, "Installed cloudflared tunnel service.")
	}

	var portalAddr string
	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Portal.Enabled = true
		cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
		portalAddr = cfg.Portal.ListenAddr
		cfg.Portal.PublicHost = vpnHost
		cfg.Portal.PublicBaseURL = subBaseURL
		cfg.Portal.ExposeViaIngress = false
		syncPortalPublicPort(cfg)
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "Configured Cloudflare Zero Trust mode (portal bound strictly to loopback).")
	fmt.Fprintf(out, "  VPN Host                 : %s\n", vpnHost)
	fmt.Fprintf(out, "  Sub Link Base            : %s\n", subBaseURL)
	fmt.Fprintf(out, "  Zero Trust Route Mapping : %s -> http://%s\n\n", subHost, portalAddr)

	enableWSS, confirmErr := a.promptConfirm(sc, "Enable HTTPS/WSS VPN listener (port 443/8443) as well? [y/N]: ", false)
	if confirmErr != nil {
		return nil
	}
	if enableWSS {
		return a.menuAccessManageRotateCert(ctx, sc)
	}
	return a.promptApplyFirewallNow(ctx, sc, 0)
}

func (a *App) menuAccessIPOnly(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "No-Domain / IP-Only Mode")

	defaultIP := defaultIPv4Host(a.Config.Portal.PublicHost)
	prompt := "VPS public IPv4: "
	if defaultIP != "" {
		prompt = fmt.Sprintf("VPS public IPv4 [%s]: ", defaultIP)
	}
	ipInput, ok := a.promptLine(sc, prompt)
	if !ok {
		return nil
	}
	if ipInput == "" {
		ipInput = defaultIP
	}
	addr, err := netip.ParseAddr(ipInput)
	if err != nil || !addr.Unmap().Is4() {
		return fmt.Errorf("invalid IPv4 address %q", ipInput)
	}
	ipStr := addr.Unmap().String()

	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select Sub Link Access Mode:")
	fmt.Fprintf(out, "   1. Direct HTTP Sub Link via Port 80 (http://%s/sub/<token>)\n", ipStr)
	fmt.Fprintln(out, "   2. Localhost Only (Private 127.0.0.1:8088)")
	fmt.Fprintln(out, "   0. Cancel")

	subChoice, ok := a.promptLine(sc, "Select option [0-2]: ")
	if !ok || subChoice == "0" {
		return nil
	}

	switch subChoice {
	case "1":
		stripWSS := false
		if hasEnabledListenerMode(a.Config, config.ModeWSS) {
			confirm, ok := a.promptLine(sc, "Remove stale WSS listener(s)? [y/N]: ")
			if !ok {
				return nil
			}
			stripWSS = strings.EqualFold(confirm, "y") || strings.EqualFold(confirm, "yes")
		}
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Listeners = removeWSSListenersEnsureWS(cfg.Listeners, stripWSS)
			cfg.Portal.Enabled = true
			cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
			cfg.Portal.PublicHost = ipStr
			cfg.Portal.PublicPort = 80
			cfg.Portal.PublicBaseURL = "http://" + ipStr
			cfg.Portal.ExposeViaIngress = true
			return nil
		})
		if err != nil {
			return err
		}
		a.syncFail2banBestEffort(ctx)
		fmt.Fprintf(out, "\nConfigured Direct HTTP mode: http://%s/sub/<token>\n", ipStr)
	case "2":
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Portal.Enabled = true
			cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
			cfg.Portal.PublicHost = ipStr
			cfg.Portal.PublicBaseURL = ""
			cfg.Portal.ExposeViaIngress = false
			syncPortalPublicPort(cfg)
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "\nConfigured Localhost-Only portal mode (127.0.0.1:8088).")
	default:
		return fmt.Errorf("invalid IP-only choice %q", subChoice)
	}

	fmt.Fprintln(out, "  Hint: For temporary HTTPS without a domain, run: cloudflared tunnel --url http://127.0.0.1:8088")
	fmt.Fprintln(out)
	return nil
}
