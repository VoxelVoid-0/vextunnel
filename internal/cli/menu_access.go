package cli

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuAccessSetup(ctx context.Context, sc *bufio.Scanner) error {
	a.renderAccessStatusHeader(ctx)

	out := a.out()
	fmt.Fprintln(out, "   1. Single-Domain All-in-One (HTTPS VPN + Public Sub Link)")
	fmt.Fprintln(out, "   2. Cloudflare Zero Trust (cloudflared Tunnel)")
	fmt.Fprintln(out, "   3. No-Domain / IP-Only Mode")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, ok := a.promptLine(sc, "Select access mode [0-3]: ")
	if !ok || choice == "0" {
		return nil
	}

	switch choice {
	case "1":
		return a.menuAccessSingleDomain(ctx, sc)
	case "2":
		return a.menuAccessCloudflareZT(ctx, sc)
	case "3":
		return a.menuAccessIPOnly(ctx, sc)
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
	}

	certbotStatus := "missing"
	if sysops.CheckCommandAvailable(ctx, a.runner(), "certbot") {
		certbotStatus = "available"
	}
	cfStatus := "missing"
	if sysops.CheckCommandAvailable(ctx, a.runner(), "cloudflared") {
		cfStatus = "available"
	}
	fmt.Fprintf(out, "  Host Tools      : certbot=%s   cloudflared=%s\n\n", certbotStatus, cfStatus)
}

func (a *App) menuAccessSingleDomain(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Single-Domain All-in-One (HTTPS VPN + Public Sub Link)")

	domain, ok := a.promptLine(sc, "Domain (e.g. vpn.example.com): ")
	if !ok {
		return nil
	}
	if err := sysops.ValidateDomain(domain); err != nil {
		return err
	}
	domain = strings.ToLower(domain)

	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select SSL Certificate Method:")
	fmt.Fprintln(out, "   1. Auto Let's Encrypt (Certbot standalone)")
	fmt.Fprintln(out, "   2. Cloudflare Origin Certificate (Paste Cert & Key PEM)")
	fmt.Fprintln(out, "   3. Existing Certificate & Key Paths on Disk")
	fmt.Fprintln(out, "   0. Cancel")

	sslChoice, ok := a.promptLine(sc, "Select SSL method [0-3]: ")
	if !ok || sslChoice == "0" {
		return nil
	}

	var certPath, keyPath string
	var err error
	switch sslChoice {
	case "1":
		email, ok := a.promptLine(sc, "Let's Encrypt email (optional, blank = no email): ")
		if !ok {
			return nil
		}
		certPath, keyPath, err = sysops.IssueLetsEncryptCert(ctx, a.runner(), domain, email, a.certDir())
		if err != nil {
			return err
		}
	case "2":
		fmt.Fprintln(out, "Paste Certificate PEM (ends with -----END CERTIFICATE-----):")
		certPEM, err := readPEMBlock(sc, "CERTIFICATE")
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "Paste Private Key PEM (ends with -----END ... PRIVATE KEY-----):")
		keyPEM, err := readPEMBlock(sc, "PRIVATE KEY")
		if err != nil {
			return err
		}
		certPath, keyPath, err = sysops.SaveKeyPair(a.certDir(), domain, certPEM, keyPEM)
		if err != nil {
			return err
		}
	case "3":
		certPath, ok = a.promptLine(sc, "Certificate PEM path: ")
		if !ok || certPath == "" {
			return fmt.Errorf("certificate path is required")
		}
		keyPath, ok = a.promptLine(sc, "Private key PEM path: ")
		if !ok || keyPath == "" {
			return fmt.Errorf("private key path is required")
		}
		if err := sysops.ValidateKeyPairFiles(certPath, keyPath); err != nil {
			return err
		}
	default:
		return fmt.Errorf("invalid SSL method %q", sslChoice)
	}

	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Listeners = upsertWSS443Listener(cfg.Listeners, certPath, keyPath)
		cfg.Portal.Enabled = true
		cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
		cfg.Portal.PublicHost = domain
		cfg.Portal.PublicPort = 443
		cfg.Portal.PublicBaseURL = "https://" + domain
		cfg.Portal.ExposeViaIngress = true
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Configured Single-Domain HTTPS mode for %s.\n", domain)
	fmt.Fprintf(out, "  Certificate      : %s\n", certPath)
	fmt.Fprintf(out, "  Private Key      : %s\n", keyPath)
	fmt.Fprintf(out, "  Sample Sub Link  : https://%s/sub/<token>\n", domain)
	fmt.Fprintf(out, "  Stealth Routing  : / returns 404 to browsers while VPN clients connect cleanly to %s\n\n", domain)
	return nil
}

func (a *App) menuAccessCloudflareZT(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Cloudflare Zero Trust (cloudflared Tunnel)")

	vpnHost, ok := a.promptLine(sc, "VPN Host domain (e.g. vpn.example.com): ")
	if !ok {
		return nil
	}
	if err := sysops.ValidateDomain(vpnHost); err != nil {
		return err
	}
	vpnHost = strings.ToLower(vpnHost)

	subInput, ok := a.promptLine(sc, "Sub Link Base URL (e.g. https://sub.example.com): ")
	if !ok {
		return nil
	}
	subBaseURL, subHost, err := validateAndParseBaseURL(subInput)
	if err != nil {
		return err
	}

	token, ok := a.promptLine(sc, "Cloudflare Tunnel Token (blank = configure VexTunnel only): ")
	if !ok {
		return nil
	}
	if token != "" {
		if err := sysops.ValidateCloudflaredToken(token); err != nil {
			return err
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
	return nil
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
		fmt.Fprintf(out, "\nConfigured Direct HTTP mode: http://%s/sub/<token>\n", ipStr)
	case "2":
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Portal.Enabled = true
			cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
			cfg.Portal.PublicHost = ipStr
			cfg.Portal.PublicBaseURL = ""
			cfg.Portal.ExposeViaIngress = false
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
