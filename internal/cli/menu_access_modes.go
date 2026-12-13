package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuAccessCloudflareZT(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	st := styleFor(out)
	writeSectionHeader(out, "Cloudflare Zero Trust Tunnel")
	a.printFormCancelHint()
	fmt.Fprintln(out, "  Note: cloudflared only serves /sub/ links; VPN traffic needs a dedicated WS or WSS port.")
	fmt.Fprintln(out)

	rawHost, ok := a.promptWithDefault(sc, "VPN Host domain", "e.g. vpn.example.com", defaultDomainHost(a.Config.Portal.PublicHost))
	if !ok {
		return nil
	}
	vpnHost := normalizeDomainInput(rawHost)
	if err := sysops.ValidateDomain(vpnHost); err != nil {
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

	fmt.Fprintln(out, "  Note: Leave Tunnel Token blank to keep any existing cloudflared service untouched.")
	token, err := a.promptOptional(sc, "Cloudflare Tunnel Token (blank = keep existing / configure VexTunnel only): ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}
	if token != "" {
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
		fmt.Fprintln(out, "Installed cloudflared tunnel service.")
	}

	var (
		addWSS     bool
		wssPort    int
		certPath   string
		keyPath    string
		addWS      bool
		wsPort     int
		fwHintPort int
	)

	if !hasEnabledListenerMode(a.Config, config.ModeWSS) {
		enableWSS, confirmErr := a.promptConfirm(sc, "Enable HTTPS/WSS VPN listener? [Y/n]: ", true)
		if confirmErr != nil {
			if errors.Is(confirmErr, ErrCancelled) {
				return nil
			}
			return confirmErr
		}
		if enableWSS {
			wssPort, err = a.promptFreeWSSPort(ctx, sc, defaultWSSPort(a.Config))
			if err != nil {
				if errors.Is(err, ErrCancelled) {
					return nil
				}
				return err
			}
			var cancelled bool
			certPath, keyPath, cancelled, err = a.promptAndAcquireWSSCert(ctx, sc, vpnHost)
			if err != nil || cancelled {
				return err
			}
			addWSS = true
			fwHintPort = wssPort
		} else {
			curWSPort, hasWS := firstEnabledListenerPort(a.Config.Listeners, config.ModeWS)
			if !hasWS {
				fmt.Fprintf(out, "  %s No active WS or WSS listener exists — VPN traffic requires at least one enabled listener.\n", st.amber("[WARN]"))
				wsPort, err = a.promptFreeWSPort(ctx, sc, 80)
				if err != nil {
					if errors.Is(err, ErrCancelled) {
						return nil
					}
					return err
				}
				addWS = true
				fwHintPort = wsPort
			} else {
				fmt.Fprintf(out, "  %s HTTPS/WSS is disabled — VPN clients will connect over plain HTTP WS port :%d.\n", st.amber("[WARN]"), curWSPort)
				proceed, pErr := a.promptConfirm(sc, fmt.Sprintf("Continue with plain WS port :%d only? [y/N]: ", curWSPort), false)
				if pErr != nil || !proceed {
					fmt.Fprintln(out, "Cancelled.")
					return nil
				}
				fwHintPort = curWSPort
			}
		}
	}

	var portalAddr string
	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		if addWSS {
			cfg.Listeners = upsertWSSListener(cfg.Listeners, wssPort, certPath, keyPath)
		}
		if addWS {
			cfg.Listeners = upsertWSListener(cfg.Listeners, wsPort)
		}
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
	if addWSS || addWS {
		a.syncFail2banBestEffort(ctx)
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "Configured Cloudflare Zero Trust mode (portal bound strictly to loopback).")
	fmt.Fprintf(out, "  VPN Host                 : %s\n", vpnHost)
	fmt.Fprintf(out, "  Sub Link URL             : %s\n", subBaseURL)
	if addWSS {
		fmt.Fprintf(out, "  WSS Listener             : 0.0.0.0:%d\n", wssPort)
	} else if addWS {
		fmt.Fprintf(out, "  WS Listener              : :%d\n", wsPort)
	}
	fmt.Fprintf(out, "  Zero Trust Route Mapping : %s -> http://%s\n\n", subHost, portalAddr)
	return a.promptApplyFirewallNow(ctx, sc, fwHintPort)
}

func (a *App) menuAccessIPOnly(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Direct IP Only (No Domain)")
	a.printFormCancelHint()

	defaultIP := defaultIPv4Host(a.Config.Portal.PublicHost)
	ipInput, ok := a.promptWithDefault(sc, "VPS public IPv4", "e.g. 203.0.113.10", defaultIP)
	if !ok {
		return nil
	}
	addr, err := netip.ParseAddr(ipInput)
	if err != nil || !addr.Unmap().Is4() {
		return fmt.Errorf("invalid IPv4 address %q", ipInput)
	}
	ipStr := addr.Unmap().String()

	defWSPort := defaultWSPort(a.Config)
	wsPort, err := a.promptFreeWSPort(ctx, sc, defWSPort)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	httpBase := formatHTTPBaseURL(ipStr, wsPort)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select Sub Link Access Mode:")
	fmt.Fprintf(out, "   1. Direct HTTP Sub Link via Port %d (%s/sub/<token>)\n", wsPort, httpBase)
	fmt.Fprintln(out, "   2. Localhost Only (Private 127.0.0.1:8088)")
	fmt.Fprintln(out, "   0. Cancel")

	subChoice, err := a.promptRequired(sc, "Select option [0-2]: ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	switch subChoice {
	case "1":
		stripWSS := false
		if hasEnabledListenerMode(a.Config, config.ModeWSS) {
			confirmed, cErr := a.promptConfirm(sc, "Remove stale WSS listener(s)? [y/N]: ", false)
			if cErr != nil {
				if errors.Is(cErr, ErrCancelled) {
					return nil
				}
				return cErr
			}
			stripWSS = confirmed
		}
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Listeners = removeWSSListenersEnsureWS(cfg.Listeners, stripWSS, wsPort)
			cfg.Portal.Enabled = true
			cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
			cfg.Portal.PublicHost = ipStr
			cfg.Portal.PublicPort = wsPort
			cfg.Portal.PublicBaseURL = httpBase
			cfg.Portal.ExposeViaIngress = true
			return nil
		})
		if err != nil {
			return err
		}
		a.syncFail2banBestEffort(ctx)
		fmt.Fprintf(out, "\nConfigured Direct HTTP mode: %s/sub/<token>\n", httpBase)
	case "2":
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Listeners = upsertWSListener(cfg.Listeners, wsPort)
			cfg.Portal.Enabled = true
			cfg.Portal.ListenAddr = ensureLoopbackListenAddr(cfg.Portal.ListenAddr)
			cfg.Portal.PublicHost = ipStr
			cfg.Portal.PublicBaseURL = "http://" + cfg.Portal.ListenAddr
			cfg.Portal.ExposeViaIngress = false
			syncPortalPublicPort(cfg)
			return nil
		})
		if err != nil {
			return err
		}
		a.syncFail2banBestEffort(ctx)
		fmt.Fprintln(out, "\nConfigured Localhost-Only portal mode (127.0.0.1:8088).")
	default:
		return fmt.Errorf("invalid IP-only choice %q", subChoice)
	}

	fmt.Fprintln(out, "  Hint: For temporary HTTPS without a domain, run: cloudflared tunnel --url http://127.0.0.1:8088")
	return a.promptApplyFirewallNow(ctx, sc, wsPort)
}
