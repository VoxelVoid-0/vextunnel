package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuAccessChangePorts(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Change Listener Ports (WS / WSS & 3X-UI Co-existence)")
	a.printFormCancelHint()
	fmt.Fprintf(out, "  Current Listeners : %s\n\n", formatListenersSummary(a.Config.Listeners))

	fmt.Fprintln(out, "   1. Change WSS (HTTPS/TLS) Port")
	fmt.Fprintln(out, "   2. Change or Toggle Plain WS (HTTP) Port")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select port action [0-2]: ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}
	switch choice {
	case "1":
		return a.menuAccessChangeWSSPort(ctx, sc)
	case "2":
		return a.menuAccessToggleWSPort(ctx, sc)
	default:
		return fmt.Errorf("invalid port action %q", choice)
	}
}

func (a *App) menuAccessChangeWSSPort(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	existing, found := findWSSListenerWithCert(a.Config.Listeners)
	if !found {
		fmt.Fprintln(out, "No WSS (TLS) listener with a certificate is configured yet.")
		fmt.Fprintln(out, "Use Option 15 -> 1 (Setup Access Mode) or Option 15 -> 4 (Update SSL Certificates) first.")
		return nil
	}

	curPort := defaultWSSPort(a.Config)
	fmt.Fprintf(out, "  Current WSS Listener : %s (cert: %s)\n", existing.Addr, existing.TLSCertFile)
	newPort, err := a.promptFreeWSSPort(ctx, sc, curPort)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	var newSubBase string
	err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Listeners = upsertWSSListener(cfg.Listeners, newPort, existing.TLSCertFile, existing.TLSKeyFile)
		cfg.Portal.PublicPort = newPort
		if cfg.Portal.ExposeViaIngress {
			host := hostForBaseURLUpdate(cfg.Portal)
			if host != "" {
				cfg.Portal.PublicBaseURL = formatHTTPSBaseURL(host, newPort)
			}
		}
		newSubBase = cfg.Portal.PublicBaseURL
		return nil
	})
	if err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Updated WSS listener port to 0.0.0.0:%d (existing SSL certificate preserved).\n", newPort)
	if newSubBase != "" {
		fmt.Fprintf(out, "  Sub Link URL     : %s/sub/<token>\n", newSubBase)
	}
	return a.syncFirewallAfterPortChange(ctx, sc, newPort)
}

func (a *App) menuAccessToggleWSPort(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	fmt.Fprintln(out, "   1. Change / Enable Plain WS Port (e.g. 80, 8080, 8880)")
	fmt.Fprintln(out, "   2. Disable Plain WS Listener (3X-UI / Nginx port 80 coexistence)")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select WS action [0-2]: ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	switch choice {
	case "1":
		newPort, err := a.promptFreeWSPort(ctx, sc, defaultWSPort(a.Config))
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			cfg.Listeners = upsertWSListener(cfg.Listeners, newPort)
			if !hasEnabledListenerMode(*cfg, config.ModeWSS) {
				cfg.Portal.PublicPort = newPort
				if cfg.Portal.ExposeViaIngress {
					if host := hostForBaseURLUpdate(cfg.Portal); host != "" {
						cfg.Portal.PublicBaseURL = formatHTTPBaseURL(host, newPort)
					}
				}
			} else {
				syncPortalPublicPort(cfg)
			}
			return nil
		})
		if err != nil {
			return err
		}
		a.syncFail2banBestEffort(ctx)
		fmt.Fprintf(out, "\nEnabled Plain WS listener on :%d.\n", newPort)
		return a.syncFirewallAfterPortChange(ctx, sc, newPort)

	case "2":
		if countEnabledListenersExceptMode(a.Config.Listeners, config.ModeWS) == 0 {
			return errors.New("cannot disable Plain WS: it is the last active VPN listener (enable a WSS listener first)")
		}
		err = a.applyConfigChange(ctx, func(cfg *config.Config) error {
			for i := range cfg.Listeners {
				if cfg.Listeners[i].Mode == config.ModeWS {
					cfg.Listeners[i].Enabled = false
				}
			}
			syncPortalPublicPort(cfg)
			return nil
		})
		if err != nil {
			return err
		}
		a.syncFail2banBestEffort(ctx)
		fmt.Fprintln(out, "\nDisabled Plain WS listener (port 80 freed for 3X-UI / Nginx).")
		return a.syncFirewallAfterPortChange(ctx, sc, 0)

	default:
		return fmt.Errorf("invalid WS action %q", choice)
	}
}

func (a *App) promptFreeWSSPort(ctx context.Context, sc *bufio.Scanner, defPort int) (int, error) {
	out := a.out()
	st := styleFor(out)
	ownPorts, _ := sysops.ListenerPorts(a.Config.Listeners)
	prompt := fmt.Sprintf("WSS / HTTPS Port [%d] (CF CDN: 443, 2053, 2083, 2087, 2096, 8443): ", defPort)

	for {
		raw, ok := a.promptLine(sc, prompt)
		if !ok || isCancelToken(raw) {
			return 0, ErrCancelled
		}
		port, err := parseWSSPortWithDefault(raw, defPort)
		if err != nil {
			return 0, err
		}
		conflict := sysops.CheckTCP4PortAvailableForConfig(ctx, a.runner(), port, ownPorts)
		if !conflict.InUse {
			return port, nil
		}
		printPortConflict(out, st, conflict)
		if free := sysops.SuggestFreeCFHTTPSPortsForConfig(ctx, a.runner(), port, ownPorts); len(free) > 0 {
			fmt.Fprintf(out, "  Suggested free Cloudflare HTTPS ports: %s\n", joinIntPorts(free))
		}
	}
}

func (a *App) promptFreeWSPort(ctx context.Context, sc *bufio.Scanner, defPort int) (int, error) {
	out := a.out()
	st := styleFor(out)
	ownPorts, _ := sysops.ListenerPorts(a.Config.Listeners)
	prompt := fmt.Sprintf("Plain WS / HTTP Port [%d] (e.g. 80, 8080, 8880): ", defPort)

	for {
		raw, ok := a.promptLine(sc, prompt)
		if !ok || isCancelToken(raw) {
			return 0, ErrCancelled
		}
		port, err := parseWSPort(raw, defPort)
		if err != nil {
			return 0, err
		}
		conflict := sysops.CheckTCP4PortAvailableForConfig(ctx, a.runner(), port, ownPorts)
		if !conflict.InUse {
			return port, nil
		}
		printPortConflict(out, st, conflict)
		fmt.Fprintln(out, "  Try an alternate free port such as 8080 or 8880 (or enter 0/q/cancel).")
	}
}

func (a *App) syncFirewallAfterPortChange(ctx context.Context, sc *bufio.Scanner, portHint int) error {
	out := a.out()
	if sysops.DetectFirewall(ctx, a.runner()) == sysops.FirewallUFW {
		if err := a.cmdSysopsFirewallApply(ctx, nil); err != nil {
			fmt.Fprintf(out, "  %s Firewall auto-sync failed: %v (run Option 14 -> 3 manually).\n", styleFor(out).amber("[WARN]"), err)
		}
		if portHint > 0 {
			fmt.Fprintf(out, "  Cloud Firewall   : Ensure TCP %d is open in your cloud provider's security list/firewall.\n\n", portHint)
		}
		return nil
	}
	return a.promptApplyFirewallNow(ctx, sc, portHint)
}

func printPortConflict(out interface{ Write([]byte) (int, error) }, st termStyle, c sysops.PortConflict) {
	owner := c.Process
	if owner == "" {
		owner = "another process"
	}
	if c.PID > 0 {
		fmt.Fprintf(out, "  %s TCP port %d is already in use by %q (PID %d).\n", st.amber("[CONFLICT]"), c.Port, owner, c.PID)
		return
	}
	fmt.Fprintf(out, "  %s TCP port %d is already in use by %q.\n", st.amber("[CONFLICT]"), c.Port, owner)
}

func joinIntPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}
