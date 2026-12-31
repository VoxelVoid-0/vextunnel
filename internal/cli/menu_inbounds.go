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

func (a *App) menuManageInbounds(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Manage Named Inbounds (Multi-Port)")
	a.printFormCancelHint()

	items, live := a.loadInboundSummaries(ctx)
	WriteInboundsTable(out, items, live)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "   1. Add Named Inbound")
	fmt.Fprintln(out, "   2. Edit Named Inbound")
	fmt.Fprintln(out, "   3. Toggle Enable / Disable Inbound")
	fmt.Fprintln(out, "   4. Delete Named Inbound")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select inbound action [0-4]: ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}
	switch choice {
	case "1":
		return a.menuInboundsAdd(ctx, sc)
	case "2":
		return a.menuInboundsEdit(ctx, sc)
	case "3":
		return a.menuInboundsToggle(ctx, sc)
	case "4":
		return a.menuInboundsDelete(ctx, sc)
	default:
		return fmt.Errorf("invalid inbound action %q", choice)
	}
}

func (a *App) menuInboundsAdd(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Add Named Inbound")
	a.printFormCancelHint()

	rawID, err := a.promptRequired(sc, "Inbound ID slug (e.g. cf-2053, game-8443): ")
	if err != nil {
		return nilIfCancelled(err)
	}
	id, err := config.NormalizeInboundID(rawID)
	if err != nil {
		return err
	}
	if _, _, exists := resolveInboundIndex(a.Config, id); exists {
		return fmt.Errorf("inbound %q already exists", id)
	}

	fmt.Fprintln(out, "   Mode: 1=wss (TLS)  2=ws (Plain HTTP)  3=direct_ssh")
	modeChoice, err := a.promptOptional(sc, "Select mode [1]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	mode := config.ModeWSS
	switch strings.ToLower(strings.TrimSpace(modeChoice)) {
	case "", "1", config.ModeWSS:
		mode = config.ModeWSS
	case "2", config.ModeWS:
		mode = config.ModeWS
	case "3", config.ModeDirectSSH:
		mode = config.ModeDirectSSH
	default:
		return fmt.Errorf("invalid mode %q", modeChoice)
	}

	port, err := a.promptFreeInboundPort(ctx, sc, mode, 0, "")
	if err != nil {
		return nilIfCancelled(err)
	}

	label, err := a.promptOptional(sc, "Display label (optional, e.g. CF CDN 2053): ")
	if err != nil {
		return nilIfCancelled(err)
	}
	protoRaw, err := a.promptOptional(sc, "Protocols [blank=default, or csv ssh,vless_tcp,vless_ws]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	protos, err := parseInboundProtocolsCSV(protoRaw)
	if err != nil {
		return err
	}

	var wsPath, pubHost, sni, certPath, keyPath string
	if mode == config.ModeWSS || mode == config.ModeWS {
		wsPath, err = a.promptOptional(sc, "Custom VLESS WS path (blank = global): ")
		if err != nil {
			return nilIfCancelled(err)
		}
		pubHost, err = a.promptOptional(sc, "Custom Public Host (blank = global): ")
		if err != nil {
			return nilIfCancelled(err)
		}
		sni, err = a.promptOptional(sc, "Custom TLS SNI / WS Host (blank = host): ")
		if err != nil {
			return nilIfCancelled(err)
		}
	}
	if mode == config.ModeWSS {
		inherit := false
		if _, hasPrimary := findWSSListenerWithCert(a.Config.Listeners); hasPrimary {
			inherit, err = a.promptConfirm(sc, "Inherit primary WSS TLS certificate? [Y/n]: ", true)
			if err != nil {
				return nilIfCancelled(err)
			}
		}
		if !inherit {
			certPath, err = a.promptRequired(sc, "TLS certificate file path: ")
			if err != nil {
				return nilIfCancelled(err)
			}
			keyPath, err = a.promptRequired(sc, "TLS private key file path: ")
			if err != nil {
				return nilIfCancelled(err)
			}
		}
	}

	egressRaw, err := a.promptOptional(sc, "Egress [1=direct, 2=warp] (default 1): ")
	if err != nil {
		return nilIfCancelled(err)
	}
	egress := config.EgressDirect
	switch strings.ToLower(strings.TrimSpace(egressRaw)) {
	case "", "1", config.EgressDirect:
		egress = config.EgressDirect
	case "2", config.EgressWARP:
		egress = config.EgressWARP
		fmt.Fprintln(out, "  Note: egress=warp fails closed if Cloudflare WARP is not registered & enabled (Option 17 or 'vex warp register').")
	default:
		return fmt.Errorf("invalid egress %q (use direct or warp)", egressRaw)
	}

	newLn := config.ListenerConfig{
		ID:             id,
		Label:          strings.TrimSpace(label),
		Addr:           formatInboundAddr(mode, port),
		Mode:           mode,
		Enabled:        true,
		Protocols:      protos,
		WSPath:         strings.TrimSpace(wsPath),
		PublicHost:     strings.TrimSpace(pubHost),
		SNI:            strings.TrimSpace(sni),
		TLSCertFile:    strings.TrimSpace(certPath),
		TLSKeyFile:     strings.TrimSpace(keyPath),
		ExposePortal:   boolPtr(false),
		ExposeWebAdmin: boolPtr(false),
		Egress:         egress,
	}

	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.Listeners = append(cfg.Listeners, newLn)
		return nil
	}); err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)
	fmt.Fprintf(out, "\nAdded inbound %s (%s on %s; expose_portal=false, expose_web_admin=false).\n", id, mode, newLn.Addr)
	return a.promptApplyFirewallNow(ctx, sc, port)
}

func (a *App) promptFreeInboundPort(ctx context.Context, sc *bufio.Scanner, mode string, defaultPort int, editingID string) (int, error) {
	out := a.out()
	st := styleFor(out)
	hint := "e.g. 2053, 2083, 2087, 2096, 8443"
	if mode == config.ModeWS {
		hint = "e.g. 8080, 8880"
	} else if mode == config.ModeDirectSSH {
		hint = "e.g. 2222, 8444"
	}
	prompt := fmt.Sprintf("TCP4 Port (%s): ", hint)
	if defaultPort > 0 {
		prompt = fmt.Sprintf("TCP4 Port [%d] (%s): ", defaultPort, hint)
	}

	for {
		raw, ok := a.promptLine(sc, prompt)
		if !ok || isCancelToken(raw) {
			return 0, ErrCancelled
		}
		var port int
		if strings.TrimSpace(raw) == "" && defaultPort > 0 {
			port = defaultPort
		} else {
			p, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || p < 1 || p > 65535 {
				fmt.Fprintf(out, "  Invalid TCP port %q (must be 1-65535).\n", raw)
				continue
			}
			port = p
		}
		conflict := sysops.CheckInboundPortAvailable(ctx, a.runner(), a.Config, port, editingID)
		if !conflict.InUse {
			return port, nil
		}
		printPortConflict(out, st, conflict)
		if mode == config.ModeWSS {
			if free := sysops.SuggestFreeCFHTTPSPortsForInbound(ctx, a.runner(), a.Config, port, editingID); len(free) > 0 {
				fmt.Fprintf(out, "  Suggested free Cloudflare HTTPS ports: %s\n", joinIntPorts(free))
			}
		}
	}
}

func (a *App) promptPruneVacatedUFWPort(ctx context.Context, sc *bufio.Scanner, vacatedPort int) error {
	if vacatedPort <= 0 || vacatedPort == 22 || portUsedByEnabledInbound(a.Config.Listeners, vacatedPort) {
		return nil
	}
	if sysops.DetectFirewall(ctx, a.runner()) != sysops.FirewallUFW {
		return nil
	}
	ok, err := a.promptConfirm(sc, fmt.Sprintf("Remove vacated TCP port %d from UFW? [y/N]: ", vacatedPort), false)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}
	if !ok {
		return nil
	}
	if err := sysops.PruneUFWPorts(ctx, a.runner(), []int{vacatedPort}); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Pruned vacated UFW rule for TCP %d.\n", vacatedPort)
	return nil
}

func nilIfCancelled(err error) error {
	if errors.Is(err, ErrCancelled) {
		return nil
	}
	return err
}
