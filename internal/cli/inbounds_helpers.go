package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func boolPtr(v bool) *bool {
	return &v
}

func resolveInboundIndex(cfg config.Config, rawID string) (int, string, bool) {
	target := strings.ToLower(strings.TrimSpace(rawID))
	if target == "" {
		return -1, "", false
	}
	resolved, _ := cfg.ResolveInboundIDs()
	for i, ln := range cfg.Listeners {
		id := ln.EffectiveID()
		if i < len(resolved) && resolved[i] != "" {
			id = resolved[i]
		}
		if id == target {
			return i, id, true
		}
	}
	return -1, "", false
}

func listenerPortInt(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func formatInboundAddr(mode string, port int) string {
	if mode == config.ModeWSS {
		return fmt.Sprintf("0.0.0.0:%d", port)
	}
	return fmt.Sprintf(":%d", port)
}

func enabledInboundCount(listeners []config.ListenerConfig) int {
	n := 0
	for _, ln := range listeners {
		if ln.Enabled {
			n++
		}
	}
	return n
}

func portUsedByEnabledInbound(listeners []config.ListenerConfig, port int) bool {
	if port <= 0 {
		return false
	}
	for _, ln := range listeners {
		if ln.Enabled && listenerPortInt(ln.Addr) == port {
			return true
		}
	}
	return false
}

func syncPortalPublicPortIfVacated(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if cfg.Portal.PublicPort > 0 && portUsedByEnabledInbound(cfg.Listeners, cfg.Portal.PublicPort) {
		return
	}
	syncPortalPublicPort(cfg)
}

func parseInboundProtocolsCSV(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "default") || strings.EqualFold(trimmed, "auto") {
		return nil, nil
	}
	seen := make(map[string]struct{}, 3)
	out := make([]string, 0, 3)
	for _, part := range strings.Split(trimmed, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		switch p {
		case config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS:
		default:
			return nil, fmt.Errorf("unsupported protocol %q (use ssh,vless_tcp,vless_ws)", part)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("protocols list must not be empty")
	}
	return out, nil
}

func effectiveInboundProtos(ln config.ListenerConfig, vlessCfg config.VLESSConfig) []string {
	out := make([]string, 0, 3)
	if ln.AllowsProtocol(config.ProtoSSH) {
		out = append(out, config.ProtoSSH)
	}
	if ln.AllowsVLESSTCP(vlessCfg) {
		out = append(out, config.ProtoVLESSTCP)
	}
	if ln.AllowsVLESSWS(vlessCfg) {
		out = append(out, config.ProtoVLESSWS)
	}
	return out
}

func buildConfigInboundSummaries(cfg config.Config) []adminapi.InboundSummary {
	resolved, _ := cfg.ResolveInboundIDs()
	out := make([]adminapi.InboundSummary, 0, len(cfg.Listeners))
	for i, ln := range cfg.Listeners {
		id := ln.EffectiveID()
		if i < len(resolved) && resolved[i] != "" {
			id = resolved[i]
		}
		pubHost := ln.EffectivePublicHost(cfg.Portal.PublicHost)
		sni := ""
		wsPath := ""
		if ln.Mode == config.ModeWSS || ln.Mode == config.ModeWS {
			sni = ln.EffectiveSNI(pubHost)
			if ln.AllowsVLESSWS(cfg.VLESS) || strings.TrimSpace(ln.WSPath) != "" {
				wsPath = ln.EffectiveWSPath(cfg.VLESS.WSPath)
			}
		}
		out = append(out, adminapi.InboundSummary{
			ID:             id,
			Label:          strings.TrimSpace(ln.Label),
			Addr:           ln.Addr,
			Port:           listenerPortInt(ln.Addr),
			Mode:           ln.Mode,
			Protocols:      effectiveInboundProtos(ln, cfg.VLESS),
			WSPath:         wsPath,
			PublicHost:     pubHost,
			SNI:            sni,
			ExposePortal:   cfg.ResolvesExposePortal(ln),
			ExposeWebAdmin: cfg.ResolvesExposeWebAdmin(ln),
			Egress:         ln.EffectiveEgress(),
			Enabled:        ln.Enabled,
		})
	}
	return out
}

func (a *App) loadInboundSummaries(ctx context.Context) ([]adminapi.InboundSummary, bool) {
	if client, err := a.requireClient(); err == nil {
		apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
		items, apiErr := client.ListInbounds(apiCtx)
		cancel()
		if apiErr == nil {
			return items, true
		}
	}
	return buildConfigInboundSummaries(a.Config), false
}

// WriteInboundsTable renders configured named inbounds in an aligned table.
func WriteInboundsTable(w io.Writer, items []adminapi.InboundSummary, live bool) {
	if len(items) == 0 {
		fmt.Fprintln(w, "No inbounds configured.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if live {
		fmt.Fprintln(tw, "ID\tLABEL\tPORT\tMODE\tPROTOCOLS\tEGRESS\tWS PATH\tPORTAL/ADMIN\tENABLED\tSESSIONS")
	} else {
		fmt.Fprintln(tw, "ID\tLABEL\tPORT\tMODE\tPROTOCOLS\tEGRESS\tWS PATH\tPORTAL/ADMIN\tENABLED")
	}
	for _, it := range items {
		protos := strings.Join(it.Protocols, ",")
		if protos == "" {
			protos = "-"
		}
		egress := it.Egress
		if strings.TrimSpace(egress) == "" {
			egress = config.EgressDirect
		}
		pa := formatPortalAdminExposure(it.ExposePortal, it.ExposeWebAdmin)
		en := "no"
		if it.Enabled {
			en = "yes"
		}
		if live {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d (%d users)\n",
				it.ID, fallbackDash(it.Label), it.Port, it.Mode, protos, egress,
				fallbackDash(it.WSPath), pa, en, it.ActiveSessions, it.OnlineUsers)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
				it.ID, fallbackDash(it.Label), it.Port, it.Mode, protos, egress,
				fallbackDash(it.WSPath), pa, en)
		}
	}
	_ = tw.Flush()
}

func formatPortalAdminExposure(portal, webAdmin bool) string {
	switch {
	case portal && webAdmin:
		return "portal,admin"
	case portal:
		return "portal"
	case webAdmin:
		return "admin"
	default:
		return "none"
	}
}

func formatInboundConflictError(c sysops.PortConflict) error {
	owner := strings.TrimSpace(c.Process)
	if owner == "" {
		owner = "another process"
	}
	if c.PID > 0 {
		return fmt.Errorf("TCP port %d is already in use by %s (PID %d)", c.Port, owner, c.PID)
	}
	return fmt.Errorf("TCP port %d is already in use by %s", c.Port, owner)
}

func (a *App) syncInboundPostChange(ctx context.Context, syncFW, pruneUFW bool, vacatedPort int) error {
	a.syncFail2banBestEffort(ctx)
	if syncFW {
		if err := a.cmdSysopsFirewallApply(ctx, nil); err != nil {
			return err
		}
	}
	if pruneUFW && vacatedPort > 0 && vacatedPort != 22 && !portUsedByEnabledInbound(a.Config.Listeners, vacatedPort) {
		if err := sysops.PruneUFWPorts(ctx, a.runner(), []int{vacatedPort}); err != nil {
			return err
		}
	}
	return nil
}

func parseInboundTargetAndFlags(fs *flag.FlagSet, args []string) (string, bool, error) {
	var leadingID string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = strings.TrimSpace(args[0])
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if leadingID != "" {
		if fs.NArg() > 0 {
			return "", false, fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
		}
		return strings.ToLower(leadingID), true, nil
	}
	if fs.NArg() != 1 {
		return "", false, fmt.Errorf("%w: %s requires <id>", ErrUsage, fs.Name())
	}
	id := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	if id == "" {
		return "", false, fmt.Errorf("%w: inbound id must not be empty", ErrUsage)
	}
	return id, true, nil
}

func (a *App) cmdInboundsRemove(ctx context.Context, args []string) error {
	fs := a.newFlagSet("inbounds remove")
	syncFW := fs.Bool("sync-firewall", false, "apply host firewall rules after removal")
	pruneUFW := fs.Bool("prune-ufw", false, "delete vacated TCP port from UFW on ufw-active hosts")

	id, ok, err := parseInboundTargetAndFlags(fs, args)
	if err != nil || !ok {
		return err
	}
	idx, canonID, found := resolveInboundIndex(a.Config, id)
	if !found {
		return fmt.Errorf("inbound %q not found", id)
	}
	if a.Config.Listeners[idx].Enabled && enabledInboundCount(a.Config.Listeners) <= 1 {
		return fmt.Errorf("cannot remove inbound %q: it is the last enabled inbound", canonID)
	}

	var vacatedPort int
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, ok := resolveInboundIndex(*cfg, canonID)
		if !ok {
			return fmt.Errorf("inbound %q not found", canonID)
		}
		if cfg.Listeners[i].Enabled && enabledInboundCount(cfg.Listeners) <= 1 {
			return fmt.Errorf("cannot remove inbound %q: it is the last enabled inbound", canonID)
		}
		if cfg.Listeners[i].Enabled {
			vacatedPort = listenerPortInt(cfg.Listeners[i].Addr)
		}
		cfg.Listeners = append(cfg.Listeners[:i], cfg.Listeners[i+1:]...)
		syncPortalPublicPortIfVacated(cfg)
		return nil
	}); err != nil {
		return err
	}
	if err := a.syncInboundPostChange(ctx, *syncFW, *pruneUFW, vacatedPort); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Removed inbound %s\n", canonID)
	return nil
}
