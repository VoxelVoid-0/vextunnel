package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) cmdInbounds(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: inbounds requires an action (list|add|update|enable|disable|remove)", ErrUsage)
	}
	switch args[0] {
	case "list":
		return a.cmdInboundsList(ctx, args[1:])
	case "add":
		return a.cmdInboundsAdd(ctx, args[1:])
	case "update":
		return a.cmdInboundsUpdate(ctx, args[1:])
	case "enable":
		return a.cmdInboundsSetEnabled(ctx, args[1:], true)
	case "disable":
		return a.cmdInboundsSetEnabled(ctx, args[1:], false)
	case "remove":
		return a.cmdInboundsRemove(ctx, args[1:])
	default:
		return fmt.Errorf("%w: unknown inbounds action %q", ErrUsage, args[0])
	}
}

func (a *App) cmdInboundsList(ctx context.Context, args []string) error {
	fs := a.newFlagSet("inbounds list")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	items, live := a.loadInboundSummaries(ctx)
	if *asJSON {
		return writeJSONIndented(a.out(), items)
	}
	writeSectionHeader(a.out(), "Named Inbounds")
	WriteInboundsTable(a.out(), items, live)
	if !live {
		fmt.Fprintln(a.out(), "(offline config view; start daemon for live session counts)")
	}
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdInboundsAdd(ctx context.Context, args []string) error {
	fs := a.newFlagSet("inbounds add")
	idFlag := fs.String("id", "", "unique inbound slug (e.g. cf-2053)")
	portFlag := fs.Int("port", 0, "TCP4 listen port (1-65535)")
	modeFlag := fs.String("mode", "", "listener mode (wss|ws|direct_ssh)")
	labelFlag := fs.String("label", "", "human-readable display label")
	protosFlag := fs.String("protocols", "", "comma-separated protocols (ssh,vless_tcp,vless_ws)")
	wsPathFlag := fs.String("ws-path", "", "optional VLESS WebSocket path override")
	pubHostFlag := fs.String("public-host", "", "optional public host override")
	sniFlag := fs.String("sni", "", "optional TLS SNI / WS Host override")
	certFlag := fs.String("cert", "", "optional TLS certificate file path (inherits primary WSS cert if empty)")
	keyFlag := fs.String("key", "", "optional TLS private key file path")
	exposePortal := fs.Bool("expose-portal", false, "expose /sub/<token> on this inbound")
	exposeWebAdmin := fs.Bool("expose-webadmin", false, "expose WebAdmin secret path on this inbound (wss only)")
	syncFW := fs.Bool("sync-firewall", false, "apply host firewall rules after adding inbound")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}

	id, err := config.NormalizeInboundID(*idFlag)
	if err != nil {
		return fmt.Errorf("%w: -id is required and must be a valid slug (%v)", ErrUsage, err)
	}
	if *portFlag < 1 || *portFlag > 65535 {
		return fmt.Errorf("%w: -port must be between 1 and 65535", ErrUsage)
	}
	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	switch mode {
	case config.ModeWSS, config.ModeWS, config.ModeDirectSSH:
	default:
		return fmt.Errorf("%w: -mode must be wss, ws, or direct_ssh", ErrUsage)
	}
	protos, err := parseInboundProtocolsCSV(*protosFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}

	if conflict := sysops.CheckInboundPortAvailable(ctx, a.runner(), a.Config, *portFlag, ""); conflict.InUse {
		return formatInboundConflictError(conflict)
	}

	newLn := config.ListenerConfig{
		ID:             id,
		Label:          strings.TrimSpace(*labelFlag),
		Addr:           formatInboundAddr(mode, *portFlag),
		Mode:           mode,
		Enabled:        true,
		Protocols:      protos,
		WSPath:         strings.TrimSpace(*wsPathFlag),
		PublicHost:     strings.TrimSpace(*pubHostFlag),
		SNI:            strings.TrimSpace(*sniFlag),
		TLSCertFile:    strings.TrimSpace(*certFlag),
		TLSKeyFile:     strings.TrimSpace(*keyFlag),
		ExposePortal:   boolPtr(*exposePortal),
		ExposeWebAdmin: boolPtr(*exposeWebAdmin),
	}

	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		if _, _, exists := resolveInboundIndex(*cfg, id); exists {
			return fmt.Errorf("inbound %q already exists", id)
		}
		cfg.Listeners = append(cfg.Listeners, newLn)
		return nil
	}); err != nil {
		return err
	}
	if err := a.syncInboundPostChange(ctx, *syncFW, false, 0); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Added inbound %s (%s on %s)\n", id, mode, newLn.Addr)
	return nil
}

func (a *App) cmdInboundsUpdate(ctx context.Context, args []string) error {
	fs := a.newFlagSet("inbounds update")
	portFlag := fs.Int("port", 0, "new TCP4 listen port (1-65535)")
	labelFlag := fs.String("label", "", "new display label")
	protosFlag := fs.String("protocols", "", "comma-separated protocols (ssh,vless_tcp,vless_ws or default)")
	wsPathFlag := fs.String("ws-path", "", "VLESS WebSocket path override (empty clears)")
	pubHostFlag := fs.String("public-host", "", "public host override (empty clears)")
	sniFlag := fs.String("sni", "", "TLS SNI override (empty clears)")
	certFlag := fs.String("cert", "", "TLS certificate file path (empty inherits primary)")
	keyFlag := fs.String("key", "", "TLS private key file path")
	exposePortal := fs.Bool("expose-portal", false, "expose /sub/<token> on this inbound")
	exposeWebAdmin := fs.Bool("expose-webadmin", false, "expose WebAdmin secret path on this inbound")
	syncFW := fs.Bool("sync-firewall", false, "apply host firewall rules after update")
	pruneUFW := fs.Bool("prune-ufw", false, "delete vacated TCP port from UFW on ufw-active hosts")

	id, ok, err := parseInboundTargetAndFlags(fs, args)
	if err != nil || !ok {
		return err
	}

	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	idx, canonID, found := resolveInboundIndex(a.Config, id)
	if !found {
		return fmt.Errorf("inbound %q not found", id)
	}
	oldPort := listenerPortInt(a.Config.Listeners[idx].Addr)

	var newProtos []string
	if setFlags["protocols"] {
		newProtos, err = parseInboundProtocolsCSV(*protosFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
	}
	if setFlags["port"] {
		if *portFlag < 1 || *portFlag > 65535 {
			return fmt.Errorf("%w: -port must be between 1 and 65535", ErrUsage)
		}
		if a.Config.Listeners[idx].Enabled {
			if conflict := sysops.CheckInboundPortAvailable(ctx, a.runner(), a.Config, *portFlag, canonID); conflict.InUse {
				return formatInboundConflictError(conflict)
			}
		}
	}

	var vacatedPort int
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, ok := resolveInboundIndex(*cfg, canonID)
		if !ok {
			return fmt.Errorf("inbound %q not found", canonID)
		}
		ln := &cfg.Listeners[i]
		if setFlags["port"] {
			ln.Addr = formatInboundAddr(ln.Mode, *portFlag)
			if oldPort > 0 && oldPort != *portFlag {
				vacatedPort = oldPort
			}
		}
		if setFlags["label"] {
			ln.Label = strings.TrimSpace(*labelFlag)
		}
		if setFlags["protocols"] {
			ln.Protocols = newProtos
		}
		if setFlags["ws-path"] {
			ln.WSPath = strings.TrimSpace(*wsPathFlag)
		}
		if setFlags["public-host"] {
			ln.PublicHost = strings.TrimSpace(*pubHostFlag)
		}
		if setFlags["sni"] {
			ln.SNI = strings.TrimSpace(*sniFlag)
		}
		if setFlags["cert"] {
			ln.TLSCertFile = strings.TrimSpace(*certFlag)
		}
		if setFlags["key"] {
			ln.TLSKeyFile = strings.TrimSpace(*keyFlag)
		}
		if setFlags["expose-portal"] {
			ln.ExposePortal = boolPtr(*exposePortal)
		}
		if setFlags["expose-webadmin"] {
			ln.ExposeWebAdmin = boolPtr(*exposeWebAdmin)
		}
		syncPortalPublicPortIfVacated(cfg)
		return nil
	}); err != nil {
		return err
	}
	if err := a.syncInboundPostChange(ctx, *syncFW, *pruneUFW, vacatedPort); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Updated inbound %s\n", canonID)
	return nil
}

func (a *App) cmdInboundsSetEnabled(ctx context.Context, args []string, enabled bool) error {
	name := "inbounds disable"
	if enabled {
		name = "inbounds enable"
	}
	fs := a.newFlagSet(name)
	syncFW := fs.Bool("sync-firewall", false, "apply host firewall rules after change")
	pruneUFW := fs.Bool("prune-ufw", false, "delete vacated TCP port from UFW when disabling")

	id, ok, err := parseInboundTargetAndFlags(fs, args)
	if err != nil || !ok {
		return err
	}
	idx, canonID, found := resolveInboundIndex(a.Config, id)
	if !found {
		return fmt.Errorf("inbound %q not found", id)
	}
	cur := a.Config.Listeners[idx]
	curPort := listenerPortInt(cur.Addr)

	if enabled && !cur.Enabled && curPort > 0 {
		if conflict := sysops.CheckInboundPortAvailable(ctx, a.runner(), a.Config, curPort, canonID); conflict.InUse {
			return formatInboundConflictError(conflict)
		}
	}
	if !enabled && cur.Enabled && enabledInboundCount(a.Config.Listeners) <= 1 {
		return fmt.Errorf("cannot disable inbound %q: it is the last enabled inbound", canonID)
	}

	var vacatedPort int
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, ok := resolveInboundIndex(*cfg, canonID)
		if !ok {
			return fmt.Errorf("inbound %q not found", canonID)
		}
		if !enabled && cfg.Listeners[i].Enabled && enabledInboundCount(cfg.Listeners) <= 1 {
			return fmt.Errorf("cannot disable inbound %q: it is the last enabled inbound", canonID)
		}
		if !enabled && cfg.Listeners[i].Enabled {
			vacatedPort = listenerPortInt(cfg.Listeners[i].Addr)
		}
		cfg.Listeners[i].Enabled = enabled
		syncPortalPublicPortIfVacated(cfg)
		return nil
	}); err != nil {
		return err
	}
	if err := a.syncInboundPostChange(ctx, *syncFW, !enabled && *pruneUFW, vacatedPort); err != nil {
		return err
	}
	verb := "Disabled"
	if enabled {
		verb = "Enabled"
	}
	fmt.Fprintf(a.out(), "%s inbound %s\n", verb, canonID)
	return nil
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
