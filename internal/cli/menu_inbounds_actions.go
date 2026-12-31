package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuInboundsEdit(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	rawID, err := a.promptRequired(sc, "Inbound ID to edit: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	idx, canonID, found := resolveInboundIndex(a.Config, rawID)
	if !found {
		return fmt.Errorf("inbound %q not found", rawID)
	}
	cur := a.Config.Listeners[idx]
	oldPort := listenerPortInt(cur.Addr)

	newPort, err := a.promptFreeInboundPort(ctx, sc, cur.Mode, oldPort, canonID)
	if err != nil {
		return nilIfCancelled(err)
	}
	label, err := a.promptOptional(sc, fmt.Sprintf("Label [current: %s] (blank = keep): ", fallbackDash(cur.Label)))
	if err != nil {
		return nilIfCancelled(err)
	}
	protoRaw, err := a.promptOptional(sc, fmt.Sprintf("Protocols [current: %s] (blank = keep, default = reset): ", fallbackDash(strings.Join(cur.Protocols, ","))))
	if err != nil {
		return nilIfCancelled(err)
	}
	var newProtos []string
	updateProtos := false
	if protoRaw != "" {
		newProtos, err = parseInboundProtocolsCSV(protoRaw)
		if err != nil {
			return err
		}
		updateProtos = true
	}

	var wsPath, pubHost, sni string
	var exposePortal, exposeWebAdmin *bool
	if cur.Mode == config.ModeWSS || cur.Mode == config.ModeWS {
		wsPath, err = a.promptOptional(sc, fmt.Sprintf("WS Path [current: %s] (blank = keep): ", fallbackDash(cur.WSPath)))
		if err != nil {
			return nilIfCancelled(err)
		}
		pubHost, err = a.promptOptional(sc, fmt.Sprintf("Public Host [current: %s] (blank = keep): ", fallbackDash(cur.PublicHost)))
		if err != nil {
			return nilIfCancelled(err)
		}
		sni, err = a.promptOptional(sc, fmt.Sprintf("SNI [current: %s] (blank = keep): ", fallbackDash(cur.SNI)))
		if err != nil {
			return nilIfCancelled(err)
		}
		pRaw, err := a.promptOptional(sc, fmt.Sprintf("Expose /sub/ portal [current: %v] (y/n, blank = keep): ", a.Config.ResolvesExposePortal(cur)))
		if err != nil {
			return nilIfCancelled(err)
		}
		if pRaw != "" {
			exposePortal = boolPtr(isYes(pRaw))
		}
	}
	if cur.Mode == config.ModeWSS {
		waRaw, err := a.promptOptional(sc, fmt.Sprintf("Expose WebAdmin [current: %v] (y/n, blank = keep): ", a.Config.ResolvesExposeWebAdmin(cur)))
		if err != nil {
			return nilIfCancelled(err)
		}
		if waRaw != "" {
			exposeWebAdmin = boolPtr(isYes(waRaw))
		}
	}
	egressRaw, err := a.promptOptional(sc, fmt.Sprintf("Egress [current: %s] (direct/warp, blank = keep): ", cur.EffectiveEgress()))
	if err != nil {
		return nilIfCancelled(err)
	}
	var newEgress string
	if egressRaw != "" {
		newEgress, err = config.NormalizeEgress(egressRaw)
		if err != nil {
			return err
		}
	}

	vacatedPort := 0
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, ok := resolveInboundIndex(*cfg, canonID)
		if !ok {
			return fmt.Errorf("inbound %q not found", canonID)
		}
		ln := &cfg.Listeners[i]
		if newPort != oldPort {
			ln.Addr = formatInboundAddr(ln.Mode, newPort)
			if ln.Enabled && oldPort > 0 {
				vacatedPort = oldPort
			}
		}
		if label != "" {
			ln.Label = strings.TrimSpace(label)
		}
		if updateProtos {
			ln.Protocols = newProtos
		}
		if wsPath != "" {
			ln.WSPath = strings.TrimSpace(wsPath)
		}
		if pubHost != "" {
			ln.PublicHost = strings.TrimSpace(pubHost)
		}
		if sni != "" {
			ln.SNI = strings.TrimSpace(sni)
		}
		if exposePortal != nil {
			ln.ExposePortal = exposePortal
		}
		if exposeWebAdmin != nil {
			ln.ExposeWebAdmin = exposeWebAdmin
		}
		if newEgress != "" {
			ln.Egress = newEgress
		}
		syncPortalPublicPortIfVacated(cfg)
		return nil
	}); err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)
	fmt.Fprintf(out, "\nUpdated inbound %s.\n", canonID)
	if err := a.promptApplyFirewallNow(ctx, sc, newPort); err != nil {
		return err
	}
	return a.promptPruneVacatedUFWPort(ctx, sc, vacatedPort)
}

func (a *App) menuInboundsToggle(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	rawID, err := a.promptRequired(sc, "Inbound ID to enable/disable: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	idx, canonID, found := resolveInboundIndex(a.Config, rawID)
	if !found {
		return fmt.Errorf("inbound %q not found", rawID)
	}
	cur := a.Config.Listeners[idx]
	nextEnabled := !cur.Enabled
	port := listenerPortInt(cur.Addr)

	if nextEnabled && port > 0 {
		if c := sysops.CheckInboundPortAvailable(ctx, a.runner(), a.Config, port, canonID); c.InUse {
			return formatInboundConflictError(c)
		}
	}
	if !nextEnabled && enabledInboundCount(a.Config.Listeners) <= 1 {
		return fmt.Errorf("cannot disable inbound %q: it is the last enabled inbound", canonID)
	}

	vacatedPort := 0
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, ok := resolveInboundIndex(*cfg, canonID)
		if !ok {
			return fmt.Errorf("inbound %q not found", canonID)
		}
		if !nextEnabled && cfg.Listeners[i].Enabled {
			vacatedPort = listenerPortInt(cfg.Listeners[i].Addr)
		}
		cfg.Listeners[i].Enabled = nextEnabled
		syncPortalPublicPortIfVacated(cfg)
		return nil
	}); err != nil {
		return err
	}
	a.syncFail2banBestEffort(ctx)
	state := "Disabled"
	hintPort := 0
	if nextEnabled {
		state = "Enabled"
		hintPort = port
	}
	fmt.Fprintf(out, "\n%s inbound %s.\n", state, canonID)
	if err := a.promptApplyFirewallNow(ctx, sc, hintPort); err != nil {
		return err
	}
	return a.promptPruneVacatedUFWPort(ctx, sc, vacatedPort)
}

func (a *App) menuInboundsDelete(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	rawID, err := a.promptRequired(sc, "Inbound ID to delete: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	idx, canonID, found := resolveInboundIndex(a.Config, rawID)
	if !found {
		return fmt.Errorf("inbound %q not found", rawID)
	}
	if a.Config.Listeners[idx].Enabled && enabledInboundCount(a.Config.Listeners) <= 1 {
		return fmt.Errorf("cannot remove inbound %q: it is the last enabled inbound", canonID)
	}
	ok, err := a.promptConfirm(sc, fmt.Sprintf("Confirm delete inbound %q (%s)? [y/N]: ", canonID, a.Config.Listeners[idx].Addr), false)
	if err != nil || !ok {
		fmt.Fprintln(out, "Delete cancelled.")
		return nil
	}

	vacatedPort := 0
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		i, _, found := resolveInboundIndex(*cfg, canonID)
		if !found {
			return fmt.Errorf("inbound %q not found", canonID)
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
	a.syncFail2banBestEffort(ctx)
	fmt.Fprintf(out, "\nRemoved inbound %s.\n", canonID)
	if err := a.promptApplyFirewallNow(ctx, sc, 0); err != nil {
		return err
	}
	return a.promptPruneVacatedUFWPort(ctx, sc, vacatedPort)
}
