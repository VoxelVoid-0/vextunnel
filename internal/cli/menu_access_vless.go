package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func formatVLESSStatusSummary(v config.VLESSConfig) string {
	if !v.Enabled {
		return "disabled"
	}
	wsPath := strings.TrimSpace(v.WSPath)
	if wsPath == "" {
		wsPath = "/vless"
	}
	summary := fmt.Sprintf("enabled (path=%s, tcp+tls=%s, ws+tls=%s",
		wsPath, onOffLabel(v.AllowTCPTLS), onOffLabel(v.AllowWSTLS))
	if v.AllowWSPlain {
		summary += ", ws-plain=on"
	}
	return summary + ")"
}

func onOffLabel(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func (a *App) menuAccessManageVLESS(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	writeSectionHeader(out, "Configure VLESS Engine (Enable / WS Path)")
	a.printFormCancelHint()

	cur := a.Config.VLESS
	if cur == (config.VLESSConfig{}) {
		cur = config.Default().VLESS
	}

	enablePrompt := "Enable VLESS Engine [y/N]: "
	if cur.Enabled {
		enablePrompt = "Enable VLESS Engine [Y/n]: "
	}
	enabled, err := a.promptConfirm(sc, enablePrompt, cur.Enabled)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		return err
	}

	next := cur
	next.Enabled = enabled
	if next.MaxStreamsPerUser <= 0 {
		next.MaxStreamsPerUser = 128
	}

	if enabled {
		if !hasEnabledListenerMode(a.Config, config.ModeWSS) {
			st := styleFor(out)
			fmt.Fprintf(out, "  %s No active WSS (HTTPS/TLS) listener is configured. VLESS TCP+TLS and WS+TLS require an active WSS listener (Option 15 -> 1 or 4).\n", st.amber("[WARN]"))
		}
		defPath := strings.TrimSpace(cur.WSPath)
		if defPath == "" {
			defPath = "/vless"
		}
		rawPath, err := a.promptOptional(sc, fmt.Sprintf("WebSocket Path [%s]: ", defPath))
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
		if strings.TrimSpace(rawPath) == "" {
			next.WSPath = defPath
		} else {
			next.WSPath = strings.TrimSpace(rawPath)
		}

		next.AllowTCPTLS, err = a.promptConfirm(sc, "Enable VLESS TCP+TLS [Y/n]: ", cur.AllowTCPTLS)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
		next.AllowWSTLS, err = a.promptConfirm(sc, "Enable VLESS WS+TLS [Y/n]: ", cur.AllowWSTLS)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
		next.AllowWSPlain, err = a.promptConfirm(sc, "Allow Plain Port 80 VLESS WS [y/N]: ", cur.AllowWSPlain)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
	}

	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.VLESS = next
		return nil
	}); err != nil {
		return err
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Updated VLESS Engine: %s\n\n", formatVLESSStatusSummary(a.Config.VLESS))
	return nil
}
