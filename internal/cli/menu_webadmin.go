package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func (a *App) menuWebAdminSetup(ctx context.Context, sc *bufio.Scanner) error {
	status := a.collectWebAdminStatus(ctx)
	a.renderWebAdminStatusHeader(status)

	out := a.out()
	fmt.Fprintln(out, "   1. Enable / Switch Exposure Mode (Loopback Zero Trust / HTTPS Secret Path)")
	fmt.Fprintln(out, "   2. Rotate Secret Ingress Path")
	fmt.Fprintln(out, "   3. Reset Admin Password & Revoke All Browser Sessions")
	fmt.Fprintln(out, "   4. Reset / Disable Web Admin 2FA")
	fmt.Fprintln(out, "   5. Disable Web Admin Panel")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select action [0-5]: ")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		return a.menuWebAdminEnableOrSwitch(ctx, sc, status)
	case "2":
		return a.menuWebAdminRotatePath(ctx)
	case "3":
		return a.menuWebAdminResetPassword(ctx, sc, status)
	case "4":
		return a.menuWebAdminReset2FA(ctx, sc)
	case "5":
		return a.menuWebAdminDisable(ctx, sc)
	default:
		return fmt.Errorf("invalid web admin choice %q", choice)
	}
}

func (a *App) renderWebAdminStatusHeader(info webAdminStatusInfo) {
	out, st := a.out(), styleFor(a.out())
	stateBadge := st.dim("Disabled")
	if info.Enabled {
		stateBadge = st.green("Enabled")
	}
	userText := "(not initialized)"
	if info.PasswordInitialized && info.Username != "" {
		userText = info.Username
	}
	fmt.Fprintf(out, "  Panel Status    : %s\n", stateBadge)
	fmt.Fprintf(out, "  Exposure Mode   : %s\n", st.boldWhite(formatWebAdminModeLabel(info.ExposureMode)))
	fmt.Fprintf(out, "  Listen Addr     : %s\n", info.ListenAddr)
	fmt.Fprintf(out, "  Panel URL       : %s\n", info.PanelURL)
	fmt.Fprintf(out, "  Admin Username  : %s\n", userText)
	fmt.Fprintf(out, "  Active Sessions : %d\n", info.ActiveSessions)
	fmt.Fprintf(out, "  2FA             : %s\n", formatAdmin2FASummaryStyled(info.TwoFAEnabled, info.TwoFAEnabledAt, info.TwoFARecoveryRemaining, st))
	fmt.Fprintf(out, "  Session Timeout : %dh\n\n", info.SessionTTLHours)
}

func (a *App) menuWebAdminEnableOrSwitch(ctx context.Context, sc *bufio.Scanner, status webAdminStatusInfo) error {
	out := a.out()
	a.printFormCancelHint()
	fmt.Fprintln(out, "  Select Exposure Mode:")
	fmt.Fprintln(out, "   1. Loopback Only (Cloudflare Zero Trust / SSH Tunnel) [Recommended]")
	fmt.Fprintln(out, "   2. Single-Domain HTTPS Secret Path (/vt-panel-<12hex>/)")
	fmt.Fprintln(out, "   0. Back")
	fmt.Fprintln(out)

	modeChoice, err := a.promptRequired(sc, "Select exposure mode [0-2]: ")
	if err != nil {
		return err
	}

	exposeIngress, listenAddr, basePath := false, status.ListenAddr, "/"
	switch modeChoice {
	case "1":
		rawListen, err := a.promptOptional(sc, fmt.Sprintf("Loopback listen address [%s]: ", listenAddr))
		if err != nil {
			return err
		}
		listenAddr = firstNonEmpty(rawListen, listenAddr)
	case "2":
		if !hasEnabledListenerMode(a.Config, config.ModeWSS) {
			return errors.New("ingress mode requires at least one enabled WSS listener (configure TLS via Option 15 first)")
		}
		exposeIngress = true
		existingPath, pathErr := a.Config.WebAdmin.NormalizedBasePath()
		if pathErr == nil && existingPath != "/" && len(strings.TrimPrefix(existingPath, "/")) >= 16 {
			basePath = existingPath
		} else {
			gen, err := config.GenerateSecretBasePath()
			if err != nil {
				return err
			}
			basePath = gen
		}
	default:
		return fmt.Errorf("invalid exposure mode %q", modeChoice)
	}
	if err := validateCandidateWebAdminConfig(a.Config, exposeIngress, listenAddr, basePath); err != nil {
		return err
	}

	needCreds := !status.PasswordInitialized
	if !needCreds {
		keep, err := a.promptConfirm(sc, fmt.Sprintf("Keep existing admin credentials (%s)? [Y/n]: ", status.Username), true)
		if err != nil {
			return err
		}
		needCreds = !keep
	}
	if needCreds {
		defUser := firstNonEmpty(status.Username, "admin")
		userInput, err := a.promptOptional(sc, fmt.Sprintf("Admin username [%s]: ", defUser))
		if err != nil {
			return err
		}
		pw, err := a.promptAdminPassword(sc)
		if err != nil {
			return err
		}
		if _, _, err := a.writeWebAdminCredentials(ctx, firstNonEmpty(userInput, defUser), pw, true); err != nil {
			return err
		}
	}

	if err := a.applyWebAdminConfig(ctx, exposeIngress, listenAddr, basePath); err != nil {
		return err
	}
	fmt.Fprintln(out)
	a.printWebAdminAccessHints(a.Config)
	fmt.Fprintln(out)
	return nil
}

func (a *App) menuWebAdminRotatePath(ctx context.Context) error {
	if !a.Config.WebAdmin.Enabled || !a.Config.WebAdmin.ExposeViaIngress {
		return errors.New("secret ingress path rotation is only available when Single-Domain HTTPS Secret Path mode is enabled")
	}
	newPath, err := config.GenerateSecretBasePath()
	if err != nil {
		return err
	}
	if err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.WebAdmin.BasePath = newPath
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintln(a.out(), "Secret ingress path rotated:")
	a.printWebAdminAccessHints(a.Config)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuWebAdminResetPassword(ctx context.Context, sc *bufio.Scanner, status webAdminStatusInfo) error {
	a.printFormCancelHint()
	defUser := firstNonEmpty(status.Username, "admin")
	userInput, err := a.promptOptional(sc, fmt.Sprintf("Admin username [%s]: ", defUser))
	if err != nil {
		return err
	}
	pw, err := a.promptAdminPassword(sc)
	if err != nil {
		return err
	}
	user, revoked, err := a.writeWebAdminCredentials(ctx, firstNonEmpty(userInput, defUser), pw, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "\nPassword updated for %s. Revoked %d active browser session(s) (no restart required).\n\n", user, revoked)
	return nil
}

func (a *App) menuWebAdminDisable(ctx context.Context, sc *bufio.Scanner) error {
	confirmed, err := a.promptConfirm(sc, "Disable Web Admin Panel and revoke all browser sessions? [y/N]: ", false)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(a.out(), "Cancelled.")
		return nil
	}
	revoked, err := a.disableWebAdmin(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "\nWeb Admin Panel disabled. Revoked %d browser session(s).\n\n", revoked)
	return nil
}

func (a *App) promptAdminPassword(sc *bufio.Scanner) (string, error) {
	p1, err := readPasswordPrompt(a.in(), sc, a.out(), "New admin password (10-128 chars): ")
	if err != nil {
		return "", err
	}
	if p1 == "" {
		return "", errors.New("password input cancelled")
	}
	p2, err := readPasswordPrompt(a.in(), sc, a.out(), "Confirm admin password: ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", errors.New("passwords do not match")
	}
	return p1, nil
}

func (a *App) collectWebAdminStatus(ctx context.Context) webAdminStatusInfo {
	cfg := a.Config
	mode := "disabled"
	if cfg.WebAdmin.Enabled {
		mode = "loopback"
		if cfg.WebAdmin.ExposeViaIngress {
			mode = "ingress"
		}
	}
	info := webAdminStatusInfo{
		Enabled:      cfg.WebAdmin.Enabled,
		ExposureMode: mode,
		ListenAddr:   firstNonEmpty(strings.TrimSpace(cfg.WebAdmin.ListenAddr), defaultWebAdminListen),
		BasePath:     firstNonEmpty(strings.TrimSpace(cfg.WebAdmin.BasePath), "/"),
		PanelURL:     webAdminPanelURL(cfg),
	}
	if dbState, ok := readWebAdminDBState(ctx, cfg.DBPath, a.now()); ok {
		info.Username = dbState.Username
		info.PasswordInitialized = dbState.Initialized
		info.ActiveSessions = dbState.ActiveSessions
		if unixTS, err := strconv.ParseInt(dbState.PasswordChangedAt, 10, 64); err == nil && unixTS > 0 {
			info.PasswordChangedAt = time.Unix(unixTS, 0).UTC().Format(time.RFC3339)
		} else {
			info.PasswordChangedAt = dbState.PasswordChangedAt
		}
	}
	if sec, err := a.ReadAdmin2FAStatus(ctx); err == nil {
		info.TwoFAEnabled = sec.Enabled
		info.TwoFAEnabledAt = sec.EnabledAt
		info.TwoFARecoveryRemaining = sec.RecoveryRemaining
		info.SessionTTLHours = sec.SessionTTLHours
	} else {
		info.SessionTTLHours = 8
	}
	return info
}

func webAdminPanelURL(cfg config.Config) string {
	suffix := webAdminPathSuffix(cfg.WebAdmin)
	if cfg.WebAdmin.ExposeViaIngress {
		host := firstNonEmpty(strings.TrimSpace(cfg.Portal.PublicHost), hostForBaseURLUpdate(cfg.Portal), "<your-domain>")
		port, _ := firstEnabledListenerPort(cfg.Listeners, config.ModeWSS)
		return formatHTTPSBaseURL(host, port) + suffix
	}
	return "http://" + firstNonEmpty(strings.TrimSpace(cfg.WebAdmin.ListenAddr), defaultWebAdminListen) + suffix
}

func webAdminPathSuffix(w config.WebAdminConfig) string {
	if bp, err := w.NormalizedBasePath(); err == nil && bp != "" && bp != "/" {
		return bp + "/"
	}
	return "/"
}

func (a *App) printWebAdminAccessHints(cfg config.Config) {
	out := a.out()
	listen := firstNonEmpty(strings.TrimSpace(cfg.WebAdmin.ListenAddr), defaultWebAdminListen)
	if cfg.WebAdmin.ExposeViaIngress {
		fmt.Fprintf(out, "  Exposure Mode : Single-Domain HTTPS Secret Path\n  Panel URL     : %s\n  Local Recovery: http://%s%s\n",
			webAdminPanelURL(cfg), listen, webAdminPathSuffix(cfg.WebAdmin))
		return
	}
	fmt.Fprintf(out, "  Exposure Mode : Loopback Only (Cloudflare Zero Trust / SSH Tunnel)\n  Panel URL     : %s\n  Zero Trust    : Point panel.<domain> -> http://%s in Cloudflare Zero Trust\n  SSH Tunnel    : ssh -L 8089:%s root@<server-ip>\n",
		webAdminPanelURL(cfg), listen, listen)
}

func formatWebAdminModeLabel(mode string) string {
	switch mode {
	case "loopback":
		return "Loopback Only (Cloudflare Zero Trust / SSH Tunnel)"
	case "ingress":
		return "Single-Domain HTTPS Secret Path"
	default:
		return "Disabled"
	}
}
