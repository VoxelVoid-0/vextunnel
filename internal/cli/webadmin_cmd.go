package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

const defaultWebAdminListen = "127.0.0.1:8089"

type webAdminStatusInfo struct {
	Enabled             bool   `json:"enabled"`
	ExposureMode        string `json:"exposure_mode"`
	ListenAddr          string `json:"listen_addr"`
	BasePath            string `json:"base_path"`
	PanelURL            string `json:"panel_url"`
	Username            string `json:"username,omitempty"`
	PasswordInitialized bool   `json:"password_initialized"`
	PasswordChangedAt   string `json:"password_changed_at,omitempty"`
	ActiveSessions         int    `json:"active_sessions"`
	TwoFAEnabled           bool   `json:"totp_enabled"`
	TwoFAEnabledAt         string `json:"totp_enabled_at,omitempty"`
	TwoFARecoveryRemaining int    `json:"recovery_codes_remaining"`
	SessionTTLHours        int    `json:"session_ttl_hours"`
}

func (a *App) cmdWebAdmin(ctx context.Context, args []string) error {
	if len(args) == 0 {
		a.printWebAdminUsage(a.errOut())
		return fmt.Errorf("%w: missing webadmin action", ErrUsage)
	}
	switch args[0] {
	case "-h", "--help", "help":
		a.printWebAdminUsage(a.out())
		return nil
	case "setup":
		return a.cmdWebAdminSetup(ctx, args[1:])
	case "status":
		return a.cmdWebAdminStatus(ctx, args[1:])
	case "reset-password":
		return a.cmdWebAdminResetPassword(ctx, args[1:])
	case "reset-2fa":
		return a.cmdWebAdminReset2FA(ctx, args[1:])
	case "2fa-status":
		return a.cmdWebAdmin2FAStatus(ctx, args[1:])
	case "disable":
		return a.cmdWebAdminDisable(ctx, args[1:])
	default:
		return fmt.Errorf("%w: unknown webadmin action %q", ErrUsage, args[0])
	}
}

func (a *App) printWebAdminUsage(w io.Writer) {
	fmt.Fprintln(w, "VexTunnel Web Admin CLI:")
	fmt.Fprintln(w, "  webadmin setup [-username admin] [-password-stdin] [-mode loopback|ingress] [-listen 127.0.0.1:8089] [-base-path /vt-panel-...] [-regenerate-path]")
	fmt.Fprintln(w, "  webadmin status [-json]")
	fmt.Fprintln(w, "  webadmin reset-password [-username admin] [-password-stdin]")
	fmt.Fprintln(w, "  webadmin reset-2fa [-yes]")
	fmt.Fprintln(w, "  webadmin 2fa-status [-json]")
	fmt.Fprintln(w, "  webadmin disable")
}

func (a *App) cmdWebAdminSetup(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin setup")
	username := fs.String("username", "admin", "web admin login username")
	passwordStdin := fs.Bool("password-stdin", false, "read admin password from stdin (single trimmed line)")
	mode := fs.String("mode", "loopback", "exposure mode: loopback or ingress")
	listen := fs.String("listen", "", "loopback listen address (default 127.0.0.1:8089)")
	basePath := fs.String("base-path", "", "mount path (default '/' in loopback; auto-generated in ingress)")
	regenPath := fs.Bool("regenerate-path", false, "generate a fresh CSPRNG secret path in ingress mode")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}

	modeVal := strings.ToLower(strings.TrimSpace(*mode))
	if modeVal != "loopback" && modeVal != "ingress" {
		return fmt.Errorf("%w: -mode must be 'loopback' or 'ingress'", ErrUsage)
	}
	if modeVal == "ingress" && !hasEnabledListenerMode(a.Config, config.ModeWSS) {
		return errors.New("ingress mode requires at least one enabled wss listener (configure TLS via Option 15 first)")
	}

	listenAddr := firstNonEmpty(strings.TrimSpace(*listen), strings.TrimSpace(a.Config.WebAdmin.ListenAddr), defaultWebAdminListen)
	resolvedPath := strings.TrimSpace(*basePath)
	if modeVal == "loopback" {
		if resolvedPath == "" {
			resolvedPath = "/"
		}
	} else if *regenPath || resolvedPath == "" || resolvedPath == "/" {
		gen, err := config.GenerateSecretBasePath()
		if err != nil {
			return err
		}
		resolvedPath = gen
	}
	normPath, err := (config.WebAdminConfig{BasePath: resolvedPath}).NormalizedBasePath()
	if err != nil {
		return err
	}
	exposeIngress := modeVal == "ingress"
	if err := validateCandidateWebAdminConfig(a.Config, exposeIngress, listenAddr, normPath); err != nil {
		return err
	}

	password, err := a.readCLIAdminPassword(*passwordStdin)
	if err != nil {
		return err
	}
	savedUser, revoked, err := a.writeWebAdminCredentials(ctx, *username, password, true)
	if err != nil {
		return err
	}
	if err := a.applyWebAdminConfig(ctx, exposeIngress, listenAddr, normPath); err != nil {
		return err
	}

	writeSectionHeader(a.out(), "Web Admin Panel Configured")
	fmt.Fprintf(a.out(), "  Username      : %s\n", savedUser)
	if revoked > 0 {
		fmt.Fprintf(a.out(), "  Revoked       : %d session(s)\n", revoked)
	}
	a.printWebAdminAccessHints(a.Config)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdWebAdminStatus(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin status")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}

	info := a.collectWebAdminStatus(ctx)
	if *asJSON {
		return writeJSONIndented(a.out(), info)
	}
	writeSectionHeader(a.out(), "Web Admin Panel Status")
	state := "disabled"
	if info.Enabled {
		state = "enabled"
	}
	pwState := "no"
	if info.PasswordInitialized {
		pwState = "yes"
		if info.PasswordChangedAt != "" {
			pwState += " (changed " + info.PasswordChangedAt + ")"
		}
	}
	fmt.Fprintf(a.out(), "  State               : %s\n", state)
	fmt.Fprintf(a.out(), "  Exposure Mode       : %s\n", formatWebAdminModeLabel(info.ExposureMode))
	fmt.Fprintf(a.out(), "  Listen Addr         : %s\n", info.ListenAddr)
	fmt.Fprintf(a.out(), "  Base Path           : %s\n", info.BasePath)
	fmt.Fprintf(a.out(), "  Panel URL           : %s\n", info.PanelURL)
	fmt.Fprintf(a.out(), "  Admin Username      : %s\n", firstNonEmpty(info.Username, "(not initialized)"))
	fmt.Fprintf(a.out(), "  Password Initialized: %s\n", pwState)
	fmt.Fprintf(a.out(), "  Active Sessions     : %d\n", info.ActiveSessions)
	fmt.Fprintf(a.out(), "  2FA                 : %s\n", formatAdmin2FASummaryPlain(info.TwoFAEnabled, info.TwoFAEnabledAt, info.TwoFARecoveryRemaining))
	fmt.Fprintf(a.out(), "  Session Timeout     : %dh\n\n", info.SessionTTLHours)
	return nil
}

func (a *App) cmdWebAdminResetPassword(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin reset-password")
	username := fs.String("username", "", "admin username (defaults to existing username or 'admin')")
	passwordStdin := fs.Bool("password-stdin", false, "read new admin password from stdin (single trimmed line)")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	password, err := a.readCLIAdminPassword(*passwordStdin)
	if err != nil {
		return err
	}
	user, revoked, err := a.writeWebAdminCredentials(ctx, *username, password, true)
	if err != nil {
		return err
	}

	writeSectionHeader(a.out(), "Web Admin Password Updated")
	fmt.Fprintf(a.out(), "  Admin Username  : %s\n", user)
	fmt.Fprintf(a.out(), "  Sessions Revoked: %d\n", revoked)
	fmt.Fprintln(a.out(), "  Reload Required : no (takes effect immediately)")
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdWebAdminDisable(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin disable")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	revoked, err := a.disableWebAdmin(ctx)
	if err != nil {
		return err
	}
	writeSectionHeader(a.out(), "Web Admin Panel Disabled")
	fmt.Fprintf(a.out(), "  Sessions Revoked: %d\n\n", revoked)
	return nil
}

func mutateWebAdminConfig(cfg *config.Config, exposeIngress bool, listenAddr, basePath string) {
	cfg.WebAdmin.Enabled = true
	cfg.WebAdmin.ExposeViaIngress = exposeIngress
	cfg.WebAdmin.ListenAddr = listenAddr
	cfg.WebAdmin.BasePath = basePath
	if cfg.WebAdmin.SessionTTLHours <= 0 {
		cfg.WebAdmin.SessionTTLHours = 24
	}
	if cfg.WebAdmin.MaxSessions <= 0 {
		cfg.WebAdmin.MaxSessions = 10
	}
}

func validateCandidateWebAdminConfig(base config.Config, exposeIngress bool, listenAddr, basePath string) error {
	cand := base
	mutateWebAdminConfig(&cand, exposeIngress, listenAddr, basePath)
	return cand.Validate()
}

func (a *App) applyWebAdminConfig(ctx context.Context, exposeIngress bool, listenAddr, basePath string) error {
	return a.applyConfigChange(ctx, func(cfg *config.Config) error {
		mutateWebAdminConfig(cfg, exposeIngress, listenAddr, basePath)
		return nil
	})
}

func (a *App) writeWebAdminCredentials(ctx context.Context, username, password string, revokeSessions bool) (string, int64, error) {
	dbPath := strings.TrimSpace(a.Config.DBPath)
	if dbPath == "" {
		return "", 0, errors.New("db_path is empty in config; web admin requires SQLite")
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return "", 0, err
	}
	closed := false
	closeAndOwn := func() error {
		if closed {
			return nil
		}
		closed = true
		return errors.Join(st.Close(), sysops.EnsureSQLiteOwnership(dbPath))
	}
	defer func() { _ = closeAndOwn() }()

	targetUser := strings.TrimSpace(username)
	if targetUser == "" {
		existing, getErr := st.GetSetting(ctx, webadmin.SettingUsername)
		if getErr == nil && strings.TrimSpace(existing) != "" {
			targetUser = strings.TrimSpace(existing)
		} else {
			targetUser = "admin"
		}
	}
	if err := webadmin.SetCredentials(ctx, st, targetUser, password); err != nil {
		return "", 0, err
	}
	var revoked int64
	if revokeSessions {
		revoked, err = st.DeleteAllAdminSessions(ctx)
		if err != nil {
			return "", 0, err
		}
	}
	if err := closeAndOwn(); err != nil {
		return "", 0, err
	}
	return targetUser, revoked, nil
}

func (a *App) disableWebAdmin(ctx context.Context) (int64, error) {
	var revoked int64
	if dbPath := strings.TrimSpace(a.Config.DBPath); dbPath != "" {
		if _, err := os.Stat(dbPath); err == nil {
			st, err := store.Open(ctx, dbPath)
			if err != nil {
				return 0, err
			}
			revoked, err = st.DeleteAllAdminSessions(ctx)
			closeErr := errors.Join(st.Close(), sysops.EnsureSQLiteOwnership(dbPath))
			if err != nil {
				return 0, err
			}
			if closeErr != nil {
				return 0, closeErr
			}
		}
	}
	err := a.applyConfigChange(ctx, func(cfg *config.Config) error {
		cfg.WebAdmin.Enabled = false
		return nil
	})
	return revoked, err
}

func (a *App) readCLIAdminPassword(fromStdin bool) (string, error) {
	sc := bufio.NewScanner(a.in())
	if fromStdin {
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return "", err
			}
			return "", errors.New("empty password on stdin")
		}
		if pw := strings.TrimRight(sc.Text(), "\r\n"); pw != "" {
			return pw, nil
		}
		return "", errors.New("empty password on stdin")
	}
	p1, err := readPasswordPrompt(a.in(), sc, a.out(), "Admin password (10-128 chars): ")
	if err != nil || p1 == "" {
		return "", errors.New("password input cancelled")
	}
	p2, err := readPasswordPrompt(a.in(), sc, a.out(), "Confirm admin password: ")
	if err != nil {
		return "", errors.New("password confirmation cancelled")
	}
	if p1 != p2 {
		return "", errors.New("passwords do not match")
	}
	return p1, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
