package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

const (
	admin2FAResetAuditEvent   = "admin_2fa_reset_cli"
	admin2FAResetConfirmToken = "RESET"
)

// Admin2FAStatusInfo holds host-local Web Admin 2FA and session security status.
type Admin2FAStatusInfo struct {
	Enabled           bool   `json:"totp_enabled"`
	EnabledAt         string `json:"totp_enabled_at,omitempty"`
	RecoveryRemaining int    `json:"recovery_codes_remaining"`
	SessionTTLHours   int    `json:"session_ttl_hours"`
	Username          string `json:"username,omitempty"`
	ActiveSessions    int    `json:"active_sessions"`
}

// Admin2FAResetResult summarizes the outcome of a host-local 2FA reset.
type Admin2FAResetResult struct {
	AlreadyDisabled           bool
	Username                  string
	SessionsRevoked           int64
	PreviousRecoveryRemaining int
}

func (a *App) openAdminSecurityStore(ctx context.Context) (*store.Store, func() error, error) {
	dbPath := strings.TrimSpace(a.Config.DBPath)
	if dbPath == "" {
		return nil, nil, errors.New("db_path is empty in config; web admin requires SQLite")
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return nil, nil, err
	}
	closed := false
	closeAndOwn := func() error {
		if closed {
			return nil
		}
		closed = true
		return errors.Join(st.Close(), sysops.EnsureSQLiteOwnership(dbPath))
	}
	return st, closeAndOwn, nil
}

// ReadAdmin2FAStatus inspects Web Admin 2FA state and session timeout directly
// from SQLite so it works whether or not the daemon is running.
func (a *App) ReadAdmin2FAStatus(ctx context.Context) (Admin2FAStatusInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	info := Admin2FAStatusInfo{
		SessionTTLHours: store.DefaultAdminSessionTTLHours,
	}
	dbPath := strings.TrimSpace(a.Config.DBPath)
	if dbPath == "" {
		return info, errors.New("db_path is empty in config; web admin requires SQLite")
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return info, nil
		}
		return info, err
	}

	st, closeAndOwn, err := a.openAdminSecurityStore(ctx)
	if err != nil {
		return info, err
	}
	defer func() { _ = closeAndOwn() }()

	state, err := st.GetAdmin2FAState(ctx)
	if err != nil {
		return info, err
	}
	ttlHours, err := st.GetAdminSessionTTLHours(ctx)
	if err != nil {
		return info, err
	}
	info.Enabled = state.Enabled
	info.EnabledAt = state.EnabledAt
	info.RecoveryRemaining = state.RecoveryRemaining
	info.SessionTTLHours = ttlHours

	if u, getErr := st.GetSetting(ctx, webadmin.SettingUsername); getErr == nil {
		info.Username = strings.TrimSpace(u)
	}
	if sessions, listErr := st.ListAdminSessions(ctx); listErr == nil {
		now := a.now()
		for _, sess := range sessions {
			if sess.ExpiresAt.After(now) {
				info.ActiveSessions++
			}
		}
	}
	if err := closeAndOwn(); err != nil {
		return Admin2FAStatusInfo{}, err
	}
	return info, nil
}

// ResetAdmin2FA disables operator 2FA directly in SQLite, revokes all active
// browser sessions, and records a persistent admin_2fa_reset_cli audit event.
func (a *App) ResetAdmin2FA(ctx context.Context) (Admin2FAResetResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dbPath := strings.TrimSpace(a.Config.DBPath)
	if dbPath == "" {
		return Admin2FAResetResult{}, errors.New("db_path is empty in config; web admin requires SQLite")
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Admin2FAResetResult{AlreadyDisabled: true}, nil
		}
		return Admin2FAResetResult{}, err
	}

	st, closeAndOwn, err := a.openAdminSecurityStore(ctx)
	if err != nil {
		return Admin2FAResetResult{}, err
	}
	defer func() { _ = closeAndOwn() }()

	state, err := st.GetAdmin2FAState(ctx)
	if err != nil {
		return Admin2FAResetResult{}, err
	}
	if !state.Enabled {
		if closeErr := closeAndOwn(); closeErr != nil {
			return Admin2FAResetResult{}, closeErr
		}
		return Admin2FAResetResult{AlreadyDisabled: true}, nil
	}

	if err := st.ResetAdmin2FA(ctx); err != nil {
		return Admin2FAResetResult{}, err
	}
	revoked, err := st.DeleteAllAdminSessions(ctx)
	if err != nil {
		return Admin2FAResetResult{}, err
	}

	actor := "local"
	if u, getErr := st.GetSetting(ctx, webadmin.SettingUsername); getErr == nil {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			actor = trimmed
		}
	}
	detail := fmt.Sprintf("source=cli sessions_revoked=%d", revoked)
	if err := st.RecordAudit(ctx, admin2FAResetAuditEvent, actor, "local", detail); err != nil {
		return Admin2FAResetResult{}, err
	}
	if err := closeAndOwn(); err != nil {
		return Admin2FAResetResult{}, err
	}
	return Admin2FAResetResult{
		AlreadyDisabled:           false,
		Username:                  actor,
		SessionsRevoked:           revoked,
		PreviousRecoveryRemaining: state.RecoveryRemaining,
	}, nil
}

// RunAdmin2FAStatus renders Web Admin 2FA and session timeout security status.
func (a *App) RunAdmin2FAStatus(ctx context.Context, asJSON bool) error {
	info, err := a.ReadAdmin2FAStatus(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSONIndented(a.out(), info)
	}
	out := a.out()
	writeSectionHeader(out, "Web Admin 2FA Status")
	fmt.Fprintf(out, "  2FA             : %s\n", formatAdmin2FASummaryPlain(info.Enabled, info.EnabledAt, info.RecoveryRemaining))
	fmt.Fprintf(out, "  Session Timeout : %dh\n", info.SessionTTLHours)
	fmt.Fprintf(out, "  Admin Username  : %s\n", firstNonEmpty(info.Username, "(not initialized)"))
	fmt.Fprintf(out, "  Active Sessions : %d\n\n", info.ActiveSessions)
	return nil
}

// RunAdmin2FAReset runs the host-local CLI 2FA rescue flow, prompting for exact
// RESET confirmation unless assumeYes is true.
func (a *App) RunAdmin2FAReset(ctx context.Context, assumeYes bool) error {
	info, err := a.ReadAdmin2FAStatus(ctx)
	if err != nil {
		return err
	}
	if !info.Enabled {
		fmt.Fprintln(a.out(), "Web Admin 2FA is already disabled.")
		return nil
	}
	if !assumeYes {
		fmt.Fprintln(a.out(), "WARNING: This will disable Web Admin 2FA, wipe recovery codes, and revoke all active browser sessions.")
		sc := bufio.NewScanner(a.in())
		val, ok := a.promptLine(sc, "Type RESET to confirm: ")
		if !ok || val != admin2FAResetConfirmToken {
			fmt.Fprintln(a.out(), "Aborted. Web Admin 2FA was not changed.")
			return ErrCancelled
		}
	}
	res, err := a.ResetAdmin2FA(ctx)
	if err != nil {
		return err
	}
	a.printAdmin2FAResetSummary(res)
	return nil
}

func (a *App) menuWebAdminReset2FA(ctx context.Context, sc *bufio.Scanner) error {
	info, err := a.ReadAdmin2FAStatus(ctx)
	if err != nil {
		return err
	}
	if !info.Enabled {
		fmt.Fprintln(a.out(), "\nWeb Admin 2FA is already disabled.")
		fmt.Fprintln(a.out())
		return nil
	}
	out := a.out()
	fmt.Fprintf(out, "\n  Current 2FA     : %s\n", formatAdmin2FASummaryPlain(info.Enabled, info.EnabledAt, info.RecoveryRemaining))
	fmt.Fprintf(out, "  Active Sessions : %d\n", info.ActiveSessions)
	fmt.Fprintln(out, "  WARNING: Disabling 2FA clears the TOTP secret, wipes all recovery codes,")
	fmt.Fprintln(out, "           and immediately revokes all active browser sessions.")
	fmt.Fprintln(out)

	val, ok := a.promptLine(sc, "Type RESET to disable Web Admin 2FA and revoke all browser sessions: ")
	if !ok || val != admin2FAResetConfirmToken {
		fmt.Fprintln(out, "\nAborted. Web Admin 2FA was not changed.")
		fmt.Fprintln(out)
		return nil
	}

	res, err := a.ResetAdmin2FA(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	a.printAdmin2FAResetSummary(res)
	return nil
}

func (a *App) cmdWebAdmin2FAStatus(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin 2fa-status")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}
	return a.RunAdmin2FAStatus(ctx, *asJSON)
}

func (a *App) cmdWebAdminReset2FA(ctx context.Context, args []string) error {
	fs := a.newFlagSet("webadmin reset-2fa")
	yes := fs.Bool("yes", false, "skip interactive RESET confirmation prompt")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}
	return a.RunAdmin2FAReset(ctx, *yes)
}

func (a *App) printAdmin2FAResetSummary(res Admin2FAResetResult) {
	out := a.out()
	if res.AlreadyDisabled {
		fmt.Fprintln(out, "Web Admin 2FA is already disabled.")
		return
	}
	writeSectionHeader(out, "Web Admin 2FA Disabled")
	fmt.Fprintln(out, "  2FA Status       : Disabled")
	fmt.Fprintf(out, "  Admin Username   : %s\n", res.Username)
	fmt.Fprintf(out, "  Sessions Revoked : %d\n", res.SessionsRevoked)
	fmt.Fprintf(out, "  Audit Event      : %s\n", admin2FAResetAuditEvent)
	fmt.Fprintln(out, "  Reload Required  : no (takes effect immediately)")
	fmt.Fprintln(out, "  Note             : You can re-enable 2FA anytime in the Web Panel Settings tab.")
	fmt.Fprintln(out)
}

func formatAdmin2FASummaryPlain(enabled bool, enabledAt string, recoveryRemaining int) string {
	if !enabled {
		return "Disabled"
	}
	dateStr := ""
	if ts := strings.TrimSpace(enabledAt); ts != "" {
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			dateStr = parsed.UTC().Format("2006-01-02")
		} else {
			dateStr = ts
		}
	}
	if dateStr != "" {
		return fmt.Sprintf("Enabled (since %s, %d recovery codes left)", dateStr, recoveryRemaining)
	}
	return fmt.Sprintf("Enabled (%d recovery codes left)", recoveryRemaining)
}

func formatAdmin2FASummaryStyled(enabled bool, enabledAt string, recoveryRemaining int, st termStyle) string {
	summary := formatAdmin2FASummaryPlain(enabled, enabledAt, recoveryRemaining)
	if enabled {
		return st.green(summary)
	}
	return st.dim(summary)
}
