package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

const menuAPITimeout = 3 * time.Second

// RunMenu runs the interactive terminal management menu using App.In and App.Out.
func (a *App) RunMenu(ctx context.Context) error {
	scanner := bufio.NewScanner(a.in())
	interactive := isInteractiveIO(a.in(), a.out())
	showSystemd := interactive && runtime.GOOS == "linux"
	for {
		if ctx.Err() != nil {
			return nil
		}
		clearScreen(a.out(), interactive)
		snap := a.collectTelemetry(ctx, showSystemd)
		st := styleFor(a.out())
		renderDashboard(a.out(), st, termWidth(a.out()), a.Version, snap)

		choice, ok := a.promptLine(scanner, st.boldWhite("Select option: "))
		if !ok {
			fmt.Fprintln(a.out())
			return nil
		}

		var err error
		switch strings.ToLower(choice) {
		case "0", "q", "quit", "exit":
			fmt.Fprintln(a.out(), "Goodbye.")
			return nil
		case "r", "refresh":
			continue
		case "d", "doctor":
			a.enterMenuAction(interactive, "Monitor & Operations", "Doctor Audit")
			err = a.menuDoctor(ctx)
		case "s", "sessions":
			a.enterMenuAction(interactive, "Monitor & Operations", "Server Health & Sessions")
			err = a.menuHealthAndSessions(ctx)
		case "1":
			a.enterMenuAction(interactive, "Users", "List Users")
			err = a.menuListUsers(ctx)
		case "2":
			a.enterMenuAction(interactive, "Users", "Create User")
			err = a.menuCreateUser(ctx, scanner)
		case "3":
			a.enterMenuAction(interactive, "Users", "View User Details")
			err = a.menuUserDetail(ctx, scanner)
		case "4":
			a.enterMenuAction(interactive, "Users", "Update User")
			err = a.menuUpdateUser(ctx, scanner)
		case "5":
			a.enterMenuAction(interactive, "Users", "Lock / Unlock User")
			err = a.menuLockUnlock(ctx, scanner)
		case "6":
			a.enterMenuAction(interactive, "Users", "Reset Quota")
			err = a.menuResetQuota(ctx, scanner)
		case "7":
			a.enterMenuAction(interactive, "Users", "Kick Sessions")
			err = a.menuKickUser(ctx, scanner)
		case "8":
			a.enterMenuAction(interactive, "Users", "Delete User")
			err = a.menuDeleteUser(ctx, scanner)
		case "9":
			a.enterMenuAction(interactive, "Monitor & Operations", "Server Health & Sessions")
			err = a.menuHealthAndSessions(ctx)
		case "10":
			a.enterMenuAction(interactive, "Monitor & Operations", "Recent Daemon Logs")
			err = a.menuRecentLogs(ctx)
		case "11":
			a.enterMenuAction(interactive, "Monitor & Operations", "Daily Usage & Audit Logs")
			err = a.menuUsageAndAudit(ctx, scanner)
		case "12":
			a.enterMenuAction(interactive, "Monitor & Operations", "SQLite Backup & Restore")
			err = a.menuBackup(ctx, scanner)
		case "13":
			a.enterMenuAction(interactive, "Monitor & Operations", "Service Control & Updates")
			err = a.menuServiceControl(ctx, scanner)
		case "14":
			a.enterMenuAction(interactive, "Monitor & Operations", "System Ops (BBR / FW / F2B)")
			err = a.menuSysops(ctx, scanner)
		case "15":
			a.enterMenuAction(interactive, "Monitor & Operations", "Domain, SSL & Access Setup")
			err = a.menuAccessSetup(ctx, scanner)
		case "16":
			a.enterMenuAction(interactive, "Monitor & Operations", "Web Admin Panel Setup")
			err = a.menuWebAdminSetup(ctx, scanner)
		case "17":
			a.enterMenuAction(interactive, "Monitor & Operations", "Cloudflare WARP Egress")
			err = a.menuWARP(ctx, scanner)
		default:
			fmt.Fprintf(a.out(), "Invalid choice %q. Please choose 0-17 or r/d/s/q.\n", choice)
			if interactive && !a.pauseForReturn(scanner, st) {
				return nil
			}
			continue
		}
		if errors.Is(err, ErrCancelled) {
			continue
		}
		if err != nil {
			fmt.Fprintf(a.out(), "Error: %v\n", formatMenuError(err))
		}
		if interactive && !a.pauseForReturn(scanner, st) {
			return nil
		}
	}
}

func (a *App) enterMenuAction(interactive bool, section, action string) {
	out := a.out()
	clearScreen(out, interactive)
	st := styleFor(out)
	fmt.Fprintln(out)
	fmt.Fprintln(out, st.breadcrumb("VexTunnel", section, action))
	fmt.Fprintln(out, st.rule(dashboardBoxWidth(termWidth(out))))
	fmt.Fprintln(out)
}

func (a *App) pauseForReturn(sc *bufio.Scanner, st termStyle) bool {
	fmt.Fprintf(a.out(), "\n%s", st.dim("Press Enter to return to menu..."))
	if !sc.Scan() {
		fmt.Fprintln(a.out())
		return false
	}
	return true
}

func (a *App) promptLine(sc *bufio.Scanner, prompt string) (string, bool) {
	fmt.Fprint(a.out(), prompt)
	if !sc.Scan() {
		return "", false
	}
	return strings.TrimSpace(sc.Text()), true
}

func (a *App) menuHealthAndSessions(ctx context.Context) error {
	apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
	defer cancel()
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	h, err := client.HealthStatus(apiCtx)
	if err != nil {
		return err
	}
	WriteHealth(a.out(), h)
	sessions, err := client.ListSessions(apiCtx)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteSessionsTable(a.out(), sessions, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuRecentLogs(ctx context.Context) error {
	apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
	defer cancel()
	client, err := a.requireClient()
	if err == nil {
		logs, apiErr := client.ListLogs(apiCtx, adminapi.DefaultLogListLimit)
		if apiErr == nil {
			WriteLogsTable(a.out(), logs)
			fmt.Fprintln(a.out())
			return nil
		}
		err = apiErr
	}
	if !isOfflineDaemonError(err) {
		return err
	}
	jCtx, jCancel := context.WithTimeout(ctx, menuAPITimeout)
	defer jCancel()
	jOut, jErr := a.runner().Run(jCtx, "journalctl", "-u", sysops.DefaultServiceName, "-n", "40", "--no-pager", "-o", "short-iso")
	if jErr == nil && strings.TrimSpace(string(jOut)) != "" {
		fmt.Fprintln(a.out(), "Daemon API offline — showing recent systemd journal logs:")
		fmt.Fprintln(a.out())
		fmt.Fprintln(a.out(), strings.TrimRight(string(jOut), "\r\n"))
		fmt.Fprintln(a.out())
		return nil
	}
	return err
}

func (a *App) menuListUsers(ctx context.Context) error {
	apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
	defer cancel()
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	users, err := client.ListUsers(apiCtx)
	if err != nil {
		return err
	}
	WriteUsersTableTUI(a.out(), a.Config, users, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuCreateUser(ctx context.Context, sc *bufio.Scanner) error {
	a.printFormCancelHint()
	username, err := a.promptRequired(sc, "Username: ")
	if err != nil {
		return err
	}
	if err := validateCLIUsername(username); err != nil {
		return err
	}
	pass, err := a.promptOptional(sc, "Password (leave empty to auto-generate): ")
	if err != nil {
		return err
	}
	generated := false
	if pass == "" {
		pass, err = GeneratePassword(16)
		if err != nil {
			return err
		}
		generated = true
	}
	quotaStr, err := a.promptOptionalAllowZero(sc, "Quota GB [0 = unlimited]: ")
	if err != nil {
		return err
	}
	quotaBytes, err := ParseQuotaGB(quotaStr)
	if err != nil {
		return err
	}
	daysStr, err := a.promptOptionalAllowZero(sc, "Expiry days [0 = never]: ")
	if err != nil {
		return err
	}
	var exp *time.Time
	if daysStr != "" && daysStr != "0" {
		days, convErr := strconv.Atoi(daysStr)
		if convErr != nil || days < 0 {
			return fmt.Errorf("invalid expiry days %q", daysStr)
		}
		if days > 0 {
			t := a.now().Add(time.Duration(days) * 24 * time.Hour)
			exp = &t
		}
	}
	maxDevStr, err := a.promptOptional(sc, "Max devices [1]: ")
	if err != nil {
		return err
	}
	maxDev := 1
	if maxDevStr != "" {
		v, convErr := strconv.Atoi(maxDevStr)
		if convErr != nil || v < 1 {
			return fmt.Errorf("invalid max devices %q", maxDevStr)
		}
		maxDev = v
	}
	note, err := a.promptOptional(sc, "Note (optional): ")
	if err != nil {
		return err
	}
	var allowedInbounds []string
	if len(a.Config.Listeners) > 1 {
		allowedInbounds, _, err = a.promptUserAllowedInbounds(sc, nil, false)
		if err != nil {
			return err
		}
	}

	client, err := a.requireClient()
	if err != nil {
		return err
	}
	apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
	defer cancel()
	created, err := client.CreateUser(apiCtx, adminapi.CreateUserRequest{
		Username:        username,
		Password:        pass,
		AllowedInbounds: allowedInbounds,
		MaxDevices:      maxDev,
		QuotaBytes:      quotaBytes,
		ExpiresAt:       exp,
		Note:            note,
	})
	if err != nil {
		return err
	}
	now := a.now()
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, created, now)
	if generated {
		fmt.Fprintf(a.out(), "Generated Password (save now, not stored in plaintext): %s\n", pass)
	}
	fmt.Fprintln(a.out())
	WriteClientCopyBlock(a.out(), a.Config, created, pass, now)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuUserDetail(ctx context.Context, sc *bufio.Scanner) error {
	username, err := a.promptRequired(sc, "Username (0/q to cancel): ")
	if err != nil {
		return err
	}
	apiCtx, cancel := context.WithTimeout(ctx, menuAPITimeout)
	defer cancel()
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	u, err := client.GetUser(apiCtx, username)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, u, a.now())
	fmt.Fprintln(a.out())
	return nil
}
