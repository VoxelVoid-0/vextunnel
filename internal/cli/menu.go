package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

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
		default:
			fmt.Fprintf(a.out(), "Invalid choice %q. Please choose 0-15 or r/d/s/q.\n", choice)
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
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	h, err := client.HealthStatus(ctx)
	if err != nil {
		return err
	}
	WriteHealth(a.out(), h)
	sessions, err := client.ListSessions(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteSessionsTable(a.out(), sessions, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuRecentLogs(ctx context.Context) error {
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	logs, err := client.ListLogs(ctx, adminapi.DefaultLogListLimit)
	if err != nil {
		return err
	}
	WriteLogsTable(a.out(), logs)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuListUsers(ctx context.Context) error {
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	users, err := client.ListUsers(ctx)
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

	client, err := a.requireClient()
	if err != nil {
		return err
	}
	created, err := client.CreateUser(ctx, adminapi.CreateUserRequest{
		Username:   username,
		Password:   pass,
		MaxDevices: maxDev,
		QuotaBytes: quotaBytes,
		ExpiresAt:  exp,
		Note:       note,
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
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	u, err := client.GetUser(ctx, username)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, u, a.now())
	fmt.Fprintln(a.out())
	return nil
}

const offlineDaemonMessage = "vextunnel daemon is offline — start it via Option 13 -> 1 (Start Service)"

func formatMenuError(err error) error {
	if err == nil {
		return nil
	}
	if isOfflineDaemonError(err) {
		return errors.New(offlineDaemonMessage)
	}
	return err
}

func isOfflineDaemonError(err error) bool {
	if err == nil {
		return false
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		if errors.Is(netErr, os.ErrNotExist) ||
			errors.Is(netErr, syscall.ENOENT) ||
			errors.Is(netErr, syscall.ECONNREFUSED) {
			return true
		}
		lowerNet := strings.ToLower(netErr.Error())
		if strings.Contains(lowerNet, "connect: no such file") ||
			strings.Contains(lowerNet, "no such file or directory") ||
			strings.Contains(lowerNet, "cannot find the file") ||
			strings.Contains(lowerNet, "cannot find the path") ||
			strings.Contains(lowerNet, "connection refused") ||
			strings.Contains(lowerNet, "actively refused") {
			return true
		}
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connect: no such file") || strings.Contains(msg, "connect: connection refused") {
		return true
	}
	return (strings.Contains(msg, "admin.sock") || strings.Contains(msg, "dial unix") || strings.Contains(msg, "http://unix")) &&
		(strings.Contains(msg, "no such file") || strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "actively refused") || strings.Contains(msg, "cannot find the file") ||
			strings.Contains(msg, "cannot find the path"))
}
