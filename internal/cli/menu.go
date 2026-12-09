package cli

import (
	"bufio"
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

// RunMenu runs the interactive terminal management menu using App.In and App.Out.
func (a *App) RunMenu(ctx context.Context) error {
	scanner := bufio.NewScanner(a.in())
	interactive := isInteractiveIO(a.in(), a.out())
	showStatus := interactive && runtime.GOOS == "linux"
	for {
		if ctx.Err() != nil {
			return nil
		}
		a.printMenuHeader(ctx, showStatus)
		choice, ok := a.promptLine(scanner, "Select option [0-14]: ")
		if !ok {
			fmt.Fprintln(a.out())
			return nil
		}

		var err error
		switch choice {
		case "0", "q", "quit", "exit":
			fmt.Fprintln(a.out(), "Goodbye.")
			return nil
		case "1":
			err = a.menuHealthAndSessions(ctx)
		case "2":
			err = a.menuRecentLogs(ctx)
		case "3":
			err = a.menuListUsers(ctx)
		case "4":
			err = a.menuCreateUser(ctx, scanner)
		case "5":
			err = a.menuUserDetail(ctx, scanner)
		case "6":
			err = a.menuUpdateUser(ctx, scanner)
		case "7":
			err = a.menuLockUnlock(ctx, scanner)
		case "8":
			err = a.menuResetQuota(ctx, scanner)
		case "9":
			err = a.menuKickUser(ctx, scanner)
		case "10":
			err = a.menuDeleteUser(ctx, scanner)
		case "11":
			err = a.menuUsageAndAudit(ctx, scanner)
		case "12":
			err = a.menuBackup(ctx, scanner)
		case "13":
			err = a.menuServiceControl(ctx, scanner)
		case "14":
			err = a.menuSysops(ctx, scanner)
		default:
			fmt.Fprintf(a.out(), "Invalid choice %q. Please choose 0-14.\n", choice)
			continue
		}
		if err != nil {
			fmt.Fprintf(a.out(), "Error: %v\n", err)
		}
		if interactive {
			st := styleFor(a.out())
			fmt.Fprintf(a.out(), "\n%s", st.dim("Press Enter to return to menu..."))
			if !scanner.Scan() {
				fmt.Fprintln(a.out())
				return nil
			}
		}
	}
}

func (a *App) printMenuHeader(ctx context.Context, showStatus bool) {
	out := a.out()
	st := styleFor(out)
	fmt.Fprintln(out)
	fmt.Fprintln(out, st.title("=== VexTunnel v2 Admin CLI ==="))
	fmt.Fprintln(out, st.divider())
	fmt.Fprintln(out, st.section("Monitor:"))
	fmt.Fprintln(out, "   1. Server Health & Active Sessions")
	fmt.Fprintln(out, "   2. Recent Daemon Logs")
	fmt.Fprintln(out, st.section("Users:"))
	fmt.Fprintln(out, "   3. List Users")
	fmt.Fprintln(out, "   4. Create User")
	fmt.Fprintln(out, "   5. View User Details")
	fmt.Fprintln(out, "   6. Update User")
	fmt.Fprintln(out, "   7. Lock / Unlock User")
	fmt.Fprintln(out, "   8. Reset Quota")
	fmt.Fprintln(out, "   9. Kick Sessions")
	fmt.Fprintln(out, "  10. Delete User")
	fmt.Fprintln(out, st.section("Operations:"))
	fmt.Fprintln(out, "  11. Daily Usage & Audit Logs")
	fmt.Fprintln(out, "  12. SQLite Hot Backup")
	fmt.Fprintln(out, "  13. Service Control & Updates (Start / Stop / Restart / Doctor / Update)")
	fmt.Fprintln(out, "  14. System Operations (Tuning / Firewall / Fail2ban)")
	fmt.Fprintln(out, st.divider())
	if showStatus {
		fmt.Fprintln(out, a.formatServiceStatusLine(ctx, st))
	}
	fmt.Fprintln(out, "   0. Exit")
}

func (a *App) promptLine(sc *bufio.Scanner, prompt string) (string, bool) {
	fmt.Fprint(a.out(), prompt)
	if !sc.Scan() {
		return "", false
	}
	return strings.TrimSpace(sc.Text()), true
}

func (a *App) menuHealthAndSessions(ctx context.Context) error {
	writeSectionHeader(a.out(), "Server Health & Active Sessions")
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
	writeSectionHeader(a.out(), "Recent Daemon Logs")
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
	writeSectionHeader(a.out(), "Users")
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		return err
	}
	WriteUsersTable(a.out(), a.Config, users, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuCreateUser(ctx context.Context, sc *bufio.Scanner) error {
	writeSectionHeader(a.out(), "Create User")
	username, ok := a.promptLine(sc, "Username: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
	}
	pass, ok := a.promptLine(sc, "Password (leave empty to auto-generate): ")
	if !ok {
		return nil
	}
	generated := false
	if pass == "" {
		var err error
		pass, err = GeneratePassword(16)
		if err != nil {
			return err
		}
		generated = true
	}
	quotaStr, ok := a.promptLine(sc, "Quota GB [0 = unlimited]: ")
	if !ok {
		return nil
	}
	quotaBytes, err := ParseQuotaGB(quotaStr)
	if err != nil {
		return err
	}
	daysStr, ok := a.promptLine(sc, "Expiry days [0 = never]: ")
	if !ok {
		return nil
	}
	var exp *time.Time
	if daysStr != "" && daysStr != "0" {
		days, err := strconv.Atoi(daysStr)
		if err != nil || days < 0 {
			return fmt.Errorf("invalid expiry days %q", daysStr)
		}
		if days > 0 {
			t := a.now().Add(time.Duration(days) * 24 * time.Hour)
			exp = &t
		}
	}
	maxDevStr, ok := a.promptLine(sc, "Max devices [1]: ")
	if !ok {
		return nil
	}
	maxDev := 1
	if maxDevStr != "" {
		v, err := strconv.Atoi(maxDevStr)
		if err != nil || v < 1 {
			return fmt.Errorf("invalid max devices %q", maxDevStr)
		}
		maxDev = v
	}
	note, ok := a.promptLine(sc, "Note (optional): ")
	if !ok {
		return nil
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
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, created, a.now())
	if generated {
		fmt.Fprintf(a.out(), "Generated Password (save now, not stored in plaintext): %s\n", pass)
	}
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuUserDetail(ctx context.Context, sc *bufio.Scanner) error {
	writeSectionHeader(a.out(), "User Details")
	username, ok := a.promptLine(sc, "Username: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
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
