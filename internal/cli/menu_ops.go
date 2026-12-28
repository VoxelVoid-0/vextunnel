package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuLockUnlock(ctx context.Context, sc *bufio.Scanner) error {
	a.printFormCancelHint()
	username, err := a.promptRequired(sc, "Username: ")
	if err != nil {
		return err
	}
	action, err := a.promptRequired(sc, "Action [lock/unlock]: ")
	if err != nil {
		return err
	}
	var locked bool
	switch strings.ToLower(action) {
	case "lock", "l":
		locked = true
	case "unlock", "u":
		locked = false
	default:
		return fmt.Errorf("invalid action %q (expected lock or unlock)", action)
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	updated, err := client.UpdateUser(ctx, username, adminapi.UpdateUserRequest{Locked: &locked})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "User %s locked=%v (active sessions=%d)\n\n", updated.Username, updated.Locked, updated.ActiveSessions)
	return nil
}

func (a *App) menuResetQuota(ctx context.Context, sc *bufio.Scanner) error {
	username, err := a.promptRequired(sc, "Username (0/q to cancel): ")
	if err != nil {
		return err
	}
	confirmed, err := a.promptConfirm(sc, fmt.Sprintf("Confirm reset quota for %q to 0? [y/N]: ", username), false)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(a.out(), "Reset quota cancelled.")
		fmt.Fprintln(a.out())
		return nil
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	updated, err := client.ResetQuota(ctx, username)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Quota reset for %s (live usage=%s)\n\n", updated.Username, FormatBytes(updated.LiveUsedBytes))
	return nil
}

func (a *App) menuKickUser(ctx context.Context, sc *bufio.Scanner) error {
	username, err := a.promptRequired(sc, "Username (0/q to cancel): ")
	if err != nil {
		return err
	}
	confirmed, err := a.promptConfirm(sc, fmt.Sprintf("Confirm kick all active sessions for %q? [y/N]: ", username), false)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(a.out(), "Kick cancelled.")
		fmt.Fprintln(a.out())
		return nil
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	kicked, err := client.KickUser(ctx, username)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Kicked %d active session(s) for %s\n\n", kicked, username)
	return nil
}

func (a *App) menuDeleteUser(ctx context.Context, sc *bufio.Scanner) error {
	username, err := a.promptRequired(sc, "Username to DELETE (0/q to cancel): ")
	if err != nil {
		return err
	}
	confirmed, err := a.promptConfirm(sc, fmt.Sprintf("Confirm delete %q? [y/N]: ", username), false)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(a.out(), "Delete cancelled.")
		fmt.Fprintln(a.out())
		return nil
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	kicked, err := client.DeleteUser(ctx, username)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Deleted user %s (kicked %d active session(s))\n\n", username, kicked)
	return nil
}

func (a *App) menuUsageAndAudit(ctx context.Context, sc *bufio.Scanner) error {
	username, err := a.promptOptional(sc, "Filter username (blank = all, 0/q to cancel): ")
	if err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	usage, err := client.ListDailyUsage(ctx, username, 14)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteDailyUsageTable(a.out(), usage)
	fmt.Fprintln(a.out())
	logs, err := client.ListAuditLogs(ctx, username, 20)
	if err != nil {
		return err
	}
	WriteAuditTable(a.out(), logs)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuBackup(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	fmt.Fprintln(out, "   1) Create Hot Backup")
	fmt.Fprintln(out, "   2) Restore from Backup")
	fmt.Fprintln(out, "   0) Back")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select backup action [0-2]: ")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		filename, err := a.promptOptional(sc, "Backup filename (blank = auto timestamp): ")
		if err != nil {
			return err
		}
		client, err := a.requireClient()
		if err != nil {
			return err
		}
		file, err := client.Backup(ctx, filename)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Backup created: %s\n\n", file)
		return nil
	case "2":
		return a.menuRestoreDB(ctx, sc)
	default:
		return fmt.Errorf("invalid backup action %q", choice)
	}
}

func (a *App) formatServiceStatusLine(ctx context.Context, st termStyle) string {
	statusCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, state, _ := sysops.CheckSystemdService(statusCtx, a.runner(), sysops.DefaultServiceName)
	autostart := sysops.CheckServiceEnabled(statusCtx, a.runner())
	return fmt.Sprintf("Service: %s   Autostart: %s", st.statusBadge(state), st.statusBadge(autostart))
}

func (a *App) menuDoctor(ctx context.Context) error {
	det := a.detector()
	report := RunDoctor(ctx, DoctorOptions{
		ConfigPath:  a.ConfigPath,
		Runner:      a.runner(),
		Detector:    &det,
		AdminClient: a.Client,
		Now:         a.Now,
	})
	WriteDoctorReport(a.out(), report)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuServiceControl(ctx context.Context, sc *bufio.Scanner) error {
	st := styleFor(a.out())
	fmt.Fprintln(a.out(), a.formatServiceStatusLine(ctx, st))
	fmt.Fprintln(a.out())
	fmt.Fprintln(a.out(), "   1. Start "+sysops.DefaultServiceName)
	fmt.Fprintln(a.out(), "   2. Stop "+sysops.DefaultServiceName)
	fmt.Fprintln(a.out(), "   3. Restart "+sysops.DefaultServiceName)
	fmt.Fprintln(a.out(), "   4. Enable Autostart")
	fmt.Fprintln(a.out(), "   5. Disable Autostart")
	fmt.Fprintln(a.out(), "   6. Run Doctor Audit")
	fmt.Fprintln(a.out(), "   7. Update VexTunnel (latest or specific version)")
	fmt.Fprintln(a.out(), "   8. Rollback to Previous Version")
	fmt.Fprintln(a.out(), "   0. Back")

	choice, err := a.promptRequired(sc, "Select service action [0-8]: ")
	if err != nil {
		return err
	}

	var action string
	switch choice {
	case "1":
		action = "start"
	case "2":
		action = "stop"
	case "3":
		action = "restart"
	case "4":
		action = "enable"
	case "5":
		action = "disable"
	case "6":
		fmt.Fprintln(a.out())
		return a.menuDoctor(ctx)
	case "7":
		return a.menuSelfUpdate(ctx, sc)
	case "8":
		return a.menuRollback(ctx, sc)
	default:
		return fmt.Errorf("invalid service control choice %q", choice)
	}

	if err := sysops.ServiceAction(ctx, a.runner(), action); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Executed: systemctl %s %s\n", action, sysops.DefaultServiceName)
	fmt.Fprintln(a.out(), a.formatServiceStatusLine(ctx, st))
	fmt.Fprintln(a.out())
	return nil
}
