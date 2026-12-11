package cli

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) menuUpdateUser(ctx context.Context, sc *bufio.Scanner) error {
	username, ok := a.promptLine(sc, "Username to update: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
	}
	var req adminapi.UpdateUserRequest
	quotaStr, ok := a.promptLine(sc, "New Quota GB (blank = keep): ")
	if !ok {
		return nil
	}
	if quotaStr != "" {
		qb, err := ParseQuotaGB(quotaStr)
		if err != nil {
			return err
		}
		req.QuotaBytes = &qb
	}
	daysStr, ok := a.promptLine(sc, "New Expiry days from now (blank = keep, 0 = clear): ")
	if !ok {
		return nil
	}
	if daysStr != "" {
		days, err := strconv.Atoi(daysStr)
		if err != nil || days < 0 {
			return fmt.Errorf("invalid expiry days %q", daysStr)
		}
		if days == 0 {
			req.ClearExpiry = true
		} else {
			t := a.now().Add(time.Duration(days) * 24 * time.Hour)
			req.ExpiresAt = &t
		}
	}
	devStr, ok := a.promptLine(sc, "New Max Devices (blank = keep): ")
	if !ok {
		return nil
	}
	if devStr != "" {
		d, err := strconv.Atoi(devStr)
		if err != nil || d < 1 {
			return fmt.Errorf("invalid max devices %q", devStr)
		}
		req.MaxDevices = &d
	}
	pass, ok := a.promptLine(sc, "New Password (blank = keep): ")
	if !ok {
		return nil
	}
	if pass != "" {
		req.Password = &pass
	}
	note, ok := a.promptLine(sc, "New Note (blank = keep): ")
	if !ok {
		return nil
	}
	if note != "" {
		req.Note = &note
	}

	if req.QuotaBytes == nil && req.ExpiresAt == nil && !req.ClearExpiry &&
		req.MaxDevices == nil && req.Password == nil && req.Note == nil {
		fmt.Fprintln(a.out(), "No changes made.")
		fmt.Fprintln(a.out())
		return nil
	}

	client, err := a.requireClient()
	if err != nil {
		return err
	}
	updated, err := client.UpdateUser(ctx, username, req)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, updated, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) menuLockUnlock(ctx context.Context, sc *bufio.Scanner) error {
	username, ok := a.promptLine(sc, "Username: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
	}
	action, ok := a.promptLine(sc, "Action [lock/unlock]: ")
	if !ok {
		return nil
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
	username, ok := a.promptLine(sc, "Username: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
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
	username, ok := a.promptLine(sc, "Username: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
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
	username, ok := a.promptLine(sc, "Username to DELETE: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
	}
	confirm, ok := a.promptLine(sc, fmt.Sprintf("Confirm delete %q? [y/N]: ", username))
	if !ok || !strings.EqualFold(confirm, "y") {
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
	username, ok := a.promptLine(sc, "Filter username (blank = all): ")
	if !ok {
		return nil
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

	choice, ok := a.promptLine(sc, "Select backup action [0-2]: ")
	if !ok || choice == "0" {
		return nil
	}
	switch choice {
	case "1":
		filename, ok := a.promptLine(sc, "Backup filename (blank = auto timestamp): ")
		if !ok {
			return nil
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

	choice, ok := a.promptLine(sc, "Select service action [0-8]: ")
	if !ok || choice == "0" {
		return nil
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
