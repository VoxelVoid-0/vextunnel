package cli

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

func (a *App) menuUpdateUser(ctx context.Context, sc *bufio.Scanner) error {
	writeSectionHeader(a.out(), "Update User")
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
	writeSectionHeader(a.out(), "Lock / Unlock User")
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
	writeSectionHeader(a.out(), "Reset User Quota")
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
	writeSectionHeader(a.out(), "Kick Active Sessions")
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
	writeSectionHeader(a.out(), "Delete User")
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
	writeSectionHeader(a.out(), "Daily Usage & Audit Logs")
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
	writeSectionHeader(a.out(), "SQLite Hot Backup")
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
	fmt.Fprintf(a.out(), "Backup created: %s\n\n", file)
	return nil
}
