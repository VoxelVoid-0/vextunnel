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
	username, ok := a.promptLine(sc, "Username to update: ")
	if !ok || username == "" {
		return fmt.Errorf("username is required")
	}
	var req adminapi.UpdateUserRequest
	if quotaStr, ok := a.promptLine(sc, "New Quota GB (blank = keep): "); ok && quotaStr != "" {
		qb, err := ParseQuotaGB(quotaStr)
		if err != nil {
			return err
		}
		req.QuotaBytes = &qb
	}
	if daysStr, ok := a.promptLine(sc, "New Expiry days from now (blank = keep, 0 = clear): "); ok && daysStr != "" {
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
	if devStr, ok := a.promptLine(sc, "New Max Devices (blank = keep): "); ok && devStr != "" {
		d, err := strconv.Atoi(devStr)
		if err != nil || d < 1 {
			return fmt.Errorf("invalid max devices %q", devStr)
		}
		req.MaxDevices = &d
	}
	if pass, ok := a.promptLine(sc, "New Password (blank = keep): "); ok && pass != "" {
		req.Password = &pass
	}
	if note, ok := a.promptLine(sc, "New Note (blank = keep): "); ok && note != "" {
		req.Note = &note
	}

	client, err := a.requireClient()
	if err != nil {
		return err
	}
	updated, err := client.UpdateUser(ctx, username, req)
	if err != nil {
		return err
	}
	WriteUserDetail(a.out(), a.Config, updated, a.now())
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
	fmt.Fprintf(a.out(), "User %s locked=%v (active sessions=%d)\n", updated.Username, updated.Locked, updated.ActiveSessions)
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
	fmt.Fprintf(a.out(), "Quota reset for %s (live usage=%s)\n", updated.Username, FormatBytes(updated.LiveUsedBytes))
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
	fmt.Fprintf(a.out(), "Kicked %d active session(s) for %s\n", kicked, username)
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
	fmt.Fprintf(a.out(), "Deleted user %s (kicked %d active session(s))\n", username, kicked)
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
	WriteDailyUsageTable(a.out(), usage)
	fmt.Fprintln(a.out())
	logs, err := client.ListAuditLogs(ctx, username, 20)
	if err != nil {
		return err
	}
	WriteAuditTable(a.out(), logs)
	return nil
}

func (a *App) menuBackup(ctx context.Context, sc *bufio.Scanner) error {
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
	fmt.Fprintf(a.out(), "Backup created: %s\n", file)
	return nil
}
