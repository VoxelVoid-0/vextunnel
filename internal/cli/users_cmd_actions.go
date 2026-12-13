package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

func (a *App) cmdUsersSetLock(ctx context.Context, args []string, locked bool) error {
	name := "users unlock"
	if locked {
		name = "users lock"
	}
	fs := a.newFlagSet(name)
	username, ok, err := parseTargetUsername(fs, args)
	if err != nil || !ok {
		return err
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

func (a *App) cmdUsersResetQuota(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users reset-quota")
	username, ok, err := parseTargetUsername(fs, args)
	if err != nil || !ok {
		return err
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

func (a *App) cmdUsersKick(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users kick")
	username, ok, err := parseTargetUsername(fs, args)
	if err != nil || !ok {
		return err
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

func (a *App) cmdUsersDelete(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users delete")
	username, ok, err := parseTargetUsername(fs, args)
	if err != nil || !ok {
		return err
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

func parseTargetUsername(fs *flag.FlagSet, args []string) (string, bool, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() != 1 {
		return "", false, fmt.Errorf("%w: %s requires <username>", ErrUsage, fs.Name())
	}
	name := strings.TrimSpace(fs.Arg(0))
	if name == "" {
		return "", false, fmt.Errorf("%w: username must not be empty", ErrUsage)
	}
	return name, true, nil
}
