package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/cli"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func runAdminWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultConfigPath(), "path to JSON configuration file")
	fs.Usage = func() {
		printAdminUsage(stderr)
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "vextunnel admin: missing action (expected reset-2fa or 2fa-status)")
		fmt.Fprintln(stderr)
		printAdminUsage(stderr)
		return exitUsage
	}

	action := fs.Arg(0)
	actionArgs := fs.Args()[1:]

	switch action {
	case "-h", "--help", "help":
		printAdminUsage(stdout)
		return exitOK
	case "reset-2fa":
		return runAdminReset2FA(ctx, *configPath, actionArgs, stdin, stdout, stderr)
	case "2fa-status":
		return runAdmin2FAStatus(ctx, *configPath, actionArgs, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vextunnel admin: unknown action %q\n\n", action)
		printAdminUsage(stderr)
		return exitUsage
	}
}

func runAdminReset2FA(ctx context.Context, baseConfigPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newSubcommandFlagSet("admin reset-2fa", "Disable Web Admin 2FA, wipe recovery codes, and revoke all browser sessions.", stderr)
	cfgPath := fs.String("config", baseConfigPath, "path to JSON configuration file")
	yes := fs.Bool("yes", false, "skip interactive RESET confirmation prompt")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel admin reset-2fa: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	app, code := loadAdminRescueApp(*cfgPath, stdin, stdout, stderr)
	if code != exitOK {
		return code
	}
	if err := app.RunAdmin2FAReset(ctx, *yes); err != nil {
		if errors.Is(err, cli.ErrCancelled) {
			return exitFailed
		}
		fmt.Fprintf(stderr, "vextunnel admin reset-2fa: %v\n", err)
		if errors.Is(err, cli.ErrUsage) {
			return exitUsage
		}
		return exitFailed
	}
	return exitOK
}

func runAdmin2FAStatus(ctx context.Context, baseConfigPath string, args []string, stdout, stderr io.Writer) int {
	fs := newSubcommandFlagSet("admin 2fa-status", "Show Web Admin 2FA and session timeout security status.", stderr)
	cfgPath := fs.String("config", baseConfigPath, "path to JSON configuration file")
	asJSON := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel admin 2fa-status: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	app, code := loadAdminRescueApp(*cfgPath, nil, stdout, stderr)
	if code != exitOK {
		return code
	}
	if err := app.RunAdmin2FAStatus(ctx, *asJSON); err != nil {
		fmt.Fprintf(stderr, "vextunnel admin 2fa-status: %v\n", err)
		if errors.Is(err, cli.ErrUsage) {
			return exitUsage
		}
		return exitFailed
	}
	return exitOK
}

func loadAdminRescueApp(configPath string, stdin io.Reader, stdout, stderr io.Writer) (*cli.App, int) {
	trimmed := strings.TrimSpace(configPath)
	if trimmed == "" {
		fmt.Fprintln(stderr, "vextunnel admin: --config path must not be empty")
		return nil, exitUsage
	}
	cfg, err := config.Load(trimmed)
	if err != nil {
		if errors.Is(err, config.ErrNoEnabledListeners) {
			if rawCfg, rawErr := config.LoadRaw(trimmed); rawErr == nil {
				cfg = rawCfg
				err = nil
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "vextunnel admin: failed to load configuration: %v\n", err)
			return nil, exitFailed
		}
	}
	return &cli.App{
		Config:     cfg,
		ConfigPath: trimmed,
		Version:    version,
		In:         stdin,
		Out:        stdout,
		Err:        stderr,
	}, exitOK
}

func printAdminUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vextunnel admin [flags] <action> [action-flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Host-local Web Admin security rescue commands (works even when the daemon is stopped).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Actions:")
	fmt.Fprintln(w, "  reset-2fa [--yes] [--config path]   Disable Web Admin 2FA, wipe recovery codes, and revoke sessions")
	fmt.Fprintln(w, "  2fa-status [--json] [--config path] Show Web Admin 2FA status and session timeout")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  -config string")
	fmt.Fprintln(w, "    \tpath to JSON configuration file (default /etc/vextunnel/config.json or VEXTUNNEL_CONFIG)")
}
