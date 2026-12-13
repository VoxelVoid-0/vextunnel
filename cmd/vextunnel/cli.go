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

func runCLIWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newSubcommandFlagSet("cli", "Launch the interactive administrative CLI or run a scriptable command.", stderr)
	configPath := fs.String("config", defaultConfigPath(), "path to JSON configuration file")
	socketOverride := fs.String("socket", "", "override Admin API Unix socket path")
	addrOverride := fs.String("addr", "", "override Admin API TCP4 host:port")
	tokenOverride := fs.String("token", "", "override Admin API bearer token")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(stderr, "vextunnel cli: --config path must not be empty")
		return exitUsage
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		if len(fs.Args()) == 0 && errors.Is(err, config.ErrNoEnabledListeners) {
			if rawCfg, rawErr := config.LoadRaw(*configPath); rawErr == nil {
				fmt.Fprintln(stderr, "[RECOVERY MODE] Config has 0 enabled VPN listeners — launching TUI so you can repair it via Option 15 (Domain, SSL & Access Setup).")
				cfg = rawCfg
				err = nil
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "vextunnel cli: failed to load configuration: %v\n", err)
			return exitFailed
		}
	}
	if strings.TrimSpace(*socketOverride) != "" {
		cfg.AdminAPI.SocketPath = strings.TrimSpace(*socketOverride)
		cfg.AdminAPI.ListenAddr = ""
	}
	if strings.TrimSpace(*addrOverride) != "" {
		cfg.AdminAPI.ListenAddr = strings.TrimSpace(*addrOverride)
	}
	if strings.TrimSpace(*tokenOverride) != "" {
		cfg.AdminAPI.AuthToken = strings.TrimSpace(*tokenOverride)
	}

	app := &cli.App{
		Config:     cfg,
		ConfigPath: *configPath,
		Version:    version,
		In:         stdin,
		Out:        stdout,
		Err:        stderr,
	}
	if err := app.RunCommand(ctx, fs.Args()); err != nil {
		fmt.Fprintf(stderr, "vextunnel cli: %v\n", err)
		if errors.Is(err, cli.ErrUsage) {
			return exitUsage
		}
		return exitFailed
	}
	return exitOK
}
