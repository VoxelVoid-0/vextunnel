// Command vextunnel is the single-binary SSH-over-WebSocket VPN core and
// administrative CLI for VexTunnel v2.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/sshserver"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/udpgw"
)

const (
	exitOK             = 0
	exitFailed         = 1
	exitNotImplemented = 1
	exitUsage          = 2

	defaultConfigPath = "/etc/vextunnel/config.json"
)

// version is the build version string, overridable at link time via
// -ldflags="-X main.version=<semver>".
var version = "v2.0.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runWithContext(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithContext(context.Background(), args, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "serve":
		return runServeWithContext(ctx, args[1:], stderr)
	case "cli":
		return runUnimplemented("cli", "Launch the interactive administrative CLI.", "Phase 5", args[1:], stderr)
	case "doctor":
		return runUnimplemented("doctor", "Run security, socket, and environment self-audit checks.", "Phase 5", args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "vextunnel: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := newSubcommandFlagSet("version", "Print the VexTunnel version and exit.", stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel version: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}

	fmt.Fprintf(stdout, "vextunnel %s\n", version)
	return exitOK
}

func runServeWithContext(ctx context.Context, args []string, stderr io.Writer) int {
	fs := newSubcommandFlagSet("serve", "Run the unprivileged VexTunnel VPN daemon.", stderr)
	configPath := fs.String("config", defaultConfigPath, "path to JSON configuration file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel serve: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "vextunnel serve: --config path must not be empty")
		return exitUsage
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		return exitFailed
	}

	var (
		st      *store.Store
		acctMgr *accounting.Manager
		auth    sshserver.Authenticator
	)
	if cfg.DBPath != "" {
		st, err = store.Open(ctx, cfg.DBPath)
		if err != nil {
			logger.Error("failed to open sqlite store", "db_path", cfg.DBPath, "err", err)
			return exitFailed
		}
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if acctMgr != nil {
				if err := acctMgr.Shutdown(shutdownCtx); err != nil {
					logger.Error("failed to flush accounting on shutdown", "err", err)
				}
			}
			if err := st.Close(); err != nil {
				logger.Error("failed to close sqlite store", "err", err)
			}
		}()

		acctMgr = accounting.NewManager(accounting.Options{
			Store:            st,
			FlushInterval:    time.Duration(cfg.AccountingFlushSec) * time.Second,
			MultiLoginPolicy: accounting.PolicyStrictReject,
			Logger:           logger,
		})
		acctMgr.Start(ctx)
		auth = sshserver.NewSQLiteAuthenticator(st, acctMgr)
		logger.Info("sqlite user store enabled", "db_path", cfg.DBPath, "flush_sec", cfg.AccountingFlushSec)
	} else {
		auth = sshserver.NewStaticAuthenticator(cfg.Users)
		logger.Warn("db_path is empty, using static config users fallback")
	}

	rateLimiter := security.NewAuthRateLimiter(
		cfg.AuthMaxFailures,
		time.Duration(cfg.AuthBanSec)*time.Second,
	)
	rtr := router.New(router.Options{
		BlockTorrent: cfg.BlockTorrent,
	})

	var (
		udpgwPort    uint16
		udpgwHandler sshserver.UDPGWHandler
	)
	if cfg.UDPGWEnabled {
		udpgwPort = uint16(cfg.UDPGWPort)
		udpgwHandler = udpgw.New(udpgw.Options{
			MaxConnsPerClient: cfg.UDPGWMaxConnsPerClient,
			IdleTimeout:       time.Duration(cfg.UDPGWIdleTimeoutSec) * time.Second,
			DNSTimeout:        time.Duration(cfg.UDPGWDNSTimeoutSec) * time.Second,
			ValidateTarget:    rtr.ValidateUDPTarget,
			Logger:            logger,
		})
		logger.Info("embedded udpgw enabled", "port", udpgwPort, "max_conns", cfg.UDPGWMaxConnsPerClient)
	}

	sshSrv, err := sshserver.New(sshserver.Options{
		HostKeyDir:      cfg.HostKeyDir,
		Authenticator:   auth,
		AuthRateLimiter: rateLimiter,
		Accounting:      acctMgr,
		Router:          rtr,
		BlockTorrent:    cfg.BlockTorrent,
		UDPGWPort:       udpgwPort,
		UDPGWHandler:    udpgwHandler,
		LegacySSHCompat: cfg.LegacySSHCompat,
		Logger:          logger,
	})
	if err != nil {
		logger.Error("failed to initialize ssh server", "err", err)
		return exitFailed
	}

	ingSrv, err := ingress.NewServer(ingress.Options{
		Listeners:          cfg.Listeners,
		AllowNonWSPayloads: cfg.AllowNonWSPayloads,
		Send100Continue:    cfg.Send100Continue,
		Logger:             logger,
		Handler: func(connCtx context.Context, conn net.Conn, meta ingress.ConnMeta) {
			sshSrv.HandleConn(connCtx, conn, meta.ClientIP)
		},
	})
	if err != nil {
		logger.Error("failed to initialize ingress server", "err", err)
		return exitFailed
	}

	if err := ingSrv.Listen(ctx); err != nil {
		logger.Error("failed to bind ingress listeners", "err", err)
		return exitFailed
	}
	for _, addr := range ingSrv.Addrs() {
		logger.Info("vextunnel ingress listening", "addr", addr.String())
	}

	if err := ingSrv.Serve(ctx); err != nil {
		logger.Error("vextunnel serve exited with error", "err", err)
		return exitFailed
	}
	logger.Info("vextunnel daemon stopped cleanly")
	return exitOK
}

func runUnimplemented(name, summary, targetPhase string, args []string, stderr io.Writer) int {
	fs := newSubcommandFlagSet(name, summary, stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel %s: unexpected argument %q\n", name, fs.Arg(0))
		return exitUsage
	}

	fmt.Fprintf(stderr, "vextunnel %s: not implemented in Phase 0 (scheduled for %s)\n", name, targetPhase)
	return exitNotImplemented
}

func newSubcommandFlagSet(name, summary string, output io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(output)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: vextunnel %s [flags]\n\n%s\n", name, summary)
		hasFlags := false
		fs.VisitAll(func(*flag.Flag) {
			hasFlags = true
		})
		if hasFlags {
			fmt.Fprintln(fs.Output(), "\nFlags:")
			fs.PrintDefaults()
		}
	}
	return fs
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vextunnel <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  serve     Run the unprivileged VexTunnel VPN daemon")
	fmt.Fprintln(w, "  cli       Launch the administrative management CLI")
	fmt.Fprintln(w, "  doctor    Run security, socket, and environment self-audit checks")
	fmt.Fprintln(w, "  version   Print the VexTunnel version and exit")
}
