// Command vextunnel is the single-binary SSH-over-WebSocket VPN core and
// administrative CLI for VexTunnel v2.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitInterrupted = 130

	fallbackConfigPath = "/etc/vextunnel/config.json"
)

// defaultConfigPath returns VEXTUNNEL_CONFIG when set, otherwise /etc/vextunnel/config.json.
func defaultConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("VEXTUNNEL_CONFIG")); v != "" {
		return v
	}
	return fallbackConfigPath
}

// version is the build version string, overridable at link time via
// -ldflags="-X main.version=<semver>".
var version = "v2.0.0-dev"

func main() {
	args := os.Args[1:]
	if shouldTrapGracefulShutdown(args) {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(runWithIO(ctx, args, os.Stdin, os.Stdout, os.Stderr))
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_, _ = fmt.Fprintln(os.Stderr)
		os.Exit(exitInterrupted)
	}()
	defer signal.Stop(sigCh)

	os.Exit(runWithIO(context.Background(), args, os.Stdin, os.Stdout, os.Stderr))
}

func shouldTrapGracefulShutdown(args []string) bool {
	return len(args) > 0 && args[0] == "serve"
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(context.Background(), args, os.Stdin, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithIO(ctx, args, os.Stdin, stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runCLIWithContext(ctx, nil, stdin, stdout, stderr)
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
		return runCLIWithContext(ctx, args[1:], stdin, stdout, stderr)
	case "warp", "inbounds", "users":
		return runCLIWithContext(ctx, args, stdin, stdout, stderr)
	case "admin":
		return runAdminWithContext(ctx, args[1:], stdin, stdout, stderr)
	case "doctor":
		return runDoctorWithContext(ctx, args[1:], stdout, stderr)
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
	fmt.Fprintln(w, "  users     Manage VPN users, quotas, speed caps, and egress modes")
	fmt.Fprintln(w, "  warp      Manage Cloudflare WARP userspace egress")
	fmt.Fprintln(w, "  inbounds  Manage named multi-port VPN inbounds")
	fmt.Fprintln(w, "  admin     Host-local Web Admin security rescue (reset-2fa, 2fa-status)")
	fmt.Fprintln(w, "  doctor    Run security, socket, and environment self-audit checks")
	fmt.Fprintln(w, "  version   Print the VexTunnel version and exit")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run with no subcommand (or via \"vex\") to open the interactive Admin CLI.")
	fmt.Fprintln(w, "Default config path: /etc/vextunnel/config.json (override with -config or VEXTUNNEL_CONFIG).")
}
