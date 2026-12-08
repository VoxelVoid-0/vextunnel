// Command vextunnel is the single-binary SSH-over-WebSocket VPN core and
// administrative CLI for VexTunnel v2.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const (
	exitOK             = 0
	exitNotImplemented = 1
	exitUsage          = 2

	defaultConfigPath = "/etc/vextunnel/config.json"
)

// version is the build version string, overridable at link time via
// -ldflags="-X main.version=<semver>".
var version = "v2.0.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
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
		return runServe(args[1:], stderr)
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

func runServe(args []string, stderr io.Writer) int {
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

	fmt.Fprintln(stderr, "vextunnel serve: not implemented in Phase 0 (scheduled for Phase 1+)")
	return exitNotImplemented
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
