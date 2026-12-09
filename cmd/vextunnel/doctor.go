package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/cli"
)

func runDoctorWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newSubcommandFlagSet("doctor", "Run security, socket, and environment self-audit checks.", stderr)
	configPath := fs.String("config", defaultConfigPath(), "path to JSON configuration file")
	asJSON := fs.Bool("json", false, "output JSON diagnostic report")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel doctor: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	if strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(stderr, "vextunnel doctor: --config path must not be empty")
		return exitUsage
	}

	report := cli.RunDoctor(ctx, cli.DoctorOptions{
		ConfigPath: *configPath,
	})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "vextunnel doctor: encode json: %v\n", err)
			return exitFailed
		}
	} else {
		cli.WriteDoctorReport(stdout, report)
	}

	if !report.OK() {
		return exitFailed
	}
	return exitOK
}
