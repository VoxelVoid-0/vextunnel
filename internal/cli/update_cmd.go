package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) cmdSysopsUpdate(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops update")
	targetVersion := fs.String("version", "latest", "release version tag (latest or vX.Y.Z)")
	force := fs.Bool("force", false, "force reinstall even if already on target version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}

	ver := strings.TrimSpace(*targetVersion)
	if ver == "" {
		ver = "latest"
	}
	if !strings.EqualFold(ver, "latest") {
		if err := sysops.ValidateReleaseTag(ver); err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
	}
	return a.runSelfUpdate(ctx, ver, *force)
}

func (a *App) cmdSysopsRollback(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops rollback")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}
	return a.runRollback(ctx)
}

func (a *App) menuSelfUpdate(ctx context.Context, sc *bufio.Scanner) error {
	writeSectionHeader(a.out(), "Update VexTunnel")
	if strings.TrimSpace(a.Version) != "" {
		fmt.Fprintf(a.out(), "Current version: %s\n", a.Version)
	}
	ver, ok := a.promptLine(sc, "Target version (latest or vX.Y.Z) [latest]: ")
	if !ok {
		return nil
	}
	if ver == "" {
		ver = "latest"
	}
	if !strings.EqualFold(ver, "latest") {
		if err := sysops.ValidateReleaseTag(ver); err != nil {
			return err
		}
	}
	return a.runSelfUpdate(ctx, ver, false)
}

func (a *App) menuRollback(ctx context.Context, sc *bufio.Scanner) error {
	writeSectionHeader(a.out(), "Rollback to Previous Version")
	confirm, ok := a.promptLine(sc, "Confirm rollback to previous binary and restart service? [y/N]: ")
	if !ok || !strings.EqualFold(confirm, "y") {
		fmt.Fprintln(a.out(), "Rollback cancelled.")
		fmt.Fprintln(a.out())
		return nil
	}
	return a.runRollback(ctx)
}

func (a *App) buildUpdateOptions(targetVersion string, force bool) sysops.UpdateOptions {
	var opts sysops.UpdateOptions
	if a.UpdateOpts != nil {
		opts = *a.UpdateOpts
	}
	if strings.TrimSpace(targetVersion) != "" {
		opts.TargetVersion = strings.TrimSpace(targetVersion)
	}
	if strings.TrimSpace(opts.CurrentVersion) == "" {
		opts.CurrentVersion = strings.TrimSpace(a.Version)
	}
	if force {
		opts.Force = true
	}
	return opts
}

func (a *App) tryPreUpdateBackup(ctx context.Context) {
	backupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	client, err := a.requireClient()
	if err != nil {
		fmt.Fprintf(a.out(), "Note: skipping pre-update SQLite backup (admin client unavailable: %v)\n", err)
		return
	}
	file, err := client.Backup(backupCtx, "")
	if err != nil {
		fmt.Fprintf(a.out(), "Note: pre-update SQLite hot backup skipped (%v)\n", err)
		return
	}
	fmt.Fprintf(a.out(), "Pre-update SQLite backup created: %s\n", file)
}

func (a *App) runSelfUpdate(ctx context.Context, targetVersion string, force bool) error {
	out := a.out()
	opts := a.buildUpdateOptions(targetVersion, force)
	if !opts.Force && !strings.EqualFold(targetVersion, "latest") && sameCLIVersionTag(opts.CurrentVersion, targetVersion) {
		res, err := sysops.ApplyUpdate(ctx, a.runner(), opts)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "VexTunnel is already up to date (%s).\n\n", res.TargetVersion)
		return nil
	}

	a.tryPreUpdateBackup(ctx)
	fmt.Fprintf(out, "Downloading and verifying VexTunnel (%s)...\n", targetVersion)

	res, err := sysops.ApplyUpdate(ctx, a.runner(), opts)
	if err != nil {
		if res.RolledBack {
			fmt.Fprintf(out, "Update to %s failed health check; automatic rollback restored %s.\n\n",
				res.TargetVersion, res.BinaryPath)
		}
		return err
	}
	if res.AlreadyUpToDate {
		fmt.Fprintf(out, "VexTunnel is already up to date (%s).\n\n", res.TargetVersion)
		return nil
	}

	fmt.Fprintf(out, "Updated VexTunnel to %s (sha256=%s)\n", res.TargetVersion, res.SHA256)
	if res.BackupCreated {
		fmt.Fprintf(out, "Previous binary backed up to: %s\n", res.BackupPath)
	}
	if res.ServiceActive {
		fmt.Fprintf(out, "Service %s restarted and verified active.\n", sysops.DefaultServiceName)
	}
	fmt.Fprintln(out)
	return nil
}

func (a *App) runRollback(ctx context.Context) error {
	opts := a.buildUpdateOptions("", false)
	if err := sysops.RollbackBinary(ctx, a.runner(), opts); err != nil {
		return err
	}
	binPath := opts.BinaryPath
	if binPath == "" {
		binPath = sysops.DefaultBinaryPath
	}
	fmt.Fprintf(a.out(), "Rolled back %s from backup and restarted %s.\n\n", binPath, sysops.DefaultServiceName)
	return nil
}

func sameCLIVersionTag(a, b string) bool {
	na := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(a), "v"), "V")
	nb := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(b), "v"), "V")
	return na != "" && nb != "" && na == nb
}
