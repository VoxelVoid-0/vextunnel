package cli

import (
	"bufio"
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) runSysopsCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: sysops requires an action (status|tune|rollback-fq|firewall-apply|fail2ban-install|render-service|restore-db|update|rollback)", ErrUsage)
	}
	switch args[0] {
	case "status":
		return a.cmdSysopsStatus(ctx, args[1:])
	case "tune":
		return a.cmdSysopsTune(ctx, args[1:])
	case "rollback-fq":
		return a.cmdSysopsRollbackFQ(ctx, args[1:])
	case "firewall-apply":
		return a.cmdSysopsFirewallApply(ctx, args[1:])
	case "fail2ban-install":
		return a.cmdSysopsFail2banInstall(ctx, args[1:])
	case "render-service":
		return a.cmdSysopsRenderService(ctx, args[1:])
	case "restore-db":
		return a.cmdSysopsRestoreDB(ctx, args[1:])
	case "update":
		return a.cmdSysopsUpdate(ctx, args[1:])
	case "rollback":
		return a.cmdSysopsRollback(ctx, args[1:])
	default:
		return fmt.Errorf("%w: unknown sysops action %q", ErrUsage, args[0])
	}
}

func (a *App) shouldPersistSystemdUnit(systemdDir string) bool {
	if runtime.GOOS == "linux" {
		return true
	}
	trimmed := strings.TrimSpace(systemdDir)
	return trimmed != "" && filepath.Clean(trimmed) != filepath.Clean(sysops.DefaultSystemdDir)
}

func (a *App) cmdSysopsStatus(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops status")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	info := a.detector().Detect(ctx)
	if *asJSON {
		return writeJSONIndented(a.out(), info)
	}
	writeHostInfo(a.out(), info)
	return nil
}

func (a *App) cmdSysopsTune(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops tune")
	portMbps := fs.Int("port-mbps", 0, "explicitly declared link speed in Mbps (0 = unshaped bbr+fq)")
	iface := fs.String("iface", "", "egress interface (auto-detected if empty)")
	rtt := fs.String("rtt", "", "CAKE RTT target (e.g. 50ms or 100ms)")
	sysctlDir := fs.String("sysctl-dir", sysops.DefaultSysctlDir, "sysctl drop-in directory")
	systemdDir := fs.String("systemd-dir", a.systemdDir(), "systemd unit directory")
	apply := fs.Bool("apply", false, "apply sysctl and qdisc changes (dry-run recommendation by default)")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}

	info := a.detector().Detect(ctx)
	rec := sysops.RecommendProfile(info, *portMbps)
	targetIface := strings.TrimSpace(*iface)
	if targetIface == "" {
		targetIface = info.DefaultIface
	}
	targetRTT := strings.TrimSpace(*rtt)
	if targetRTT == "" {
		targetRTT = rec.SuggestedRTT
	}

	out := a.out()
	fmt.Fprintf(out, "Recommended Profile: %s (%s)\n", rec.Profile, rec.Reason)
	if rec.BandwidthCeiling != "" {
		fmt.Fprintf(out, "CAKE Bandwidth Ceiling: %s (rtt=%s)\n", rec.BandwidthCeiling, targetRTT)
	}
	if conflicts, err := sysops.DetectConflictingSysctlFiles(*sysctlDir); err == nil && len(conflicts) > 0 {
		fmt.Fprintf(out, "WARNING: Existing sysctl drop-ins found: %s\n", strings.Join(conflicts, ", "))
	}
	if !*apply {
		fmt.Fprintln(out, "Dry-run only. Pass -apply after reviewing to write sysctl/tc changes.")
		return nil
	}
	confPath, _, err := sysops.ApplySysctl(ctx, a.runner(), *sysctlDir, rec.CongestionControl, rec.Qdisc, info.TotalRAMBytes)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Applied sysctl drop-in: %s\n", confPath)
	if rec.Qdisc == "cake" && targetIface != "" {
		if err := sysops.ApplyCAKE(ctx, a.runner(), targetIface, rec.BandwidthCeiling, targetRTT); err != nil {
			return err
		}
		fmt.Fprintf(out, "Applied CAKE qdisc on %s (%s)\n", targetIface, rec.BandwidthCeiling)
		if a.shouldPersistSystemdUnit(*systemdDir) {
			unitPath, err := sysops.InstallQdiscService(ctx, a.runner(), *systemdDir, sysops.QdiscUnitOptions{
				Interface: targetIface,
				Qdisc:     "cake",
				Bandwidth: rec.BandwidthCeiling,
				RTT:       targetRTT,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Enabled persistent CAKE unit: %s\n", unitPath)
		}
	}
	return nil
}

func (a *App) cmdSysopsRollbackFQ(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops rollback-fq")
	iface := fs.String("iface", "", "egress interface (auto-detected if empty)")
	systemdDir := fs.String("systemd-dir", a.systemdDir(), "systemd unit directory")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	targetIface := strings.TrimSpace(*iface)
	if targetIface == "" {
		targetIface = a.detector().Detect(ctx).DefaultIface
	}
	if targetIface == "" {
		return fmt.Errorf("could not detect default egress interface; pass -iface")
	}
	if err := sysops.RollbackToFQ(ctx, a.runner(), targetIface); err != nil {
		return err
	}
	if err := sysops.RemoveQdiscService(ctx, a.runner(), *systemdDir); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Rolled back qdisc on %s to fq\n", targetIface)
	return nil
}

func (a *App) cmdSysopsFirewallApply(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops firewall-apply")
	backend := fs.String("backend", "", "firewall backend (ufw|iptables, auto-detected if empty)")
	apply := fs.Bool("apply", true, "apply firewall rules and persist systemd unit")
	dryRun := fs.Bool("dry-run", false, "preview firewall rules without applying")
	skipUnit := fs.Bool("skip-unit", false, "skip installing vextunnel-firewall.service")
	systemdDir := fs.String("systemd-dir", a.systemdDir(), "systemd unit directory")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	ports, err := sysops.ListenerPorts(a.Config.Listeners)
	if err != nil {
		return err
	}
	chosen := strings.TrimSpace(*backend)
	if chosen == "" {
		chosen = sysops.DetectFirewall(ctx, a.runner())
	}
	if !*apply || *dryRun {
		fmt.Fprintf(a.out(), "Dry-run only: would apply %s firewall rules for ports %v\n", chosen, ports)
		return nil
	}
	if err := sysops.ApplyFirewall(ctx, a.runner(), chosen, ports); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Applied %s firewall rules for ports %v\n", chosen, ports)
	if !*skipUnit && a.shouldPersistSystemdUnit(*systemdDir) {
		unitPath, err := sysops.InstallFirewallService(ctx, a.runner(), *systemdDir, a.ConfigPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.out(), "Enabled persistent firewall unit: %s\n", unitPath)
	}
	return nil
}

func (a *App) cmdSysopsFail2banInstall(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops fail2ban-install")
	etcDir := fs.String("dir", sysops.DefaultFail2banDir, "fail2ban config root")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	ports, err := sysops.ListenerPorts(a.Config.Listeners)
	if err != nil {
		return err
	}
	filterPath, jailPath, err := sysops.InstallFail2ban(ctx, a.runner(), *etcDir, ports, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Installed fail2ban filter=%s jail=%s\n", filterPath, jailPath)
	return nil
}

func (a *App) cmdSysopsRenderService(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops render-service")
	binPath := fs.String("bin", sysops.DefaultBinaryPath, "vextunnel binary path")
	cfgPath := fs.String("config-path", a.ConfigPath, "config file path for ExecStart")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	info := a.detector().Detect(ctx)
	unit := sysops.RenderVexTunnelService(sysops.ServiceUnitOptions{
		BinaryPath: *binPath,
		ConfigPath: *cfgPath,
		GoMemLimit: sysops.RecommendGOMEMLIMIT(info.TotalRAMBytes),
	})
	fmt.Fprint(a.out(), unit)
	return nil
}

func (a *App) cmdSysopsRestoreDB(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sysops restore-db")
	backupFile := fs.String("file", "", "path to SQLite .db backup file")
	targetDB := fs.String("db", strings.TrimSpace(a.Config.DBPath), "target SQLite database path")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	src := strings.TrimSpace(*backupFile)
	if src == "" {
		return fmt.Errorf("%w: -file <backup.db> is required", ErrUsage)
	}
	dst := strings.TrimSpace(*targetDB)
	if dst == "" {
		return fmt.Errorf("%w: target db_path is empty in configuration (or pass -db)", ErrUsage)
	}
	if err := sysops.RestoreSQLiteBackup(ctx, a.runner(), src, dst); err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "Restored SQLite database from %s to %s\n", src, dst)
	return nil
}

func (a *App) syncFail2banBestEffort(ctx context.Context) {
	var err error
	if dir := strings.TrimSpace(a.Fail2banDir); dir != "" {
		err = sysops.SyncFail2banIfInstalledInDir(ctx, a.runner(), dir, a.Config)
	} else {
		err = sysops.SyncFail2banIfInstalled(ctx, a.runner(), a.Config)
	}
	if err != nil {
		st := styleFor(a.out())
		fmt.Fprintf(a.out(), "  %s Failed to auto-sync Fail2ban listener ports: %v\n", st.amber("[WARN]"), err)
	}
}

func (a *App) menuSysops(ctx context.Context, sc *bufio.Scanner) error {
	info := a.detector().Detect(ctx)
	writeHostInfo(a.out(), info)
	fmt.Fprintln(a.out())
	fmt.Fprintln(a.out(), "SysOps Actions: 1=Recommend/Apply Tuning  2=Rollback FQ  3=Apply Firewall  4=Install Fail2ban  0=Back")
	choice, ok := a.promptLine(sc, "Select sysops action [0-4]: ")
	if !ok || choice == "0" {
		return nil
	}
	switch choice {
	case "1":
		mbpsStr, ok := a.promptLine(sc, "Declared port speed Mbps [0 = unshaped bbr+fq]: ")
		if !ok {
			return nil
		}
		mbps := 0
		if mbpsStr != "" {
			v, err := strconv.Atoi(mbpsStr)
			if err != nil || v < 0 {
				return fmt.Errorf("invalid port speed %q", mbpsStr)
			}
			mbps = v
		}
		rec := sysops.RecommendProfile(info, mbps)
		fmt.Fprintf(a.out(), "Profile: %s (%s)\n", rec.Profile, rec.Reason)
		confirm, ok := a.promptLine(sc, "Apply sysctl/qdisc changes now? [y/N]: ")
		if !ok || !strings.EqualFold(confirm, "y") {
			fmt.Fprintln(a.out(), "Tuning cancelled.")
			return nil
		}
		args := []string{"-port-mbps", strconv.Itoa(mbps), "-apply"}
		return a.cmdSysopsTune(ctx, args)
	case "2":
		return a.cmdSysopsRollbackFQ(ctx, nil)
	case "3":
		return a.cmdSysopsFirewallApply(ctx, nil)
	case "4":
		if !sysops.CheckCommandAvailable(ctx, a.runner(), "fail2ban-client") {
			confirm, ok := a.promptLine(sc, "fail2ban is not installed. Install official fail2ban package now? [y/N]: ")
			if !ok || !isYes(confirm) {
				fmt.Fprintln(a.out(), "Cancelled.")
				return nil
			}
			fmt.Fprintln(a.out(), "Installing fail2ban...")
			if err := sysops.InstallSystemPackage(ctx, a.runner(), "fail2ban"); err != nil {
				return err
			}
		}
		var args []string
		if dir := strings.TrimSpace(a.Fail2banDir); dir != "" {
			args = []string{"-dir", dir}
		}
		return a.cmdSysopsFail2banInstall(ctx, args)
	default:
		return fmt.Errorf("invalid sysops choice %q", choice)
	}
}

func writeHostInfo(w interface{ Write([]byte) (int, error) }, info sysops.HostInfo) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "OS / Arch:\t%s/%s\n", info.OS, info.Arch)
	fmt.Fprintf(tw, "vCPUs / RAM:\t%d vCPU / %s (recommended GOMEMLIMIT=%s)\n",
		info.VCPUs, FormatBytes(int64(info.TotalRAMBytes)), sysops.RecommendGOMEMLIMIT(info.TotalRAMBytes))
	fmt.Fprintf(tw, "Kernel:\t%s\n", fallbackDash(info.KernelVersion))
	fmt.Fprintf(tw, "Default Interface / MTU:\t%s (mtu=%d)\n", fallbackDash(info.DefaultIface), info.DefaultMTU)
	fmt.Fprintf(tw, "TCP CC / Qdisc / CAKE:\t%s / %s / available=%v\n",
		fallbackDash(info.CongestionControl), fallbackDash(info.DefaultQdisc), info.HasCAKE)
	fmt.Fprintf(tw, "MPTCP Disabled:\t%v\n", info.MPTCPDisabled)
	fmt.Fprintf(tw, "Firewall / Fail2ban:\t%s / available=%v\n", fallbackDash(info.FirewallBackend), info.Fail2banAvailable)
	if info.NoFileSupported {
		fmt.Fprintf(tw, "RLIMIT_NOFILE:\tsoft=%d hard=%d\n", info.NoFileSoft, info.NoFileHard)
	}
	_ = tw.Flush()
}
