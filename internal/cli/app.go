package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

// ErrUsage signals invalid CLI arguments or flags (maps to exit code 2).
var ErrUsage = errors.New("cli: invalid usage")

// App coordinates interactive menu sessions and scriptable admin commands.
type App struct {
	Config                 config.Config
	ConfigPath             string
	CertDir                string
	Fail2banDir            string
	SystemdDir             string
	Version                string
	Client                 *adminapi.Client
	Runner                 sysops.Runner
	Detector               sysops.Detector
	UpdateOpts             *sysops.UpdateOptions
	LetsEncryptOpts        *sysops.LetsEncryptOptions
	CloudflaredInstallOpts *sysops.CloudflaredInstallOptions
	In                     io.Reader
	Out                    io.Writer
	Err                    io.Writer
	Now                    func() time.Time
}

// NewClientFromConfig constructs an adminapi.Client using AdminAPI config fields.
func NewClientFromConfig(cfg config.Config) (*adminapi.Client, error) {
	opts := adminapi.ClientOptions{
		AuthToken: cfg.AdminAPI.AuthToken,
	}
	if addr := strings.TrimSpace(cfg.AdminAPI.ListenAddr); addr != "" {
		opts.BaseURL = "http://" + addr
	} else {
		opts.SocketPath = strings.TrimSpace(cfg.AdminAPI.SocketPath)
	}
	return adminapi.NewClient(opts)
}

// RunCommand executes either the interactive menu (when args is empty) or a
// scriptable administrative subcommand.
func (a *App) RunCommand(ctx context.Context, args []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		return a.RunMenu(ctx)
	}

	switch args[0] {
	case "-h", "--help", "help":
		a.printCLIUsage(a.out())
		return nil
	case "health":
		return a.cmdHealth(ctx, args[1:])
	case "logs":
		return a.cmdLogs(ctx, args[1:])
	case "sessions":
		return a.cmdSessions(ctx, args[1:])
	case "users":
		return a.cmdUsers(ctx, args[1:])
	case "inbounds":
		return a.cmdInbounds(ctx, args[1:])
	case "usage":
		return a.cmdUsage(ctx, args[1:])
	case "audit":
		return a.cmdAudit(ctx, args[1:])
	case "backup":
		return a.cmdBackup(ctx, args[1:])
	case "update":
		return a.cmdSysopsUpdate(ctx, args[1:])
	case "sysops":
		return a.runSysopsCommand(ctx, args[1:])
	case "webadmin":
		return a.cmdWebAdmin(ctx, args[1:])
	default:
		return fmt.Errorf("%w: unknown cli command %q", ErrUsage, args[0])
	}
}

func (a *App) cmdHealth(ctx context.Context, args []string) error {
	fs := a.newFlagSet("health")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	h, err := client.HealthStatus(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), h)
	}
	writeSectionHeader(a.out(), "Server Health")
	WriteHealth(a.out(), h)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdLogs(ctx context.Context, args []string) error {
	fs := a.newFlagSet("logs")
	limit := fs.Int("limit", adminapi.DefaultLogListLimit, "max entries (1-200)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	if *limit < 1 || *limit > adminapi.MaxLogListLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrUsage, adminapi.MaxLogListLimit)
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	logs, err := client.ListLogs(ctx, *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), logs)
	}
	writeSectionHeader(a.out(), "Recent Daemon Logs")
	WriteLogsTable(a.out(), logs)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdSessions(ctx context.Context, args []string) error {
	fs := a.newFlagSet("sessions")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	sessions, err := client.ListSessions(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), sessions)
	}
	writeSectionHeader(a.out(), "Active Sessions")
	WriteSessionsTable(a.out(), sessions, a.now())
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdUsage(ctx context.Context, args []string) error {
	fs := a.newFlagSet("usage")
	username := fs.String("username", "", "filter by username")
	days := fs.Int("days", 30, "number of days (1-365)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	items, err := client.ListDailyUsage(ctx, *username, *days)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), items)
	}
	writeSectionHeader(a.out(), "Daily Usage")
	WriteDailyUsageTable(a.out(), items)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdAudit(ctx context.Context, args []string) error {
	fs := a.newFlagSet("audit")
	username := fs.String("username", "", "filter by username")
	limit := fs.Int("limit", 50, "max entries (1-500)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	logs, err := client.ListAuditLogs(ctx, *username, *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), logs)
	}
	writeSectionHeader(a.out(), "Audit Logs")
	WriteAuditTable(a.out(), logs)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdBackup(ctx context.Context, args []string) error {
	fs := a.newFlagSet("backup")
	filename := fs.String("filename", "", "optional backup filename (must end with .db)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	file, err := client.Backup(ctx, *filename)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), map[string]string{"status": "ok", "file": file})
	}
	writeSectionHeader(a.out(), "SQLite Hot Backup")
	fmt.Fprintf(a.out(), "Backup created: %s\n\n", file)
	return nil
}

func (a *App) requireClient() (*adminapi.Client, error) {
	if a.Client != nil {
		return a.Client, nil
	}
	c, err := NewClientFromConfig(a.Config)
	if err != nil {
		return nil, fmt.Errorf("connect admin api: %w", err)
	}
	a.Client = c
	return c, nil
}

func (a *App) runner() sysops.Runner {
	if a.Runner != nil {
		return a.Runner
	}
	return sysops.ExecRunner{}
}

func (a *App) detector() sysops.Detector {
	d := a.Detector
	if d.Runner == nil {
		d.Runner = a.runner()
	}
	return d
}

func (a *App) certDir() string {
	if strings.TrimSpace(a.CertDir) != "" {
		return strings.TrimSpace(a.CertDir)
	}
	return sysops.DefaultCertDir
}

func (a *App) systemdDir() string {
	if strings.TrimSpace(a.SystemdDir) != "" {
		return strings.TrimSpace(a.SystemdDir)
	}
	return sysops.DefaultSystemdDir
}

func (a *App) in() io.Reader {
	if a.In != nil {
		return a.In
	}
	return os.Stdin
}

func (a *App) out() io.Writer {
	if a.Out != nil {
		return a.Out
	}
	return os.Stdout
}

func (a *App) errOut() io.Writer {
	if a.Err != nil {
		return a.Err
	}
	return os.Stderr
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now().UTC()
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.errOut())
	return fs
}

func parseFlagsNoArgs(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", ErrUsage, fs.Arg(0))
	}
	return nil
}

func (a *App) printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, "VexTunnel Admin CLI Commands:")
	fmt.Fprintln(w, "  (no args)                 Launch interactive management menu")
	fmt.Fprintln(w, "  health [-json]            Show server health and DB totals")
	fmt.Fprintln(w, "  logs [-limit 50] [-json]  Show recent daemon logs")
	fmt.Fprintln(w, "  sessions [-json]          List active VPN sessions")
	fmt.Fprintln(w, "  users <action>            Manage users (list|create|get|update|lock|unlock|reset-quota|kick|delete)")
	fmt.Fprintln(w, "  inbounds <action>         Manage named multi-port inbounds (list|add|update|enable|disable|remove)")
	fmt.Fprintln(w, "  usage [-username u]       Show daily traffic usage")
	fmt.Fprintln(w, "  audit [-username u]       Show recent audit logs")
	fmt.Fprintln(w, "  backup [-filename f.db]   Trigger online SQLite VACUUM INTO backup")
	fmt.Fprintln(w, "  update [-version v] [-force] Self-update VexTunnel release binary")
	fmt.Fprintln(w, "  sysops <action>           Host network tuning, firewall, fail2ban, and unit helpers")
	fmt.Fprintln(w, "  webadmin <action>         Configure embedded Web Admin Panel (setup|status|reset-password|reset-2fa|2fa-status|disable)")
}
