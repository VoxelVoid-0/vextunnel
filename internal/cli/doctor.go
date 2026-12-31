package cli

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	_ "modernc.org/sqlite"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

// CheckStatus represents the outcome severity of a doctor check.
type CheckStatus string

const (
	StatusPASS CheckStatus = "PASS"
	StatusWARN CheckStatus = "WARN"
	StatusFAIL CheckStatus = "FAIL"

	certWarnWindow = 14 * 24 * time.Hour
	maxTLSKeyPerm  os.FileMode = 0o640
)

// CheckResult records one diagnostic audit item.
type CheckResult struct {
	Name    string      `json:"name"`
	Status  CheckStatus `json:"status"`
	Summary string      `json:"summary"`
}

// DoctorReport aggregates all self-audit check results.
type DoctorReport struct {
	Checks []CheckResult `json:"checks"`
	Passed int           `json:"passed"`
	Warned int           `json:"warned"`
	Failed int           `json:"failed"`
}

// OK reports true when zero checks failed.
func (r DoctorReport) OK() bool {
	return r.Failed == 0
}

func (r *DoctorReport) add(name string, status CheckStatus, summary string) {
	r.Checks = append(r.Checks, CheckResult{Name: name, Status: status, Summary: summary})
	switch status {
	case StatusPASS:
		r.Passed++
	case StatusWARN:
		r.Warned++
	case StatusFAIL:
		r.Failed++
	}
}

// DoctorOptions configures a RunDoctor audit pass.
type DoctorOptions struct {
	ConfigPath  string
	Runner      sysops.Runner
	Detector    *sysops.Detector
	AdminClient *adminapi.Client
	Now         func() time.Time
}

// RunDoctor executes structured PASS/WARN/FAIL checks across config, SQLite WAL,
// hostkeys, TLS certs, Admin API reachability, portal isolation, and OS tuning.
func RunDoctor(ctx context.Context, opts DoctorOptions) DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	runner := opts.Runner
	if runner == nil {
		runner = sysops.ExecRunner{}
	}
	det := sysops.Detector{Runner: runner}
	if opts.Detector != nil {
		det = *opts.Detector
		if det.Runner == nil {
			det.Runner = runner
		}
	}

	var report DoctorReport
	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		report.add("config", StatusFAIL, err.Error())
		return report
	}
	report.add("config", StatusPASS, fmt.Sprintf("loaded %s (%d listeners)", opts.ConfigPath, len(cfg.Listeners)))

	checkSQLite(ctx, &report, cfg.DBPath, runner)
	checkHostKeyDir(&report, cfg.HostKeyDir)
	checkWSSListeners(&report, cfg.Listeners, now)
	checkTLSHostname(&report, cfg)
	checkInboundBindings(ctx, &report, cfg)
	checkWARPEgress(ctx, &report, cfg, opts.AdminClient)
	checkAdminAPI(ctx, &report, cfg, opts.AdminClient)
	checkPortal(&report, cfg)
	checkVLESSConfig(&report, cfg)
	checkWebAdminConfig(ctx, &report, &cfg)
	checkCloudflaredAccess(ctx, &report, cfg, runner)
	checkHostAndSystemd(ctx, &report, det, runner)

	return report
}

func checkSQLite(ctx context.Context, report *DoctorReport, dbPath string, runner sysops.Runner) {
	if strings.TrimSpace(dbPath) == "" {
		report.add("sqlite_db", StatusWARN, "db_path empty; daemon uses static config users")
		return
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			active, _, _ := sysops.CheckSystemdService(ctx, runner, sysops.DefaultServiceName)
			if !active {
				report.add("sqlite_db", StatusWARN, fmt.Sprintf("%s missing; database will be created on first daemon start", dbPath))
				return
			}
		}
		report.add("sqlite_db", StatusFAIL, fmt.Sprintf("stat %s: %v", dbPath, err))
		return
	}
	slashed := filepath.ToSlash(dbPath)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slashed)
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(3000)", escaped)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		report.add("sqlite_db", StatusFAIL, fmt.Sprintf("open read-only sqlite: %v", err))
		return
	}
	defer db.Close()

	var journalMode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		report.add("sqlite_db", StatusFAIL, fmt.Sprintf("query PRAGMA journal_mode: %v", err))
		return
	}
	if !strings.EqualFold(strings.TrimSpace(journalMode), "wal") {
		report.add("sqlite_db", StatusWARN, fmt.Sprintf("journal_mode=%s (expected wal)", journalMode))
		return
	}
	report.add("sqlite_db", StatusPASS, fmt.Sprintf("readable (%s, journal_mode=wal)", dbPath))
}

func checkHostKeyDir(report *DoctorReport, dir string) {
	info, err := os.Stat(dir)
	if err != nil {
		report.add("hostkey_dir", StatusFAIL, fmt.Sprintf("stat %s: %v", dir, err))
		return
	}
	if !info.IsDir() {
		report.add("hostkey_dir", StatusFAIL, fmt.Sprintf("%s is not a directory", dir))
		return
	}
	ok, perm, skipped, err := sysops.PermissionCheck(dir, 0o700)
	if err != nil {
		report.add("hostkey_dir", StatusFAIL, err.Error())
		return
	}
	if !ok {
		report.add("hostkey_dir", StatusWARN, fmt.Sprintf("permissions %04o exceed recommended 0700 on %s", perm, dir))
		return
	}
	if skipped {
		report.add("hostkey_dir", StatusPASS, fmt.Sprintf("exists (%s; POSIX mode check skipped on non-linux)", dir))
		return
	}
	report.add("hostkey_dir", StatusPASS, fmt.Sprintf("exists (%s, mode=%04o)", dir, perm))
}

func isAllowedTLSKeyPerm(mode os.FileMode) bool {
	perm := mode.Perm()
	return perm&0o027 == 0 && perm&^maxTLSKeyPerm == 0
}

func checkWSSListeners(report *DoctorReport, listeners []config.ListenerConfig, now time.Time) {
	checkWSSListenersWithPerm(report, listeners, now, sysops.PermissionCheck)
}

func checkWSSListenersWithPerm(
	report *DoctorReport,
	listeners []config.ListenerConfig,
	now time.Time,
	permCheck func(path string, maxPerm os.FileMode) (bool, os.FileMode, bool, error),
) {
	tmpCfg := config.Config{Listeners: listeners}
	resolvedIDs, _ := tmpCfg.ResolveInboundIDs()
	checked := 0
	for i, ln := range listeners {
		if !ln.Enabled || ln.Mode != config.ModeWSS {
			continue
		}
		checked++
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		name := "tls_inbound_" + id
		certFile, keyFile, tlsErr := tmpCfg.ResolveListenerTLS(ln)
		if tlsErr != nil {
			report.add(name, StatusFAIL, tlsErr.Error())
			continue
		}
		cert, err := parsePublicLeafCert(certFile)
		if err != nil {
			report.add(name, StatusFAIL, err.Error())
			continue
		}
		if now.Before(cert.NotBefore) {
			report.add(name, StatusFAIL, fmt.Sprintf("certificate %s not valid until %s", certFile, cert.NotBefore.UTC().Format(time.RFC3339)))
			continue
		}
		if now.After(cert.NotAfter) {
			report.add(name, StatusFAIL, fmt.Sprintf("certificate %s expired at %s", certFile, cert.NotAfter.UTC().Format(time.RFC3339)))
			continue
		}
		// Never read private key contents; verify existence and mode only.
		keyOK, keyPerm, keySkipped, keyErr := permCheck(keyFile, maxTLSKeyPerm)
		if keyErr != nil {
			report.add(name, StatusFAIL, fmt.Sprintf("tls_key_file %s: %v", keyFile, keyErr))
			continue
		}
		if !keySkipped && (!keyOK || !isAllowedTLSKeyPerm(keyPerm)) {
			report.add(name, StatusWARN, fmt.Sprintf("tls_key_file %s permissions %04o exceed 0640", keyFile, keyPerm))
			continue
		}
		remaining := cert.NotAfter.Sub(now)
		if remaining < certWarnWindow {
			report.add(name, StatusWARN, fmt.Sprintf("certificate expires in %d day(s) (%s)", int(remaining.Hours()/24), cert.NotAfter.UTC().Format("2006-01-02")))
			continue
		}
		suffix := ""
		if keySkipped {
			suffix = "; key mode check skipped"
		}
		report.add(name, StatusPASS, fmt.Sprintf("valid until %s (%d days left%s)", cert.NotAfter.UTC().Format("2006-01-02"), int(remaining.Hours()/24), suffix))
	}
	if checked == 0 {
		report.add("tls_certs", StatusPASS, "no wss listeners enabled")
	}
}

func parsePublicLeafCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tls_cert_file %s: %w", path, err)
	}
	for len(raw) > 0 {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate %s: %w", path, err)
		}
		return cert, nil
	}
	return nil, fmt.Errorf("no CERTIFICATE PEM block in %s", path)
}

func checkAdminAPI(ctx context.Context, report *DoctorReport, cfg config.Config, injected *adminapi.Client) {
	if !cfg.AdminAPI.Enabled {
		report.add("admin_api", StatusWARN, "admin_api disabled in config")
		return
	}
	cli := injected
	if cli == nil {
		var err error
		cli, err = NewClientFromConfig(cfg)
		if err != nil {
			report.add("admin_api", StatusFAIL, err.Error())
			return
		}
	}
	h, err := cli.HealthStatus(ctx)
	if err != nil {
		report.add("admin_api", StatusFAIL, fmt.Sprintf("unreachable: %v", err))
		return
	}
	report.add("admin_api", StatusPASS, fmt.Sprintf("reachable (version=%s, active_sessions=%d)", h.Version, h.ActiveSessions))
}

func checkHostAndSystemd(ctx context.Context, report *DoctorReport, det sysops.Detector, runner sysops.Runner) {
	info := det.Detect(ctx)
	if info.OS != "linux" {
		report.add("host_os", StatusWARN, fmt.Sprintf("non-linux host (%s/%s); Linux sysctl/systemd checks skipped", info.OS, info.Arch))
		return
	}
	if !info.MPTCPDisabled {
		report.add("mptcp", StatusFAIL, "net.mptcp.enabled != 0; disable MPTCP to prevent SSH-over-WS drops")
	} else {
		report.add("mptcp", StatusPASS, "MPTCP disabled (net.mptcp.enabled=0)")
	}
	if info.CongestionControl == "bbr" {
		report.add("tcp_bbr", StatusPASS, fmt.Sprintf("cc=%s qdisc=%s", info.CongestionControl, info.DefaultQdisc))
	} else {
		report.add("tcp_bbr", StatusWARN, fmt.Sprintf("cc=%q qdisc=%q (recommend bbr + fq/cake via sysops tune)", info.CongestionControl, info.DefaultQdisc))
	}
	if info.NoFileSupported && info.NoFileHard < 65535 {
		report.add("rlimit_nofile", StatusWARN, fmt.Sprintf("hard RLIMIT_NOFILE=%d (< 65535)", info.NoFileHard))
	} else if info.NoFileSupported {
		report.add("rlimit_nofile", StatusPASS, fmt.Sprintf("soft=%d hard=%d", info.NoFileSoft, info.NoFileHard))
	}
	if active, state, err := sysops.CheckSystemdService(ctx, runner, sysops.DefaultServiceName); err != nil || !active {
		report.add("systemd_service", StatusWARN, fmt.Sprintf("%s state=%s", sysops.DefaultServiceName, state))
	} else {
		report.add("systemd_service", StatusPASS, fmt.Sprintf("%s active", sysops.DefaultServiceName))
	}
}

// WriteDoctorReport prints a tabular PASS/WARN/FAIL diagnostic summary.
func WriteDoctorReport(w io.Writer, r DoctorReport) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
	for _, c := range r.Checks {
		fmt.Fprintf(tw, "[%s]\t%s\t%s\n", c.Status, c.Name, c.Summary)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\nSummary: %d passed, %d warned, %d failed\n", r.Passed, r.Warned, r.Failed)
}
