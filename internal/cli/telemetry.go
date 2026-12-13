package cli

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

type hostTelemetry struct {
	Host           string
	OS             string
	Arch           string
	RAMUsedPct     float64
	RAMUsedMiB     float64
	RAMTotalMiB    float64
	RAMAvailable   bool
	DiskUsedPct    float64
	DiskUsedGiB    float64
	DiskTotalGiB   float64
	DiskAvailable  bool
	Uptime         string
	DaemonState    string
	Autostart      string
	AccessMode     string
	UsersTotal     int
	OnlineSessions int
	APIAvailable   bool
}

func (a *App) collectTelemetry(ctx context.Context, showSystemd bool) hostTelemetry {
	if ctx == nil {
		ctx = context.Background()
	}

	tSnap := telemetry.NewCollector().Collect()
	snap := hostTelemetry{
		Host:          strings.TrimSpace(a.Config.Portal.PublicHost),
		OS:            tSnap.OS,
		Arch:          tSnap.Arch,
		RAMUsedPct:    tSnap.RAMUsedPct,
		RAMUsedMiB:    tSnap.RAMUsedMiB,
		RAMTotalMiB:   tSnap.RAMTotalMiB,
		RAMAvailable:  tSnap.RAMAvailable,
		DiskUsedPct:   tSnap.DiskUsedPct,
		DiskUsedGiB:   tSnap.DiskUsedGiB,
		DiskTotalGiB:  tSnap.DiskTotalGiB,
		DiskAvailable: tSnap.DiskAvailable,
		Uptime:        tSnap.Uptime,
		AccessMode:    detectAccessMode(a.Config),
	}
	if snap.Host == "" {
		snap.Host = tSnap.Hostname
	}

	if showSystemd {
		sysCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		_, state, _ := sysops.CheckSystemdService(sysCtx, a.runner(), sysops.DefaultServiceName)
		autostart := sysops.CheckServiceEnabled(sysCtx, a.runner())
		cancel()
		snap.DaemonState = strings.TrimSpace(state)
		snap.Autostart = strings.TrimSpace(autostart)
	}

	apiCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	if client, err := a.requireClient(); err == nil {
		if h, err := client.HealthStatus(apiCtx); err == nil && h != nil {
			snap.APIAvailable = true
			snap.OnlineSessions = h.ActiveSessions
			snap.UsersTotal = h.DB.TotalUsers
			if snap.DaemonState == "" || snap.DaemonState == "unknown" || snap.DaemonState == "offline" {
				snap.DaemonState = "active"
			}
		}
	}

	if snap.DaemonState == "" || snap.DaemonState == "unknown" {
		snap.DaemonState = "offline"
	}
	return snap
}

func termWidth(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok || !isTerminalFile(f) {
		return 80
	}
	if cols := platformTermWidth(f); cols > 0 {
		return cols
	}
	if cols := envColumnsWidth(); cols > 0 {
		return cols
	}
	return 80
}

func envColumnsWidth() int {
	raw := strings.TrimSpace(os.Getenv("COLUMNS"))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func parseOSPrettyName(content string) string {
	return telemetry.ParseOSPrettyName(content)
}

func parseMemInfo(content string) (usedPct, usedMiB, totalMiB float64, ok bool) {
	return telemetry.ParseMemInfo(content)
}

func parseProcUptime(content string) string {
	_, compact, ok := telemetry.ParseProcUptime(content)
	if !ok {
		return ""
	}
	return compact
}
