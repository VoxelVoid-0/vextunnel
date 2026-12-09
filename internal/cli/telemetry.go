package cli

import (
	"context"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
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
	UsersTotal     int
	OnlineSessions int
	APIAvailable   bool
}

func (a *App) collectTelemetry(ctx context.Context, showSystemd bool) hostTelemetry {
	if ctx == nil {
		ctx = context.Background()
	}

	snap := hostTelemetry{
		Host: strings.TrimSpace(a.Config.Portal.PublicHost),
		Arch: runtime.GOARCH,
	}
	if snap.Host == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			snap.Host = strings.TrimSpace(h)
		} else {
			snap.Host = "localhost"
		}
	}

	collectHostPlatform(&snap)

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
			if users, err := client.ListUsers(apiCtx); err == nil {
				snap.UsersTotal = len(users)
			}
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
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "PRETTY_NAME=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "PRETTY_NAME="))
		val = strings.Trim(val, `"'`)
		if shortened := shortenOSName(val); shortened != "" {
			return shortened
		}
	}
	return ""
}

func shortenOSName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "("); idx > 0 {
		if end := strings.Index(s[idx:], ")"); end >= 0 {
			s = strings.TrimSpace(s[:idx] + " " + s[idx+end+1:])
		}
	}
	s = strings.ReplaceAll(s, " GNU/Linux", "")
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "LTS"))
	parts := strings.Fields(s)
	if len(parts) > 0 {
		last := parts[len(parts)-1]
		segs := strings.Split(last, ".")
		if len(segs) == 3 && isDigits(segs[0]) && isDigits(segs[1]) && isDigits(segs[2]) {
			parts[len(parts)-1] = segs[0] + "." + segs[1]
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func parseMemInfo(content string) (usedPct, usedMiB, totalMiB float64, ok bool) {
	var totalKB, availKB, freeKB, buffersKB, cachedKB int64
	var hasTotal, hasAvail bool

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			totalKB = val
			hasTotal = true
		case "MemAvailable":
			availKB = val
			hasAvail = true
		case "MemFree":
			freeKB = val
		case "Buffers":
			buffersKB = val
		case "Cached":
			cachedKB = val
		}
	}

	if !hasTotal || totalKB <= 0 {
		return 0, 0, 0, false
	}
	if !hasAvail {
		availKB = freeKB + buffersKB + cachedKB
	}
	usedKB := totalKB - availKB
	if usedKB < 0 {
		usedKB = 0
	}
	if usedKB > totalKB {
		usedKB = totalKB
	}

	totalMiB = float64(totalKB) / 1024.0
	usedMiB = float64(usedKB) / 1024.0
	usedPct = (float64(usedKB) / float64(totalKB)) * 100.0
	return usedPct, usedMiB, totalMiB, true
}

func parseProcUptime(content string) string {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return ""
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 {
		return ""
	}
	return formatCompactUptime(int64(secs))
}

func formatCompactUptime(sec int64) string {
	if sec < 60 {
		return "<1m"
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return strconv.FormatInt(days, 10) + "d " + strconv.FormatInt(hours, 10) + "h"
	}
	if hours > 0 {
		return strconv.FormatInt(hours, 10) + "h " + strconv.FormatInt(mins, 10) + "m"
	}
	return strconv.FormatInt(mins, 10) + "m"
}
