package telemetry

import (
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ParseProcStat parses the aggregate "cpu " line from /proc/stat.
func ParseProcStat(content string) (ProcStatSample, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var sample ProcStatSample
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return ProcStatSample{}, false
			}
			sample.Total += v
			if i == 4 || i == 5 { // idle + iowait
				sample.Idle += v
			}
		}
		return sample, sample.Total > 0
	}
	return ProcStatSample{}, false
}

// ComputeCPUPercent computes non-idle CPU percentage between two /proc/stat samples.
func ComputeCPUPercent(prev, cur ProcStatSample) (float64, bool) {
	if cur.Total <= prev.Total {
		return 0, false
	}
	totalDelta := cur.Total - prev.Total
	var idleDelta uint64
	if cur.Idle > prev.Idle {
		idleDelta = cur.Idle - prev.Idle
	}
	if idleDelta > totalDelta {
		idleDelta = totalDelta
	}
	pct := (float64(totalDelta-idleDelta) / float64(totalDelta)) * 100.0
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	return pct, true
}

// ParseNetDev parses /proc/net/dev and sums RX/TX bytes across non-loopback interfaces.
func ParseNetDev(content string) (NetDevSample, bool) {
	lines := strings.Split(content, "\n")
	if len(lines) < 3 {
		return NetDevSample{}, false
	}
	var out NetDevSample
	var found bool
	for _, line := range lines[2:] {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out.RxBytes += rx
		out.TxBytes += tx
		found = true
	}
	return out, found
}

// ComputeNetBPS computes RX/TX bytes per second between two NetDevSample readings.
func ComputeNetBPS(prev, cur NetDevSample, elapsed time.Duration) (rxBPS, txBPS int64, ok bool) {
	secs := elapsed.Seconds()
	if secs <= 0 {
		return 0, 0, false
	}
	var rxDelta, txDelta uint64
	if cur.RxBytes >= prev.RxBytes {
		rxDelta = cur.RxBytes - prev.RxBytes
	}
	if cur.TxBytes >= prev.TxBytes {
		txDelta = cur.TxBytes - prev.TxBytes
	}
	return int64(float64(rxDelta) / secs), int64(float64(txDelta) / secs), true
}

// ParseMemInfo parses /proc/meminfo into used percentage, used MiB, and total MiB.
func ParseMemInfo(content string) (usedPct, usedMiB, totalMiB float64, ok bool) {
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

// ParseProcUptime parses /proc/uptime into integer seconds and compact display text.
func ParseProcUptime(content string) (seconds int64, compact string, ok bool) {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0, "", false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 {
		return 0, "", false
	}
	seconds = int64(secs)
	return seconds, FormatCompactUptime(seconds), true
}

// FormatCompactUptime formats seconds into compact uptime text (e.g. "8d 14h").
func FormatCompactUptime(sec int64) string {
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

// ParseOSPrettyName extracts and shortens PRETTY_NAME from /etc/os-release.
func ParseOSPrettyName(content string) string {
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
