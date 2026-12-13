//go:build linux

package telemetry

import (
	"os"
	"runtime"
	"syscall"
)

func readPlatformSample() platformSample {
	out := platformSample{
		osName: runtime.GOOS,
		arch:   runtime.GOARCH,
	}

	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if data, err := os.ReadFile(path); err == nil {
			if name := ParseOSPrettyName(string(data)); name != "" {
				out.osName = name
				break
			}
		}
	}

	if data, err := os.ReadFile("/proc/stat"); err == nil {
		if cpu, ok := ParseProcStat(string(data)); ok {
			out.cpu = cpu
			out.hasCPU = true
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		if pct, usedMiB, totalMiB, ok := ParseMemInfo(string(data)); ok {
			out.ramUsedPct = pct
			out.ramUsedMiB = usedMiB
			out.ramTotalMiB = totalMiB
			out.hasRAM = true
		}
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Bsize > 0 && st.Blocks > 0 {
		const gib = 1024.0 * 1024.0 * 1024.0
		bsize := uint64(st.Bsize)
		totalBytes := st.Blocks * bsize
		freeBytes := st.Bfree * bsize
		if freeBytes > totalBytes {
			freeBytes = totalBytes
		}
		usedBytes := totalBytes - freeBytes
		out.diskTotalGiB = float64(totalBytes) / gib
		out.diskUsedGiB = float64(usedBytes) / gib
		if totalBytes > 0 {
			out.diskUsedPct = (float64(usedBytes) / float64(totalBytes)) * 100.0
			out.hasDisk = true
		}
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if secs, compact, ok := ParseProcUptime(string(data)); ok {
			out.uptimeSec = secs
			out.uptime = compact
		}
	}

	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		if netSample, ok := ParseNetDev(string(data)); ok {
			out.net = netSample
			out.hasNet = true
		}
	}

	return out
}
