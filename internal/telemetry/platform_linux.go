//go:build linux

package telemetry

import (
	"os"
	"runtime"
	"sync"
	"syscall"
)

var (
	linuxStaticOnce   sync.Once
	linuxCachedOS     string
	linuxCachedKernel string
	linuxCachedCPU    string
)

func loadLinuxStaticHostMeta() (osName, kernel, cpuModel string) {
	linuxStaticOnce.Do(func() {
		linuxCachedOS = runtime.GOOS
		for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
			if data, err := os.ReadFile(path); err == nil {
				if name := ParseOSPrettyName(string(data)); name != "" {
					linuxCachedOS = name
					break
				}
			}
		}

		linuxCachedKernel = runtime.GOOS
		if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			if rel := ParseKernelRelease(string(data)); rel != "" {
				linuxCachedKernel = rel
			}
		}

		linuxCachedCPU = DefaultCPUModel(runtime.GOARCH, runtime.NumCPU())
		if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			linuxCachedCPU = ParseCPUModel(string(data), runtime.GOARCH, runtime.NumCPU())
		}
	})
	return linuxCachedOS, linuxCachedKernel, linuxCachedCPU
}

func readPlatformSample() platformSample {
	osName, kernel, cpuModel := loadLinuxStaticHostMeta()
	ipv4, ipv6 := ReadHostIPs()

	out := platformSample{
		osName:   osName,
		arch:     runtime.GOARCH,
		kernel:   kernel,
		cpuModel: cpuModel,
		hostIPv4: ipv4,
		hostIPv6: ipv6,
	}

	if data, err := os.ReadFile("/proc/stat"); err == nil {
		if cpu, ok := ParseProcStat(string(data)); ok {
			out.cpu = cpu
			out.hasCPU = true
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		rawMem := string(data)
		if pct, usedMiB, totalMiB, ok := ParseMemInfo(rawMem); ok {
			out.ramUsedPct = pct
			out.ramUsedMiB = usedMiB
			out.ramTotalMiB = totalMiB
			out.hasRAM = true
		}
		if swapUsed, swapTotal, ok := ParseSwapInfo(rawMem); ok {
			out.swapUsedBytes = swapUsed
			out.swapTotalBytes = swapTotal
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
