//go:build linux

package cli

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func collectHostPlatform(snap *hostTelemetry) {
	snap.OS = runtime.GOOS
	snap.Arch = runtime.GOARCH

	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if data, err := os.ReadFile(path); err == nil {
			if name := parseOSPrettyName(string(data)); name != "" {
				snap.OS = name
				break
			}
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		if pct, usedMiB, totalMiB, ok := parseMemInfo(string(data)); ok {
			snap.RAMUsedPct = pct
			snap.RAMUsedMiB = usedMiB
			snap.RAMTotalMiB = totalMiB
			snap.RAMAvailable = true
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
		snap.DiskTotalGiB = float64(totalBytes) / gib
		snap.DiskUsedGiB = float64(usedBytes) / gib
		if totalBytes > 0 {
			snap.DiskUsedPct = (float64(usedBytes) / float64(totalBytes)) * 100.0
			snap.DiskAvailable = true
		}
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		snap.Uptime = parseProcUptime(string(data))
	}
}

func platformTermWidth(f *os.File) int {
	if f == nil {
		return 0
	}
	var ws winsize
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno != 0 || ws.Col == 0 {
		return 0
	}
	return int(ws.Col)
}
