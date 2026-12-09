package sysops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	minGoMemLimitBytes uint64 = 512 << 20
	maxGoMemLimitBytes uint64 = 8 << 30
)

// HostInfo captures detected Linux host hardware, kernel, and networking state.
type HostInfo struct {
	OS                string   `json:"os"`
	Arch              string   `json:"arch"`
	VCPUs             int      `json:"vcpus"`
	TotalRAMBytes     uint64   `json:"total_ram_bytes"`
	KernelVersion     string   `json:"kernel_version"`
	DefaultIface      string   `json:"default_iface"`
	DefaultMTU        int      `json:"default_mtu"`
	HasCAKE           bool     `json:"has_cake"`
	CongestionControl string   `json:"congestion_control"`
	DefaultQdisc      string   `json:"default_qdisc"`
	MPTCPDisabled     bool     `json:"mptcp_disabled"`
	AvailableCCs      []string `json:"available_ccs"`
	FirewallBackend   string   `json:"firewall_backend"`
	Fail2banAvailable bool     `json:"fail2ban_available"`
	NoFileSoft        uint64   `json:"nofile_soft"`
	NoFileHard        uint64   `json:"nofile_hard"`
	NoFileSupported   bool     `json:"nofile_supported"`
	IsRoot            bool     `json:"is_root"`
}

// Detector inspects the local host with injectable procfs/sysfs roots and Runner.
type Detector struct {
	Runner   Runner
	ProcRoot string
	SysRoot  string
	OS       string
	Arch     string
	NumCPU   int
	RLimitFn func() (uint64, uint64, bool, error)
	IsRootFn func() bool
}

// Detect gathers host capabilities and current kernel tuning parameters.
func (d Detector) Detect(ctx context.Context) HostInfo {
	procRoot := d.ProcRoot
	if strings.TrimSpace(procRoot) == "" {
		procRoot = "/proc"
	}
	sysRoot := d.SysRoot
	if strings.TrimSpace(sysRoot) == "" {
		sysRoot = "/sys"
	}
	osName := d.OS
	if osName == "" {
		osName = runtime.GOOS
	}
	archName := d.Arch
	if archName == "" {
		archName = runtime.GOARCH
	}
	vcpus := d.NumCPU
	if vcpus <= 0 {
		vcpus = runtime.NumCPU()
	}
	rlimitFn := d.RLimitFn
	if rlimitFn == nil {
		rlimitFn = RLimitNoFile
	}
	isRootFn := d.IsRootFn
	if isRootFn == nil {
		isRootFn = IsRoot
	}

	info := HostInfo{
		OS:            osName,
		Arch:          archName,
		VCPUs:         vcpus,
		MPTCPDisabled: true,
		IsRoot:        isRootFn(),
	}

	if soft, hard, supported, err := rlimitFn(); err == nil {
		info.NoFileSoft = soft
		info.NoFileHard = hard
		info.NoFileSupported = supported
	}

	info.TotalRAMBytes = parseMeminfoTotal(filepath.Join(procRoot, "meminfo"))
	info.KernelVersion = readTrimmed(filepath.Join(procRoot, "sys", "kernel", "osrelease"))
	info.CongestionControl = readTrimmed(filepath.Join(procRoot, "sys", "net", "ipv4", "tcp_congestion_control"))
	info.DefaultQdisc = readTrimmed(filepath.Join(procRoot, "sys", "net", "core", "default_qdisc"))
	if avail := readTrimmed(filepath.Join(procRoot, "sys", "net", "ipv4", "tcp_available_congestion_control")); avail != "" {
		info.AvailableCCs = strings.Fields(avail)
	}
	if mptcpVal := readTrimmed(filepath.Join(procRoot, "sys", "net", "mptcp", "enabled")); mptcpVal != "" {
		info.MPTCPDisabled = mptcpVal == "0"
	}

	if d.Runner != nil && osName == "linux" {
		if out, err := d.Runner.Run(ctx, "ip", "-4", "route", "show", "default"); err == nil {
			info.DefaultIface = parseDefaultIface(string(out))
		}
		if info.DefaultIface != "" {
			if mtuStr := readTrimmed(filepath.Join(sysRoot, "class", "net", info.DefaultIface, "mtu")); mtuStr != "" {
				if mtu, err := strconv.Atoi(mtuStr); err == nil && mtu > 0 {
					info.DefaultMTU = mtu
				}
			}
		}
		if _, err := d.Runner.Run(ctx, "modprobe", "-n", "sch_cake"); err == nil {
			info.HasCAKE = true
		}
		info.FirewallBackend = DetectFirewall(ctx, d.Runner)
		if _, err := d.Runner.Run(ctx, "fail2ban-client", "--version"); err == nil {
			info.Fail2banAvailable = true
		}
	}

	return info
}

// RecommendGOMEMLIMIT computes ~70% of host RAM clamped to [512MiB, 8GiB].
func RecommendGOMEMLIMIT(totalRAMBytes uint64) string {
	if totalRAMBytes == 0 {
		return "512MiB"
	}
	limit := (totalRAMBytes / 10) * 7
	if limit < minGoMemLimitBytes {
		limit = minGoMemLimitBytes
	}
	if limit > maxGoMemLimitBytes {
		limit = maxGoMemLimitBytes
	}
	mib := limit >> 20
	if mib >= 1024 && mib%1024 == 0 {
		return fmt.Sprintf("%dGiB", mib/1024)
	}
	return fmt.Sprintf("%dMiB", mib)
}

func parseMeminfoTotal(path string) uint64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

func parseDefaultIface(routeOut string) string {
	for _, line := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				iface := fields[i+1]
				if ValidateInterface(iface) == nil {
					return iface
				}
				return ""
			}
		}
	}
	return ""
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
