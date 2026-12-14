package telemetry

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
)

// ParseKernelRelease extracts the first trimmed line from /proc/sys/kernel/osrelease.
func ParseKernelRelease(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}

// ParseSwapInfo parses SwapTotal and SwapFree (in kB) from /proc/meminfo into bytes.
func ParseSwapInfo(content string) (usedBytes, totalBytes uint64, ok bool) {
	var totalKB, freeKB uint64
	var hasTotal bool

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "SwapTotal":
			totalKB = val
			hasTotal = true
		case "SwapFree":
			freeKB = val
		}
	}
	if !hasTotal {
		return 0, 0, false
	}
	if freeKB > totalKB {
		freeKB = totalKB
	}
	return (totalKB - freeKB) * 1024, totalKB * 1024, true
}

// ParseCPUModel parses /proc/cpuinfo for a readable CPU model name with ARM64 fallback.
func ParseCPUModel(content, arch string, numCPU int) string {
	var (
		modelName string
		boardName string
		hardware  string
		armImpl   string
		armPart   string
	)

	for _, line := range strings.Split(content, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.Join(strings.Fields(line[idx+1:]), " ")
		if val == "" {
			continue
		}
		switch key {
		case "model name":
			if modelName == "" {
				modelName = val
			}
		case "model":
			if boardName == "" {
				boardName = val
			}
		case "hardware":
			if hardware == "" {
				hardware = val
			}
		case "cpu implementer":
			if armImpl == "" {
				armImpl = strings.ToLower(val)
			}
		case "cpu part":
			if armPart == "" {
				armPart = strings.ToLower(val)
			}
		}
	}

	if modelName != "" {
		return modelName
	}
	if armName := lookupARMCPU(armImpl, armPart); armName != "" {
		return armName
	}
	if boardName != "" {
		return boardName
	}
	if hardware != "" {
		return hardware
	}
	return DefaultCPUModel(arch, numCPU)
}

// DefaultCPUModel formats a safe fallback CPU string from architecture and core count.
func DefaultCPUModel(arch string, numCPU int) string {
	a := strings.TrimSpace(arch)
	if a == "" {
		a = runtime.GOARCH
	}
	if numCPU <= 0 {
		numCPU = runtime.NumCPU()
	}
	if numCPU == 1 {
		return fmt.Sprintf("%s (1 core)", a)
	}
	return fmt.Sprintf("%s (%d cores)", a, numCPU)
}

func lookupARMCPU(impl, part string) string {
	switch impl {
	case "0x41": // ARM Ltd.
		switch part {
		case "0xd03":
			return "ARM Cortex-A53"
		case "0xd05":
			return "ARM Cortex-A55"
		case "0xd07":
			return "ARM Cortex-A57"
		case "0xd08":
			return "ARM Cortex-A72"
		case "0xd09":
			return "ARM Cortex-A73"
		case "0xd0a":
			return "ARM Cortex-A75"
		case "0xd0b":
			return "ARM Cortex-A76"
		case "0xd0c":
			return "ARM Neoverse-N1"
		case "0xd0d":
			return "ARM Cortex-A77"
		case "0xd40":
			return "ARM Neoverse-V1"
		case "0xd41":
			return "ARM Cortex-A78"
		case "0xd49":
			return "ARM Neoverse-N2"
		case "0xd4f":
			return "ARM Neoverse-V2"
		}
	case "0xc0": // Ampere Computing
		switch part {
		case "0xac3":
			return "Ampere-1"
		case "0xac4":
			return "Ampere-1A"
		}
	}
	return ""
}

// ReadHostIPs reads the first non-loopback unicast IPv4 and IPv6 addresses from local interfaces.
func ReadHostIPs() (ipv4, ipv6 string) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", ""
	}
	return SelectHostIPs(addrs)
}

// SelectHostIPs selects preferred non-loopback unicast IPv4 and IPv6 addresses from addrs.
// Public routable addresses are preferred over private/ULA addresses when both exist.
func SelectHostIPs(addrs []net.Addr) (ipv4, ipv6 string) {
	var fallbackV4, fallbackV6 string

	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if !v4.IsPrivate() {
				if ipv4 == "" {
					ipv4 = s
				}
			} else if fallbackV4 == "" {
				fallbackV4 = s
			}
			continue
		}
		s := ip.String()
		if !ip.IsPrivate() {
			if ipv6 == "" {
				ipv6 = s
			}
		} else if fallbackV6 == "" {
			fallbackV6 = s
		}
	}
	if ipv4 == "" {
		ipv4 = fallbackV4
	}
	if ipv6 == "" {
		ipv6 = fallbackV6
	}
	return ipv4, ipv6
}
