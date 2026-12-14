package telemetry

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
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

var armCPUModels = map[string]string{
	"0x41:0xd03": "ARM Cortex-A53", "0x41:0xd05": "ARM Cortex-A55",
	"0x41:0xd07": "ARM Cortex-A57", "0x41:0xd08": "ARM Cortex-A72",
	"0x41:0xd09": "ARM Cortex-A73", "0x41:0xd0a": "ARM Cortex-A75",
	"0x41:0xd0b": "ARM Cortex-A76", "0x41:0xd0c": "ARM Neoverse-N1",
	"0x41:0xd0d": "ARM Cortex-A77", "0x41:0xd40": "ARM Neoverse-V1",
	"0x41:0xd41": "ARM Cortex-A78", "0x41:0xd49": "ARM Neoverse-N2",
	"0x41:0xd4f": "ARM Neoverse-V2",
	"0xc0:0xac3": "Ampere-1", "0xc0:0xac4": "Ampere-1A",
}

func lookupARMCPU(impl, part string) string {
	return armCPUModels[impl+":"+part]
}

// ReadHostIPs reads preferred non-loopback unicast IPv4 and IPv6 addresses from local interfaces.
// When netlink interface enumeration is blocked (e.g. systemd RestrictAddressFamilies=AF_INET AF_UNIX),
// it falls back to /proc/net/fib_trie and an unconnected udp4 route probe so NATed cloud VPS hosts
// still report their primary RFC1918 IPv4 address.
func ReadHostIPs() (ipv4, ipv6 string) {
	if v4, v6, ok := readHostIPsFromInterfaces(); ok {
		ipv4, ipv6 = v4, v6
	}
	if ipv4 == "" && ipv6 == "" {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			ipv4, ipv6 = SelectHostIPs(addrs)
		}
	}
	if ipv4 == "" {
		if raw, err := os.ReadFile("/proc/net/fib_trie"); err == nil {
			ipv4, _ = SelectHostIPs(ParseProcFibTrie(string(raw)))
		}
	}
	if ipv4 == "" {
		ipv4 = probePrimaryIPv4()
	}
	return ipv4, ipv6
}

func readHostIPsFromInterfaces() (ipv4, ipv6 string, ok bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", "", false
	}
	var primaryAddrs, virtualAddrs []net.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		if isVirtualInterfaceName(iface.Name) {
			virtualAddrs = append(virtualAddrs, addrs...)
		} else {
			primaryAddrs = append(primaryAddrs, addrs...)
		}
	}
	ipv4, ipv6 = SelectHostIPs(primaryAddrs)
	if ipv4 == "" || ipv6 == "" {
		v4, v6 := SelectHostIPs(virtualAddrs)
		if ipv4 == "" {
			ipv4 = v4
		}
		if ipv6 == "" {
			ipv6 = v6
		}
	}
	return ipv4, ipv6, true
}

func isVirtualInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "lo" {
		return true
	}
	for _, prefix := range []string{
		"docker", "cni", "veth", "tun", "tap", "br-", "virbr",
		"flannel", "calico", "kube", "podman", "wg", "tailscale", "zt",
	} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// ParseProcFibTrie extracts local /32 host IPv4 addresses from Linux /proc/net/fib_trie.
func ParseProcFibTrie(content string) []net.Addr {
	var (
		out    []net.Addr
		seen   = make(map[string]struct{})
		lastIP string
	)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "|-- ") {
			fields := strings.Fields(trimmed[4:])
			if len(fields) > 0 {
				lastIP = fields[0]
			}
			continue
		}
		if lastIP != "" && strings.Contains(trimmed, "/32 host LOCAL") {
			if ip := net.ParseIP(lastIP); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					s := v4.String()
					if _, dup := seen[s]; !dup {
						seen[s] = struct{}{}
						out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
					}
				}
			}
			lastIP = ""
		}
	}
	return out
}

func probePrimaryIPv4() string {
	conn, err := net.DialTimeout("udp4", "1.1.1.1:53", 50*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua == nil || ua.IP == nil {
		return ""
	}
	v4, _ := SelectHostIPs([]net.Addr{&net.IPNet{IP: ua.IP, Mask: net.CIDRMask(32, 32)}})
	return v4
}

func isCGNATv4(v4 net.IP) bool {
	return len(v4) == net.IPv4len && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func isVirtualBridgeV4(v4 net.IP) bool {
	return len(v4) == net.IPv4len && v4[0] == 172 && v4[1] == 17
}

// SelectHostIPs selects preferred non-loopback unicast IPv4 and IPv6 addresses from addrs.
// Public global unicast addresses are preferred; when none exist (e.g. NATed cloud VPS),
// it falls back to primary RFC1918 private unicast before virtual/bridge ranges.
func SelectHostIPs(addrs []net.Addr) (ipv4, ipv6 string) {
	var privateV4, virtualV4, fallbackV6 string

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
			if v4[0] == 0 {
				continue
			}
			s := v4.String()
			switch {
			case !v4.IsPrivate() && !isCGNATv4(v4):
				if ipv4 == "" {
					ipv4 = s
				}
			case v4.IsPrivate() && !isVirtualBridgeV4(v4):
				if privateV4 == "" {
					privateV4 = s
				}
			default:
				if virtualV4 == "" {
					virtualV4 = s
				}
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
		if privateV4 != "" {
			ipv4 = privateV4
		} else {
			ipv4 = virtualV4
		}
	}
	if ipv6 == "" {
		ipv6 = fallbackV6
	}
	return ipv4, ipv6
}
