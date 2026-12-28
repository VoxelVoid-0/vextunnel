package sysops

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

var (
	ssUserProcRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=([0-9]+)`)
	cfHTTPSPorts = []int{2053, 2083, 2087, 2096, 8443}
)

// PortConflict describes whether a TCP4 port is bound by another process or by vextunnel itself.
type PortConflict struct {
	Port      int
	InUse     bool
	Process   string
	PID       int
	SelfOwned bool
}

// CheckTCP4PortAvailable probes whether port is free on TCP4 using ss first,
// falling back to a pure-Go TCP4 bind probe (MPTCP disabled) if ss is unavailable or empty.
func CheckTCP4PortAvailable(ctx context.Context, r Runner, port int) PortConflict {
	return CheckTCP4PortAvailableForConfig(ctx, r, port, activeConfigPortsBestEffort())
}

// CheckTCP4PortAvailableForConfig behaves like CheckTCP4PortAvailable using ownPorts
// to recognize vextunnel's own active ports during pure-Go fallback checks.
func CheckTCP4PortAvailableForConfig(ctx context.Context, r Runner, port int, ownPorts []int) PortConflict {
	if port < 1 || port > 65535 {
		return PortConflict{Port: port}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r != nil {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, err := r.Run(probeCtx, "ss", "-H", "-ltnp", "sport", "=", fmt.Sprintf(":%d", port))
		cancel()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			if parsed, matched := parseSSPortConflict(string(out), port, ownPorts); matched {
				return parsed
			}
		}
	}
	return probeTCP4BindFallback(ctx, port, ownPorts)
}

// SuggestFreeCFHTTPSPorts probes Cloudflare HTTPS ports [2053, 2083, 2087, 2096, 8443]
// and returns those not occupied by another process.
func SuggestFreeCFHTTPSPorts(ctx context.Context, r Runner, excludePort int) []int {
	return SuggestFreeCFHTTPSPortsForConfig(ctx, r, excludePort, activeConfigPortsBestEffort())
}

// SuggestFreeCFHTTPSPortsForConfig behaves like SuggestFreeCFHTTPSPorts with explicit ownPorts.
func SuggestFreeCFHTTPSPortsForConfig(ctx context.Context, r Runner, excludePort int, ownPorts []int) []int {
	free := make([]int, 0, len(cfHTTPSPorts))
	for _, p := range cfHTTPSPorts {
		if p != excludePort && !CheckTCP4PortAvailableForConfig(ctx, r, p, ownPorts).InUse {
			free = append(free, p)
		}
	}
	return free
}

// CheckInboundPortAvailable checks whether candidatePort can be assigned to an
// inbound listener without colliding with sibling enabled inbounds, enabled
// loopback control-plane servers (portal/web_admin/admin_api), or live host
// sockets. When editingInboundID is non-empty, only that specific inbound's
// current active port is treated as self-owned.
func CheckInboundPortAvailable(ctx context.Context, r Runner, cfg config.Config, candidatePort int, editingInboundID string) PortConflict {
	if candidatePort < 1 || candidatePort > 65535 {
		return PortConflict{Port: candidatePort}
	}
	editID := strings.ToLower(strings.TrimSpace(editingInboundID))
	resolvedIDs, _ := cfg.ResolveInboundIDs()

	var editingOwnPorts []int
	for i, ln := range cfg.Listeners {
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		port := parseAddrPortInt(ln.Addr)
		if editID != "" && id == editID {
			if ln.Enabled && port > 0 {
				editingOwnPorts = append(editingOwnPorts, port)
			}
			continue
		}
		if ln.Enabled && port == candidatePort {
			return PortConflict{
				Port:    candidatePort,
				InUse:   true,
				Process: fmt.Sprintf("vextunnel inbound %q", id),
			}
		}
	}

	if cfg.Portal.Enabled && parseAddrPortInt(cfg.Portal.ListenAddr) == candidatePort {
		return PortConflict{Port: candidatePort, InUse: true, Process: "vextunnel portal"}
	}
	if cfg.WebAdmin.Enabled && parseAddrPortInt(cfg.WebAdmin.ListenAddr) == candidatePort {
		return PortConflict{Port: candidatePort, InUse: true, Process: "vextunnel web_admin"}
	}
	if cfg.AdminAPI.Enabled && strings.TrimSpace(cfg.AdminAPI.ListenAddr) != "" &&
		parseAddrPortInt(cfg.AdminAPI.ListenAddr) == candidatePort {
		return PortConflict{Port: candidatePort, InUse: true, Process: "vextunnel admin_api"}
	}

	conflict := CheckTCP4PortAvailableForConfig(ctx, r, candidatePort, editingOwnPorts)
	if conflict.SelfOwned && !containsInt(editingOwnPorts, candidatePort) {
		conflict.InUse = true
		conflict.SelfOwned = false
	}
	return conflict
}

// SuggestFreeCFHTTPSPortsForInbound probes Cloudflare HTTPS ports [2053, 2083, 2087, 2096, 8443]
// and returns those available for an inbound listener (excluding excludePort).
func SuggestFreeCFHTTPSPortsForInbound(ctx context.Context, r Runner, cfg config.Config, excludePort int, editingInboundID string) []int {
	free := make([]int, 0, len(cfHTTPSPorts))
	for _, p := range cfHTTPSPorts {
		if p != excludePort && !CheckInboundPortAvailable(ctx, r, cfg, p, editingInboundID).InUse {
			free = append(free, p)
		}
	}
	return free
}

func parseAddrPortInt(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func parseSSPortConflict(output string, port int, ownPorts []int) (PortConflict, bool) {
	portSuffix := fmt.Sprintf(":%d", port)
	var selfRes PortConflict
	sawSelf, sawUnidentified := false, false

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if !strings.HasSuffix(fields[3], portSuffix) || !isIPv4OrDualStackLocalAddr(fields[3]) {
			continue
		}
		if m := ssUserProcRe.FindStringSubmatch(line); m != nil {
			proc := m[1]
			pid, _ := strconv.Atoi(m[2])
			if strings.EqualFold(proc, "vextunnel") {
				sawSelf = true
				selfRes = PortConflict{Port: port, Process: proc, PID: pid, SelfOwned: true}
				continue
			}
			return PortConflict{Port: port, InUse: true, Process: proc, PID: pid}, true
		}
		sawUnidentified = true
	}
	if sawSelf {
		return selfRes, true
	}
	if sawUnidentified {
		if containsInt(ownPorts, port) {
			return PortConflict{Port: port, Process: "vextunnel", SelfOwned: true}, true
		}
		return PortConflict{Port: port, InUse: true, Process: "unknown"}, true
	}
	return PortConflict{Port: port}, false
}

func isIPv4OrDualStackLocalAddr(localAddr string) bool {
	idx := strings.LastIndex(localAddr, ":")
	if idx < 0 {
		return false
	}
	host := localAddr[:idx]
	if host == "*" || host == "0.0.0.0" || host == "[::]" || host == "::" || host == "" {
		return true
	}
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.To4() != nil
}

func probeTCP4BindFallback(ctx context.Context, port int, ownPorts []int) PortConflict {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err == nil {
		_ = ln.Close()
		return PortConflict{Port: port}
	}
	if isAddrInUseErr(err) {
		if containsInt(ownPorts, port) {
			return PortConflict{Port: port, Process: "vextunnel", SelfOwned: true}
		}
		return PortConflict{Port: port, InUse: true, Process: "unknown"}
	}
	return PortConflict{Port: port}
}

func isAddrInUseErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

func activeConfigPortsBestEffort() []int {
	cfg, err := config.Load(DefaultConfigFile)
	if err != nil {
		return nil
	}
	ports, err := ListenerPorts(cfg.Listeners)
	if err != nil {
		return nil
	}
	return ports
}

func containsInt(items []int, target int) bool {
	for _, v := range items {
		if v == target {
			return true
		}
	}
	return false
}

func checkPort80ForCertbot(ctx context.Context, runner Runner) error {
	conflict := CheckTCP4PortAvailable(ctx, runner, 80)
	if !conflict.InUse {
		return nil
	}
	owner := conflict.Process
	if owner == "" {
		owner = "another process"
	}
	if conflict.PID > 0 {
		return fmt.Errorf("sysops: TCP port 80 is already in use by %q (PID %d); stop it temporarily or use Cloudflare Origin Certificate instead of Certbot standalone", owner, conflict.PID)
	}
	return fmt.Errorf("sysops: TCP port 80 is already in use by %s; stop it temporarily or use Cloudflare Origin Certificate instead of Certbot standalone", owner)
}
