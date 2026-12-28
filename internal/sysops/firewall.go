package sysops

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

const (
	// FirewallUFW manages ports via ufw.
	FirewallUFW = "ufw"
	// FirewallIPTables manages ports via dedicated VEXTUNNEL_IN / VEXTUNNEL_OUT chains.
	FirewallIPTables = "iptables"
	// FirewallNone indicates no supported firewall tool was detected.
	FirewallNone = "none"

	chainInput  = "VEXTUNNEL_IN"
	chainOutput = "VEXTUNNEL_OUT"
)

// DetectFirewall probes whether ufw is active, otherwise falls back to iptables.
func DetectFirewall(ctx context.Context, runner Runner) string {
	if runner == nil {
		return FirewallNone
	}
	if out, err := runner.Run(ctx, "ufw", "status"); err == nil {
		if strings.Contains(strings.ToLower(string(out)), "status: active") {
			return FirewallUFW
		}
	}
	if _, err := runner.Run(ctx, "iptables", "--version"); err == nil {
		return FirewallIPTables
	}
	return FirewallNone
}

// ListenerPorts extracts sorted unique TCP port numbers from enabled listeners.
func ListenerPorts(listeners []config.ListenerConfig) ([]int, error) {
	seen := make(map[int]struct{})
	for _, ln := range listeners {
		if !ln.Enabled {
			continue
		}
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil {
			return nil, fmt.Errorf("%w: listener addr %q: %v", ErrInvalidInput, ln.Addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid listener port %q", ErrInvalidInput, portStr)
		}
		seen[port] = struct{}{}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// ApplyFirewall applies listener allow rules and metadata SSRF defense-in-depth
// using ufw or dedicated VEXTUNNEL_IN/VEXTUNNEL_OUT iptables chains.
// It never calls netfilter-persistent save.
func ApplyFirewall(ctx context.Context, runner Runner, backend string, tcpPorts []int) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	ports, err := normalizePorts(tcpPorts)
	if err != nil {
		return err
	}

	switch backend {
	case FirewallUFW:
		for _, p := range ports {
			if _, err := runner.Run(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", p)); err != nil {
				return err
			}
		}
		if CheckCommandAvailable(ctx, runner, "iptables") {
			if err := applyMetadataOutputChain(ctx, runner); err != nil {
				return err
			}
		}
		return nil
	case FirewallIPTables:
		return applyIPTables(ctx, runner, ports)
	default:
		return fmt.Errorf("%w: unsupported firewall backend %q", ErrInvalidInput, backend)
	}
}

// PruneUFWPorts deletes explicitly requested stale TCP port allow rules on
// ufw-active hosts. It is a strict no-op on iptables-only or firewall-less hosts,
// never touches SSH port 22, and ignores out-of-range ports.
func PruneUFWPorts(ctx context.Context, runner Runner, ports []int) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if DetectFirewall(ctx, runner) != FirewallUFW {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	toDelete := make([]int, 0, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 || p == 22 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		toDelete = append(toDelete, p)
	}
	sort.Ints(toDelete)
	for _, p := range toDelete {
		if _, err := runner.Run(ctx, "ufw", "delete", "allow", fmt.Sprintf("%d/tcp", p)); err != nil {
			return err
		}
	}
	return nil
}

func applyIPTables(ctx context.Context, runner Runner, ports []int) error {
	if err := ensureChain(ctx, runner, chainInput); err != nil {
		return err
	}
	if err := ensureJump(ctx, runner, "INPUT", chainInput); err != nil {
		return err
	}
	if _, err := runner.Run(ctx, "iptables", "-F", chainInput); err != nil {
		return err
	}
	if _, err := runner.Run(ctx, "iptables", "-A", chainInput,
		"-p", "icmp", "--icmp-type", "fragmentation-needed", "-j", "ACCEPT",
	); err != nil {
		return err
	}

	for _, p := range ports {
		portStr := strconv.Itoa(p)
		if _, err := runner.Run(ctx, "iptables", "-A", chainInput,
			"-p", "tcp", "--dport", portStr, "-j", "ACCEPT",
		); err != nil {
			return err
		}
	}

	return applyMetadataOutputChain(ctx, runner)
}

func applyMetadataOutputChain(ctx context.Context, runner Runner) error {
	if err := ensureChain(ctx, runner, chainOutput); err != nil {
		return err
	}
	if err := ensureJump(ctx, runner, "OUTPUT", chainOutput); err != nil {
		return err
	}
	// Defense-in-depth cloud metadata SSRF block for the unprivileged daemon user.
	return ensureRule(ctx, runner, chainOutput,
		"-m", "owner", "--uid-owner", "vextunnel", "-d", "169.254.0.0/16", "-j", "DROP",
	)
}

func ensureChain(ctx context.Context, runner Runner, chain string) error {
	if _, err := runner.Run(ctx, "iptables", "-L", chain, "-n"); err == nil {
		return nil
	}
	_, err := runner.Run(ctx, "iptables", "-N", chain)
	return err
}

func ensureJump(ctx context.Context, runner Runner, parent, target string) error {
	if _, err := runner.Run(ctx, "iptables", "-C", parent, "-j", target); err == nil {
		return nil
	}
	_, err := runner.Run(ctx, "iptables", "-I", parent, "1", "-j", target)
	return err
}

func ensureRule(ctx context.Context, runner Runner, chain string, spec ...string) error {
	checkArgs := append([]string{"-C", chain}, spec...)
	if _, err := runner.Run(ctx, "iptables", checkArgs...); err == nil {
		return nil
	}
	appendArgs := append([]string{"-A", chain}, spec...)
	_, err := runner.Run(ctx, "iptables", appendArgs...)
	return err
}

func normalizePorts(ports []int) ([]int, error) {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: port %d out of range", ErrInvalidInput, p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}
