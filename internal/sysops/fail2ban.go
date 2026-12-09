package sysops

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// DefaultFail2banDir is the standard fail2ban configuration root.
	DefaultFail2banDir = "/etc/fail2ban"

	banActionNFTables = "nftables-multiport"
	banActionIPTables = "iptables-multiport"
)

// RenderFail2banFilter returns /etc/fail2ban/filter.d/vextunnel.conf matching
// VexTunnel's structured journald SSH auth failure log contract.
func RenderFail2banFilter() string {
	return `[Definition]
failregex = ^.*event=ssh_auth_failed\s+.*\bip=<HOST>\b.*$
            ^.*event=ssh_auth_failed\s+ip=<HOST>\b.*$
ignoreregex =
`
}

// RenderFail2banJail returns /etc/fail2ban/jail.d/vextunnel.conf configured for
// systemd journald matching and Cloudflare IPv4 edge allowlisting.
func RenderFail2banJail(ports []int, banAction string, extraIgnoreIPs []string) string {
	if banAction != banActionIPTables {
		banAction = banActionNFTables
	}
	portList := make([]string, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			portList = append(portList, strconv.Itoa(p))
		}
	}
	if len(portList) == 0 {
		portList = []string{"80", "443"}
	}

	ignoreList := make([]string, 0, 1+len(security.DefaultCloudflareIPv4CIDRs())+len(extraIgnoreIPs))
	ignoreList = append(ignoreList, "127.0.0.1/8")
	ignoreList = append(ignoreList, security.DefaultCloudflareIPv4CIDRs()...)
	validExtras, _ := validateIgnoreEntries(extraIgnoreIPs)
	ignoreList = append(ignoreList, validExtras...)

	return fmt.Sprintf(`[vextunnel]
enabled = true
filter = vextunnel
backend = systemd
journalmatch = _SYSTEMD_UNIT=vextunnel.service
port = %s
banaction = %s
maxretry = 5
findtime = 10m
bantime = 6h
ignoreip = %s
`, strings.Join(portList, ","), banAction, strings.Join(ignoreList, " "))
}

// InstallFail2ban writes the VexTunnel filter and jail drop-ins and reloads fail2ban.
func InstallFail2ban(ctx context.Context, runner Runner, etcDir string, ports []int, extraIgnoreIPs []string) (filterPath, jailPath string, err error) {
	if runner == nil {
		return "", "", fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if strings.TrimSpace(etcDir) == "" {
		etcDir = DefaultFail2banDir
	}
	normPorts, err := normalizePorts(ports)
	if err != nil {
		return "", "", err
	}
	validExtras, err := validateIgnoreEntries(extraIgnoreIPs)
	if err != nil {
		return "", "", err
	}
	if _, err := runner.Run(ctx, "fail2ban-client", "--version"); err != nil && isCommandNotFound(err) {
		return "", "", fmt.Errorf("sysops: fail2ban-client not found in $PATH; install fail2ban first (Debian/Ubuntu: apt install fail2ban; RHEL/Fedora: dnf install fail2ban): %w", err)
	}

	banAction := banActionIPTables
	if _, nftErr := runner.Run(ctx, "nft", "--version"); nftErr == nil {
		banAction = banActionNFTables
	}

	filterPath = filepath.Join(etcDir, "filter.d", "vextunnel.conf")
	jailPath = filepath.Join(etcDir, "jail.d", "vextunnel.conf")

	if err := writeFileAtomic(filterPath, []byte(RenderFail2banFilter()), 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(jailPath, []byte(RenderFail2banJail(normPorts, banAction, validExtras)), 0o644); err != nil {
		return filterPath, "", err
	}
	if _, err := runner.Run(ctx, "fail2ban-client", "reload"); err != nil {
		if isCommandNotFound(err) {
			return filterPath, jailPath, fmt.Errorf("sysops: fail2ban-client not found in $PATH; install fail2ban first (Debian/Ubuntu: apt install fail2ban; RHEL/Fedora: dnf install fail2ban): %w", err)
		}
		return filterPath, jailPath, err
	}
	return filterPath, jailPath, nil
}

func validateIgnoreEntries(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			if addr.Zone() != "" {
				return nil, fmt.Errorf("%w: invalid fail2ban ignoreip %q (zone IDs not supported)", ErrInvalidInput, entry)
			}
			out = append(out, addr.String())
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			out = append(out, prefix.String())
			continue
		}
		return nil, fmt.Errorf("%w: invalid fail2ban ignoreip %q (must be an IP address or CIDR prefix)", ErrInvalidInput, entry)
	}
	return out, nil
}
