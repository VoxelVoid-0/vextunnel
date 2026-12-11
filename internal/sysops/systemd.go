package sysops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultBinaryPath is the production FHS binary path.
	DefaultBinaryPath = "/usr/local/bin/vextunnel"
	// DefaultConfigFile is the production FHS config path.
	DefaultConfigFile = "/etc/vextunnel/config.json"
	// DefaultSystemdDir is the standard Linux directory for local systemd unit files.
	DefaultSystemdDir = "/etc/systemd/system"
	// DefaultServiceName is the systemd unit name for the VexTunnel daemon.
	DefaultServiceName = "vextunnel.service"
	// DefaultQdiscServiceName is the systemd oneshot unit for tc qdisc persistence.
	DefaultQdiscServiceName = "vextunnel-qdisc.service"
	// DefaultFirewallServiceName is the systemd oneshot unit for reboot-persistent firewall rules.
	DefaultFirewallServiceName = "vextunnel-firewall.service"
)

// ServiceUnitOptions parameterizes the hardened vextunnel.service template.
type ServiceUnitOptions struct {
	BinaryPath string
	ConfigPath string
	GoMemLimit string
}

// QdiscUnitOptions parameterizes the persistent vextunnel-qdisc.service oneshot unit.
type QdiscUnitOptions struct {
	Interface string
	Qdisc     string
	Bandwidth string
	RTT       string
}

// RenderVexTunnelService renders the hardened systemd unit per docs/SPEC.md section 6.
func RenderVexTunnelService(opts ServiceUnitOptions) string {
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = DefaultBinaryPath
	}
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = DefaultConfigFile
	}
	memLimit := strings.TrimSpace(opts.GoMemLimit)
	if memLimit == "" {
		memLimit = "__AUTO_GOMEMLIMIT__"
	}

	return fmt.Sprintf(`[Unit]
Description=VexTunnel v2 SSH-over-WebSocket Core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vextunnel
Group=vextunnel
ExecStart=%s serve --config %s
RuntimeDirectory=vextunnel
RuntimeDirectoryMode=0750

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

ProtectSystem=strict
ReadWritePaths=/var/lib/vextunnel /run/vextunnel
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_UNIX
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

Environment=GOMEMLIMIT=%s
LimitNOFILE=1000000
LimitNPROC=65535
Restart=always
RestartSec=3s
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
`, binPath, cfgPath, memLimit)
}

// RenderQdiscService renders the persistent tc CAKE/FQ oneshot systemd unit.
func RenderQdiscService(opts QdiscUnitOptions) (string, error) {
	if err := ValidateInterface(opts.Interface); err != nil {
		return "", err
	}
	iface := strings.TrimSpace(opts.Interface)
	qdisc := sanitizeSysctlToken(opts.Qdisc, "fq")

	var execCmd string
	if qdisc == "cake" {
		if err := ValidateBandwidth(opts.Bandwidth); err != nil {
			return "", err
		}
		rtt := strings.TrimSpace(opts.RTT)
		if rtt == "" {
			rtt = "100ms"
		}
		if err := ValidateRTT(rtt); err != nil {
			return "", err
		}
		execCmd = fmt.Sprintf("/sbin/tc qdisc replace dev %s root cake bandwidth %s besteffort triple-isolate rtt %s memlimit 32Mb",
			iface, strings.TrimSpace(opts.Bandwidth), rtt)
	} else {
		execCmd = fmt.Sprintf("/sbin/tc qdisc replace dev %s root %s", iface, qdisc)
	}

	return fmt.Sprintf(`[Unit]
Description=VexTunnel v2 Persistent Network Qdisc (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s

[Install]
WantedBy=multi-user.target
`, qdisc, execCmd), nil
}

// CheckSystemdService queries systemctl is-active for unit.
func CheckSystemdService(ctx context.Context, runner Runner, unit string) (active bool, state string, err error) {
	if runner == nil {
		return false, "unknown", fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	unit = strings.TrimSpace(unit)
	if unit == "" || strings.ContainsAny(unit, " \t\r\n/\\") {
		return false, "invalid", fmt.Errorf("%w: invalid systemd unit %q", ErrInvalidInput, unit)
	}
	out, runErr := runner.Run(ctx, "systemctl", "is-active", unit)
	state = strings.TrimSpace(string(out))
	if state == "" {
		state = "unknown"
	}
	if runErr != nil {
		return false, state, runErr
	}
	return state == "active", state, nil
}

// ServiceAction executes an allowlisted systemctl lifecycle action against vextunnel.service.
func ServiceAction(ctx context.Context, r Runner, action string) error {
	if r == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	switch action {
	case "start", "stop", "restart", "enable", "disable":
	default:
		return fmt.Errorf("%w: unsupported service action %q", ErrInvalidInput, action)
	}
	_, err := r.Run(ctx, "systemctl", action, DefaultServiceName)
	return err
}

// CheckServiceEnabled queries systemctl is-enabled for vextunnel.service.
func CheckServiceEnabled(ctx context.Context, r Runner) string {
	return checkUnitEnabled(ctx, r, DefaultServiceName)
}

func checkUnitEnabled(ctx context.Context, r Runner, unit string) string {
	if r == nil {
		return "unknown"
	}
	out, _ := r.Run(ctx, "systemctl", "is-enabled", unit)
	switch strings.ToLower(strings.TrimSpace(string(out))) {
	case "enabled", "enabled-runtime":
		return "enabled"
	case "disabled":
		return "disabled"
	default:
		return "unknown"
	}
}

// RenderFirewallService renders the persistent vextunnel-firewall.service oneshot unit.
func RenderFirewallService(configPath string) string {
	cfgPath := strings.TrimSpace(configPath)
	if cfgPath == "" || strings.ContainsAny(cfgPath, "\r\n") {
		cfgPath = DefaultConfigFile
	}
	return fmt.Sprintf(`[Unit]
Description=VexTunnel v2 Persistent Firewall Rules
After=network-online.target
Wants=network-online.target
Before=%s

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s cli -config %s sysops firewall-apply

[Install]
WantedBy=multi-user.target
`, DefaultServiceName, DefaultBinaryPath, cfgPath)
}

// InstallQdiscService renders, atomically writes, reloads, and enables vextunnel-qdisc.service.
func InstallQdiscService(ctx context.Context, runner Runner, systemdDir string, opts QdiscUnitOptions) (string, error) {
	if runner == nil {
		return "", fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	unit, err := RenderQdiscService(opts)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(systemdDir)
	if dir == "" {
		dir = DefaultSystemdDir
	}
	unitPath := filepath.Join(dir, DefaultQdiscServiceName)
	if err := writeFileAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return "", err
	}
	if _, err := runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return unitPath, err
	}
	if _, err := runner.Run(ctx, "systemctl", "enable", DefaultQdiscServiceName); err != nil {
		return unitPath, err
	}
	return unitPath, nil
}

// RemoveQdiscService disables and deletes vextunnel-qdisc.service, then reloads systemd.
func RemoveQdiscService(ctx context.Context, runner Runner, systemdDir string) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	dir := strings.TrimSpace(systemdDir)
	if dir == "" {
		dir = DefaultSystemdDir
	}
	unitPath := filepath.Join(dir, DefaultQdiscServiceName)
	_, statErr := os.Stat(unitPath)
	existed := statErr == nil

	_, disErr := runner.Run(ctx, "systemctl", "disable", DefaultQdiscServiceName)
	if disErr != nil && existed {
		return disErr
	}
	if rmErr := os.Remove(unitPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("sysops: remove %q: %w", unitPath, rmErr)
	}
	if _, relErr := runner.Run(ctx, "systemctl", "daemon-reload"); relErr != nil && existed {
		return relErr
	}
	return nil
}

// InstallFirewallService renders, atomically writes, reloads, and enables vextunnel-firewall.service.
func InstallFirewallService(ctx context.Context, runner Runner, systemdDir, configPath string) (string, error) {
	if runner == nil {
		return "", fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	dir := strings.TrimSpace(systemdDir)
	if dir == "" {
		dir = DefaultSystemdDir
	}
	unit := RenderFirewallService(configPath)
	unitPath := filepath.Join(dir, DefaultFirewallServiceName)

	if existing, err := os.ReadFile(unitPath); err == nil && string(existing) == unit {
		if checkUnitEnabled(ctx, runner, DefaultFirewallServiceName) == "enabled" {
			return unitPath, nil
		}
		if _, err := runner.Run(ctx, "systemctl", "enable", DefaultFirewallServiceName); err != nil {
			return unitPath, err
		}
		return unitPath, nil
	}

	if err := writeFileAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return "", err
	}
	if _, err := runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return unitPath, err
	}
	if _, err := runner.Run(ctx, "systemctl", "enable", DefaultFirewallServiceName); err != nil {
		return unitPath, err
	}
	return unitPath, nil
}
