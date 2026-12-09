package sysops

import (
	"context"
	"fmt"
	"strings"
)

const (
	// DefaultBinaryPath is the production FHS binary path.
	DefaultBinaryPath = "/usr/local/bin/vextunnel"
	// DefaultConfigFile is the production FHS config path.
	DefaultConfigFile = "/etc/vextunnel/config.json"
	// DefaultServiceName is the systemd unit name for the VexTunnel daemon.
	DefaultServiceName = "vextunnel.service"
	// DefaultQdiscServiceName is the systemd oneshot unit for tc qdisc persistence.
	DefaultQdiscServiceName = "vextunnel-qdisc.service"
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
ExecReload=/bin/kill -HUP $MAINPID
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
	if r == nil {
		return "unknown"
	}
	out, _ := r.Run(ctx, "systemctl", "is-enabled", DefaultServiceName)
	switch strings.ToLower(strings.TrimSpace(string(out))) {
	case "enabled", "enabled-runtime":
		return "enabled"
	case "disabled":
		return "disabled"
	default:
		return "unknown"
	}
}
