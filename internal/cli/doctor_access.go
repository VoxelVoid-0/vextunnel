package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func checkPortal(report *DoctorReport, cfg config.Config) {
	if !cfg.Portal.Enabled {
		report.add("portal", StatusPASS, "subscription portal disabled")
		return
	}
	ingressState := "ingress=off"
	if cfg.Portal.ExposeViaIngress {
		ingressState = "ingress=/sub/"
	}
	detail := fmt.Sprintf("loopback-only Zero Trust binding (%s, %s", cfg.Portal.ListenAddr, ingressState)
	if base := strings.TrimSpace(cfg.Portal.PublicBaseURL); base != "" {
		detail += fmt.Sprintf(", public_base_url=%s", base)
	}
	detail += ")"
	report.add("portal", StatusPASS, detail)
}

func checkTLSHostname(report *DoctorReport, cfg config.Config) {
	wssList := enabledWSSListeners(cfg)
	if len(wssList) == 0 {
		return
	}
	publicHost := strings.TrimSpace(cfg.Portal.PublicHost)
	if publicHost == "" || sysops.ValidateDomain(publicHost) != nil {
		return
	}

	for _, ln := range wssList {
		matched, err := sysops.CertMatchesHostname(ln.TLSCertFile, publicHost)
		if err != nil {
			report.add("tls_hostname", StatusWARN, fmt.Sprintf("could not verify %s against %s: %v", publicHost, ln.TLSCertFile, err))
			return
		}
		if !matched {
			report.add("tls_hostname", StatusWARN, fmt.Sprintf("certificate %s SAN does not cover public_host %s", ln.TLSCertFile, publicHost))
			return
		}
	}
	report.add("tls_hostname", StatusPASS, fmt.Sprintf("WSS certificate SAN covers %s", publicHost))
}

func checkCloudflaredAccess(ctx context.Context, report *DoctorReport, cfg config.Config, runner sysops.Runner) {
	if cfg.Portal.ExposeViaIngress || strings.TrimSpace(cfg.Portal.PublicBaseURL) == "" {
		return
	}
	if sysops.IsCloudflaredServiceActive(ctx, runner) {
		report.add("cloudflared", StatusPASS, "cloudflared service active for Zero Trust portal")
		return
	}
	if !sysops.CheckCommandAvailable(ctx, runner, "cloudflared") {
		report.add("cloudflared", StatusWARN, "cloudflared binary not installed or service inactive for Zero Trust public_base_url")
		return
	}
	report.add("cloudflared", StatusWARN, "cloudflared service inactive for Zero Trust public_base_url")
}

func checkVLESSConfig(report *DoctorReport, cfg config.Config) {
	if !cfg.VLESS.Enabled {
		report.add("vless_config", StatusPASS, "VLESS engine disabled")
		return
	}
	wsPath := strings.TrimSpace(cfg.VLESS.WSPath)
	if wsPath == "" || !strings.HasPrefix(wsPath, "/") || wsPath == "/" || strings.HasPrefix(wsPath, "/sub/") {
		report.add("vless_config", StatusFAIL, fmt.Sprintf("invalid vless.ws_path %q", cfg.VLESS.WSPath))
		return
	}
	hasWSS := false
	hasWSPlain := false
	for _, ln := range cfg.Listeners {
		if !ln.Enabled {
			continue
		}
		switch ln.Mode {
		case config.ModeWSS:
			if (cfg.VLESS.AllowTCPTLS && ln.AllowsProtocol(config.ProtoVLESSTCP)) ||
				(cfg.VLESS.AllowWSTLS && ln.AllowsProtocol(config.ProtoVLESSWS)) {
				hasWSS = true
			}
		case config.ModeWS:
			if ln.AllowsProtocol(config.ProtoVLESSWS) {
				hasWSPlain = true
			}
		}
	}
	if !hasWSS && (!cfg.VLESS.AllowWSPlain || !hasWSPlain) {
		report.add("vless_config", StatusFAIL, "no enabled listener can serve any enabled VLESS transport")
		return
	}
	if cfg.VLESS.AllowWSPlain {
		report.add("vless_config", StatusWARN, fmt.Sprintf("allow_ws_plain=true exposes VLESS WS without TLS (ws_path=%s)", wsPath))
		return
	}
	report.add("vless_config", StatusPASS, fmt.Sprintf("enabled (ws_path=%s, tcp_tls=%v, ws_tls=%v)", wsPath, cfg.VLESS.AllowTCPTLS, cfg.VLESS.AllowWSTLS))
}
