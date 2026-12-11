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
