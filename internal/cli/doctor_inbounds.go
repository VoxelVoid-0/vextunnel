package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func checkTLSHostname(report *DoctorReport, cfg config.Config) {
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	var (
		checked  int
		covered  []string
		warnings []string
	)
	for i, ln := range cfg.Listeners {
		if !ln.Enabled || ln.Mode != config.ModeWSS {
			continue
		}
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		sni := strings.TrimSpace(ln.EffectiveSNI(cfg.Portal.PublicHost))
		if sni == "" || sysops.ValidateDomain(sni) != nil {
			continue
		}
		checked++
		certFile, _, tlsErr := cfg.ResolveListenerTLS(ln)
		if tlsErr != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", id, tlsErr))
			continue
		}
		matched, err := sysops.CertMatchesHostname(certFile, sni)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: could not verify %s against %s: %v", id, sni, certFile, err))
			continue
		}
		if !matched {
			warnings = append(warnings, fmt.Sprintf("%s: certificate %s SAN does not cover %s", id, certFile, sni))
			continue
		}
		covered = append(covered, fmt.Sprintf("%s=%s", id, sni))
	}
	if checked == 0 {
		return
	}
	if len(warnings) > 0 {
		report.add("tls_hostname", StatusWARN, strings.Join(warnings, "; "))
		return
	}
	report.add("tls_hostname", StatusPASS, fmt.Sprintf("WSS certificate SAN covers %s", strings.Join(covered, ", ")))
}

func checkInboundBindings(ctx context.Context, report *DoctorReport, cfg config.Config) {
	dbPath := strings.TrimSpace(cfg.DBPath)
	if dbPath == "" {
		return
	}
	if _, err := os.Stat(dbPath); err != nil {
		return
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		report.add("inbound_bindings", StatusWARN, fmt.Sprintf("could not inspect SQLite inbound bindings: %v", err))
		return
	}
	defer st.Close()

	resolvedIDs, _ := cfg.ResolveInboundIDs()
	configuredIDs := make([]string, 0, len(cfg.Listeners))
	enabledIDs := make([]string, 0, len(cfg.Listeners))
	for i, ln := range cfg.Listeners {
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		configuredIDs = append(configuredIDs, id)
		if ln.Enabled {
			enabledIDs = append(enabledIDs, id)
		}
	}

	audit, err := st.AuditOrphanedInbounds(ctx, configuredIDs, enabledIDs)
	if err != nil {
		report.add("inbound_bindings", StatusWARN, fmt.Sprintf("audit inbound bindings failed: %v", err))
		return
	}
	if !audit.HasIssues() {
		report.add("inbound_bindings", StatusPASS, "all user and plan inbound bindings reference enabled inbounds")
		return
	}

	var parts []string
	if len(audit.Users) > 0 {
		names := make([]string, 0, len(audit.Users))
		for _, u := range audit.Users {
			names = append(names, u.Name)
		}
		parts = append(parts, fmt.Sprintf("%d user(s): %s", len(audit.Users), strings.Join(names, ", ")))
	}
	if len(audit.Plans) > 0 {
		names := make([]string, 0, len(audit.Plans))
		for _, p := range audit.Plans {
			names = append(names, p.Name)
		}
		parts = append(parts, fmt.Sprintf("%d plan(s): %s", len(audit.Plans), strings.Join(names, ", ")))
	}
	report.add("inbound_bindings", StatusWARN, fmt.Sprintf("orphaned or all-disabled inbound bindings on %s", strings.Join(parts, "; ")))
}
