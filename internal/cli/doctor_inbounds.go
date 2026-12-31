package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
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

func checkWARPEgress(ctx context.Context, report *DoctorReport, cfg config.Config, adminClient *adminapi.Client) {
	warpInbounds := enabledWARPInboundIDs(cfg)
	wcfg, found, loadErr := loadWARPConfigForDoctor(ctx, cfg.DBPath)
	var liveSt *warp.Status
	if adminClient != nil {
		apiCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if st, err := adminClient.WARPStatus(apiCtx); err == nil {
			liveSt = st
		}
		cancel()
	}

	if loadErr != nil {
		if len(warpInbounds) > 0 {
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"enabled warp inbound(s) [%s] fail-closed: could not load warp.config (%v)",
				strings.Join(warpInbounds, ", "), loadErr,
			))
			return
		}
		report.add("warp_egress", StatusWARN, fmt.Sprintf("could not inspect warp.config: %v", loadErr))
		return
	}

	if !found {
		if len(warpInbounds) == 0 {
			if liveSt != nil && liveSt.State == warp.StateError {
				report.add("warp_egress", StatusWARN, fmt.Sprintf("live WARP daemon error: %s", fallbackDash(liveSt.LastError)))
			}
			return
		}
		report.add("warp_egress", StatusFAIL, fmt.Sprintf(
			"enabled warp inbound(s) [%s] fail-closed: warp is not configured (register and enable WARP)",
			strings.Join(warpInbounds, ", "),
		))
		return
	}

	wcfg.Normalize()
	valErr := wcfg.Validate()
	hasCreds := wcfg.HasCredentials()
	if len(warpInbounds) > 0 {
		switch {
		case !hasCreds || valErr != nil:
			reason := "incomplete credentials"
			if valErr != nil {
				reason = valErr.Error()
			}
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"enabled warp inbound(s) [%s] fail-closed: invalid warp.config (%s)",
				strings.Join(warpInbounds, ", "), reason,
			))
			return
		case !wcfg.Enabled:
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"enabled warp inbound(s) [%s] fail-closed: warp is disabled (enable WARP to restore traffic)",
				strings.Join(warpInbounds, ", "),
			))
			return
		}
	}

	if wcfg.Enabled {
		if !hasCreds || valErr != nil {
			reason := "incomplete credentials"
			if valErr != nil {
				reason = valErr.Error()
			}
			report.add("warp_egress", StatusFAIL, fmt.Sprintf("warp enabled with invalid config: %s", reason))
			return
		}
		if liveSt != nil && liveSt.State == warp.StateError {
			sev := StatusWARN
			if len(warpInbounds) > 0 {
				sev = StatusFAIL
			}
			report.add("warp_egress", sev, fmt.Sprintf("live WARP tunnel error: %s", fallbackDash(liveSt.LastError)))
			return
		}
		stView := wcfg.ToStatus(warp.StateActive, "", "", nil, warpInbounds)
		if liveSt != nil && liveSt.ResolvedEndpoint != "" {
			stView.ResolvedEndpoint = liveSt.ResolvedEndpoint
		}
		inboundsSummary := "none"
		if len(stView.WARPInbounds) > 0 {
			inboundsSummary = strings.Join(stView.WARPInbounds, ",")
		}
		extra := ""
		if stView.ResolvedEndpoint != "" {
			extra = ", resolved=" + stView.ResolvedEndpoint
		}
		report.add("warp_egress", StatusPASS, fmt.Sprintf(
			"enabled (mode=%s, endpoint=%s%s, warp_inbounds=%s)",
			stView.RoutingMode, stView.Endpoint, extra, inboundsSummary,
		))
		return
	}

	if !hasCreds {
		return
	}
	if valErr != nil {
		report.add("warp_egress", StatusWARN, fmt.Sprintf("configured but invalid (disabled): %v", valErr))
		return
	}
	report.add("warp_egress", StatusPASS, "configured (disabled, 0 MiB idle)")
}

func enabledWARPInboundIDs(cfg config.Config) []string {
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	var ids []string
	for i, ln := range cfg.Listeners {
		if !ln.Enabled || ln.EffectiveEgress() != config.EgressWARP {
			continue
		}
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		ids = append(ids, id)
	}
	return ids
}

func loadWARPConfigForDoctor(ctx context.Context, rawDBPath string) (warp.Config, bool, error) {
	dbPath := strings.TrimSpace(rawDBPath)
	if dbPath == "" {
		return warp.Config{}, false, nil
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return warp.Config{}, false, nil
		}
		return warp.Config{}, false, err
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return warp.Config{}, false, err
	}
	defer st.Close()

	raw, err := st.GetSetting(ctx, warp.SettingKey)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return warp.Config{}, false, nil
		}
		return warp.Config{}, false, err
	}
	var wcfg warp.Config
	if err := json.Unmarshal([]byte(raw), &wcfg); err != nil {
		return warp.Config{}, true, fmt.Errorf("decode json: %w", err)
	}
	return wcfg, true, nil
}
