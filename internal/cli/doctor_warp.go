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
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type warpDoctorSnapshot struct {
	wcfg                  warp.Config
	found                 bool
	warpUsersCount        int
	warpUsersPreview      []string
	aiStreamingUsersCount int
}

func checkWARPEgress(ctx context.Context, report *DoctorReport, cfg config.Config, adminClient *adminapi.Client) {
	warpInbounds := enabledWARPInboundIDs(cfg)
	snap, loadErr := loadWARPDoctorSnapshot(ctx, cfg.DBPath)
	var liveSt *warp.Status
	if adminClient != nil {
		apiCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if st, err := adminClient.WARPStatus(apiCtx); err == nil {
			liveSt = st
		}
		cancel()
	}

	hasHardDep := len(warpInbounds) > 0 || snap.warpUsersCount > 0
	depDesc := describeWARPHardDeps(warpInbounds, snap.warpUsersCount, snap.warpUsersPreview)

	if loadErr != nil {
		if hasHardDep {
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"%s fail-closed: could not load warp.config (%v)", depDesc, loadErr,
			))
			return
		}
		report.add("warp_egress", StatusWARN, fmt.Sprintf("could not inspect warp.config: %v", loadErr))
		return
	}

	if !snap.found {
		if hasHardDep {
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"%s fail-closed: warp is not configured (register and enable WARP)", depDesc,
			))
			return
		}
		if snap.aiStreamingUsersCount > 0 {
			report.add("warp_egress", StatusWARN, fmt.Sprintf(
				"%d active ai_streaming user(s): warp is not configured; matched AI/streaming domains will fail closed",
				snap.aiStreamingUsersCount,
			))
			return
		}
		if liveSt != nil && liveSt.State == warp.StateError {
			report.add("warp_egress", StatusWARN, fmt.Sprintf("live WARP daemon error: %s", fallbackDash(liveSt.LastError)))
		}
		return
	}

	wcfg := snap.wcfg
	wcfg.Normalize()
	valErr := wcfg.Validate()
	hasCreds := wcfg.HasCredentials()
	if hasHardDep {
		switch {
		case !hasCreds || valErr != nil:
			reason := "incomplete credentials"
			if valErr != nil {
				reason = valErr.Error()
			}
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"%s fail-closed: invalid warp.config (%s)", depDesc, reason,
			))
			return
		case !wcfg.Enabled:
			report.add("warp_egress", StatusFAIL, fmt.Sprintf(
				"%s fail-closed: warp is disabled (enable WARP to restore traffic)", depDesc,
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
			if hasHardDep {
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
			"enabled (mode=%s, endpoint=%s%s, warp_inbounds=%s, warp_users=%s, custom_domains=%d, exclude_domains=%d)",
			stView.RoutingMode, stView.Endpoint, extra, inboundsSummary,
			formatWARPUsersSummary(snap.warpUsersCount, snap.warpUsersPreview),
			len(stView.CustomDomains), len(stView.ExcludeDomains),
		))
		return
	}

	if snap.aiStreamingUsersCount > 0 {
		report.add("warp_egress", StatusWARN, fmt.Sprintf(
			"%d active ai_streaming user(s): warp is disabled; matched AI/streaming domains will fail closed",
			snap.aiStreamingUsersCount,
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

func describeWARPHardDeps(warpInbounds []string, warpUsersCount int, warpUsersPreview []string) string {
	var parts []string
	if len(warpInbounds) > 0 {
		parts = append(parts, fmt.Sprintf("enabled warp inbound(s) [%s]", strings.Join(warpInbounds, ", ")))
	}
	if warpUsersCount > 0 {
		parts = append(parts, fmt.Sprintf("active warp user(s) [%s]", formatWARPUsersSummary(warpUsersCount, warpUsersPreview)))
	}
	return strings.Join(parts, " and ")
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

func loadWARPDoctorSnapshot(ctx context.Context, rawDBPath string) (warpDoctorSnapshot, error) {
	var snap warpDoctorSnapshot
	dbPath := strings.TrimSpace(rawDBPath)
	if dbPath == "" {
		return snap, nil
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snap, nil
		}
		return snap, err
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return snap, err
	}
	defer st.Close()

	warpCount, preview, aiCount, userErr := st.ListActiveWARPEgressUsers(ctx, time.Now().UTC(), store.MaxWARPUsersPreview)
	if userErr == nil {
		snap.warpUsersCount = warpCount
		snap.warpUsersPreview = preview
		snap.aiStreamingUsersCount = aiCount
	}

	raw, err := st.GetSetting(ctx, warp.SettingKey)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return snap, nil
		}
		return snap, err
	}
	snap.found = true
	if err := json.Unmarshal([]byte(raw), &snap.wcfg); err != nil {
		return snap, fmt.Errorf("decode json: %w", err)
	}
	return snap, nil
}
