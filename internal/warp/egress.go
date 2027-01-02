package warp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// SettingStore abstracts SQLite settings KV persistence for WARP config.
type SettingStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	UpsertSetting(ctx context.Context, key, value string) error
	DeleteSetting(ctx context.Context, key string) error
}

// LoadFromStore loads SettingKey from st and applies it to the Manager.
func (m *Manager) LoadFromStore(ctx context.Context, st SettingStore) error {
	if st == nil {
		return nil
	}
	raw, err := st.GetSetting(ctx, SettingKey)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return nil
		}
		return fmt.Errorf("warp: load setting: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("warp: decode setting: %w", err)
	}
	return m.ApplyConfig(ctx, cfg)
}

// SaveToStore validates and persists cfg into st under SettingKey.
func (m *Manager) SaveToStore(ctx context.Context, st SettingStore, cfg Config) error {
	if st == nil {
		return errors.New("warp: nil store")
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.UpdatedAt == "" {
		cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("warp: encode setting: %w", err)
	}
	return st.UpsertSetting(ctx, SettingKey, string(payload))
}

// DeleteFromStore removes SettingKey from st and tears down any active tunnel.
func (m *Manager) DeleteFromStore(ctx context.Context, st SettingStore) error {
	if st != nil {
		if err := st.DeleteSetting(ctx, SettingKey); err != nil {
			return fmt.Errorf("warp: delete setting: %w", err)
		}
	}
	m.mu.Lock()
	m.lastTest = nil
	m.mu.Unlock()
	return m.ApplyConfig(ctx, Config{RoutingMode: RoutingModeInbounds})
}

// ResolveEgress implements backward-compatible host-only egress resolution
// (equivalent to ResolveUserEgress with userEgressMode == "inherit").
func (m *Manager) ResolveEgress(requestedEgress, host string) string {
	return m.ResolveUserEgress(requestedEgress, "", host)
}

// ResolveUserEgress resolves the effective outbound name using the exact
// inbound x user.egress_mode x WARP enabled x global routing_mode precedence rules.
func (m *Manager) ResolveUserEgress(inboundEgress, userEgressMode, host string) string {
	req := router.NormalizeEgress(inboundEgress)
	if req == router.EgressWARP {
		return router.EgressWARP
	}
	if req != router.EgressDirect {
		return req
	}

	userMode := normalizeUserEgressFast(userEgressMode)
	if userMode == store.EgressModeDirect {
		return router.EgressDirect
	}
	if userMode == store.EgressModeWARP {
		return router.EgressWARP
	}

	m.mu.RLock()
	enabled := m.cfg.Enabled
	mode := m.cfg.RoutingMode
	rules := m.rules
	m.mu.RUnlock()

	if userMode == store.EgressModeAIStreaming {
		if rules != nil && rules.matchesExclude(host) {
			return router.EgressDirect
		}
		if MatchesAIStreamingDomain(host) || (rules != nil && rules.matchesCustom(host)) {
			return router.EgressWARP
		}
		return router.EgressDirect
	}

	// user.egress_mode == "inherit" / "": follow global WARP switch & routing_mode.
	if !enabled {
		return router.EgressDirect
	}
	if rules != nil && rules.matchesExclude(host) {
		return router.EgressDirect
	}
	switch mode {
	case RoutingModeAll:
		return router.EgressWARP
	case RoutingModeAIStreaming:
		if MatchesAIStreamingDomain(host) || (rules != nil && rules.matchesCustom(host)) {
			return router.EgressWARP
		}
		return router.EgressDirect
	case RoutingModeCustom:
		if rules != nil && rules.matchesCustom(host) {
			return router.EgressWARP
		}
		return router.EgressDirect
	default:
		return router.EgressDirect
	}
}

func normalizeUserEgressFast(mode string) string {
	switch mode {
	case "", store.EgressModeInherit:
		return store.EgressModeInherit
	case store.EgressModeDirect, store.EgressModeWARP, store.EgressModeAIStreaming:
		return mode
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case store.EgressModeDirect:
		return store.EgressModeDirect
	case store.EgressModeWARP:
		return store.EgressModeWARP
	case store.EgressModeAIStreaming:
		return store.EgressModeAIStreaming
	default:
		return store.EgressModeInherit
	}
}
