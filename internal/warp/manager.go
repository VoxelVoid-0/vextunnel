package warp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// SettingStore abstracts SQLite settings KV persistence for WARP config.
type SettingStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	UpsertSetting(ctx context.Context, key, value string) error
	DeleteSetting(ctx context.Context, key string) error
}

type tunnelInstance struct {
	dev              *device.Device
	tnet             *ipv4NetTUN
	bind             *ipv4ReservedBind
	localIP          netip.Addr
	resolver         *net.Resolver
	dnsIdx           atomic.Uint64
	dnsServers       []string
	resolvedEndpoint string
}

func (inst *tunnelInstance) close() {
	if inst != nil && inst.dev != nil {
		inst.dev.Close()
		<-inst.dev.Wait()
	}
}

// Manager owns the lazy singleton userspace WireGuard tunnel and routing mode.
// When disabled or unconfigured, active is nil (0 MiB heap, 0 goroutines, 0 sockets).
type Manager struct {
	applyMu sync.Mutex // serializes ApplyConfig/Close lifecycle transitions

	mu        sync.RWMutex
	cfg       Config
	active    *tunnelInstance
	lastError string
	lastTest  *DualTraceResult
	closed    bool

	logger *slog.Logger
	dialer *security.SafeDialer

	// Unexported test-only hooks for hermetic loopback tests.
	allowLoopback bool
	dnsServers    []string
}

// NewManager creates an idle WARP Manager with zero background resources.
func NewManager(logger *slog.Logger, dialer *security.SafeDialer) *Manager {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if dialer == nil {
		dialer = security.NewSafeDialer(10 * time.Second)
	}
	return &Manager{cfg: Config{RoutingMode: RoutingModeInbounds}, logger: logger, dialer: dialer}
}

// Outbound returns the router.Outbound backed dynamically by this Manager.
func (m *Manager) Outbound() router.Outbound { return &WarpOutbound{mgr: m} }

// Config returns a copy of the current WARP configuration.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// Status returns a secret-safe diagnostic snapshot of WARP state.
func (m *Manager) Status(warpInbounds []string) Status {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var resolved string
	if m.active != nil {
		resolved = m.active.resolvedEndpoint
	}
	state := StateError
	switch {
	case !m.cfg.HasCredentials():
		state = StateNotConfigured
	case !m.cfg.Enabled:
		state = StateDisabled
	case m.active != nil:
		state = StateActive
	}
	return m.cfg.ToStatus(state, resolved, m.lastError, m.lastTest, warpInbounds)
}

// SetLastTest caches the latest DualTraceResult snapshot.
func (m *Manager) SetLastTest(res DualTraceResult) {
	cp := res
	m.mu.Lock()
	m.lastTest = &cp
	m.mu.Unlock()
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

// ApplyConfig validates cfg, atomically swaps the singleton tunnel instance,
// and deterministically tears down the previous instance outside locks.
func (m *Manager) ApplyConfig(ctx context.Context, cfg Config) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if !cfg.Enabled || !cfg.HasCredentials() {
		if !m.swapActive(nil, cfg, "") {
			return ErrUnavailable
		}
		return nil
	}
	m.mu.RLock()
	isClosed := m.closed
	m.mu.RUnlock()
	if isClosed {
		return ErrUnavailable
	}
	inst, err := m.startTunnel(ctx, cfg)
	if err != nil {
		m.swapActive(nil, cfg, err.Error())
		m.logger.Error("warp tunnel start failed", "config", cfg, "err", err)
		return err
	}
	if !m.swapActive(inst, cfg, "") {
		inst.close()
		return ErrUnavailable
	}
	return nil
}

func (m *Manager) swapActive(next *tunnelInstance, cfg Config, lastErr string) bool {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	old := m.active
	m.active, m.cfg, m.lastError = next, cfg, lastErr
	m.mu.Unlock()
	old.close()
	return true
}

// Close tears down any active WireGuard singleton and prevents new bring-ups.
func (m *Manager) Close() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	m.closed = true
	old := m.active
	m.active = nil
	m.mu.Unlock()
	old.close()
	return nil
}

// ResolveEgress implements the §1.4 fail-closed and routing_mode rules.
func (m *Manager) ResolveEgress(requestedEgress, host string) string {
	req := router.NormalizeEgress(requestedEgress)
	if req == router.EgressWARP {
		return router.EgressWARP
	}
	m.mu.RLock()
	enabled, mode := m.cfg.Enabled, m.cfg.RoutingMode
	m.mu.RUnlock()

	if !enabled || req != router.EgressDirect {
		return req
	}
	if mode == RoutingModeAll || (mode == RoutingModeAIStreaming && MatchesAIStreamingDomain(host)) {
		return router.EgressWARP
	}
	return req
}

func (m *Manager) activeInstance() *tunnelInstance {
	m.mu.RLock()
	inst := m.active
	m.mu.RUnlock()
	return inst
}

func (m *Manager) startTunnel(ctx context.Context, cfg Config) (*tunnelInstance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	resolvedEP, err := m.resolveEndpoint(ctx, cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	privKey, err := DecodeKey32(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("warp: decode private_key: %w", err)
	}
	peerKey, err := DecodeKey32(cfg.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("warp: decode peer_public_key: %w", err)
	}
	localIP, err := netip.ParseAddr(cfg.IPv4)
	if err != nil || !localIP.Is4() {
		return nil, fmt.Errorf("%w: invalid ipv4 %q", ErrInvalidConfig, cfg.IPv4)
	}

	tnet, err := createIPv4NetTUN(localIP, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("warp: create netstack tun: %w", err)
	}

	bind := newIPv4ReservedBind(cfg.Reserved)
	bind.allowLoopback = m.allowLoopback
	wgLogger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			m.logger.Error("wireguard", "msg", fmt.Sprintf(format, args...))
		},
	}

	dev := device.NewDevice(tnet, bind, wgLogger)
	uapi := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(privKey[:]), hex.EncodeToString(peerKey[:]), resolvedEP,
	)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		<-dev.Wait()
		return nil, fmt.Errorf("warp: configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		<-dev.Wait()
		return nil, fmt.Errorf("warp: bring up wireguard device: %w", err)
	}

	dnsList := defaultInTunnelDNS
	if len(m.dnsServers) > 0 {
		dnsList = append([]string(nil), m.dnsServers...)
	}
	inst := &tunnelInstance{
		dev: dev, tnet: tnet, bind: bind,
		localIP: localIP, dnsServers: dnsList, resolvedEndpoint: resolvedEP,
	}
	inst.resolver = newInTunnelResolver(inst)
	return inst, nil
}

func (m *Manager) resolveEndpoint(ctx context.Context, endpoint string) (string, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("%w: invalid endpoint %q: %v", ErrInvalidConfig, endpoint, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return "", fmt.Errorf("%w: invalid endpoint port %q", ErrInvalidConfig, portStr)
	}
	host = strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() || (!(m.allowLoopback && ip.IsLoopback()) && security.IsBlockedIP(ip)) {
			return "", fmt.Errorf("%w: %s", security.ErrBlockedAddress, ip)
		}
		return netip.AddrPortFrom(ip, uint16(portNum)).String(), nil
	}
	ip, err := m.dialer.LookupIPv4(ctx, host)
	if err != nil {
		if !strings.EqualFold(host, "engage.cloudflareclient.com") {
			return "", fmt.Errorf("warp: resolve endpoint %q: %w", host, err)
		}
		ip = netip.MustParseAddr(DefaultEndpointFallbackIP)
	}
	return netip.AddrPortFrom(ip, uint16(portNum)).String(), nil
}
