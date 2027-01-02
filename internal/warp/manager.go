package warp

import (
	"context"
	"encoding/hex"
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
)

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
	rules     *compiledDomainRules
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
	cfg := m.cfg
	if len(cfg.CustomDomains) > 0 {
		cfg.CustomDomains = append([]string(nil), cfg.CustomDomains...)
	}
	if len(cfg.ExcludeDomains) > 0 {
		cfg.ExcludeDomains = append([]string(nil), cfg.ExcludeDomains...)
	}
	m.mu.RUnlock()
	return cfg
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

// ApplyConfig validates cfg, pre-compiles domain rules, atomically swaps the
// singleton tunnel instance, and deterministically tears down the previous
// instance outside locks.
func (m *Manager) ApplyConfig(ctx context.Context, cfg Config) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	rules := compileDomainRules(cfg.CustomDomains, cfg.ExcludeDomains)

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if !cfg.Enabled || !cfg.HasCredentials() {
		if !m.swapActive(nil, cfg, rules, "") {
			return ErrUnavailable
		}
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrUnavailable
	}
	if m.active != nil && sameTunnelParams(m.cfg, cfg) {
		m.cfg, m.rules, m.lastError = cfg, rules, ""
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	inst, err := m.startTunnel(ctx, cfg)
	if err != nil {
		m.swapActive(nil, cfg, rules, err.Error())
		m.logger.Error("warp tunnel start failed", "config", cfg, "err", err)
		return err
	}
	if !m.swapActive(inst, cfg, rules, "") {
		inst.close()
		return ErrUnavailable
	}
	return nil
}

func sameTunnelParams(a, b Config) bool {
	return a.Enabled && b.Enabled &&
		a.PrivateKey == b.PrivateKey &&
		a.PeerPublicKey == b.PeerPublicKey &&
		a.IPv4 == b.IPv4 &&
		a.Endpoint == b.Endpoint &&
		a.Reserved == b.Reserved &&
		a.MTU == b.MTU
}

func (m *Manager) swapActive(next *tunnelInstance, cfg Config, rules *compiledDomainRules, lastErr string) bool {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	old := m.active
	m.active, m.cfg, m.rules, m.lastError = next, cfg, rules, lastErr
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
