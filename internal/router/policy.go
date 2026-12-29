package router

import (
	"fmt"
	"net/netip"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// Policy defines outbound traffic filtering rules enforced by Router.
type Policy struct {
	BlockTorrent      bool
	ExtraBlockedPorts map[uint16]struct{}
}

// NewPolicy constructs a Policy with optional BitTorrent blocking and extra
// admin-configured blocked TCP/UDP destination ports.
func NewPolicy(blockTorrent bool, extraPorts []int) Policy {
	var extra map[uint16]struct{}
	for _, port := range extraPorts {
		if port < 1 || port > 65535 {
			continue
		}
		if extra == nil {
			extra = make(map[uint16]struct{}, len(extraPorts))
		}
		extra[uint16(port)] = struct{}{}
	}
	return Policy{
		BlockTorrent:      blockTorrent,
		ExtraBlockedPorts: extra,
	}
}

func (p Policy) isExtraBlockedPort(port uint16) bool {
	if len(p.ExtraBlockedPorts) == 0 {
		return false
	}
	_, blocked := p.ExtraBlockedPorts[port]
	return blocked
}

// CheckTCPPort validates whether an outbound TCP destination port is permitted.
func (p Policy) CheckTCPPort(port uint16) error {
	if security.IsBlockedPort(port) {
		return fmt.Errorf("%w: %d", security.ErrBlockedPort, port)
	}
	if p.BlockTorrent && security.IsTorrentPort(port) {
		return fmt.Errorf("%w: %w: port %d", security.ErrBlockedPort, security.ErrBlockedTorrent, port)
	}
	if p.isExtraBlockedPort(port) {
		return fmt.Errorf("%w: %d", security.ErrBlockedPort, port)
	}
	return nil
}

// CheckUDPTarget performs a zero-allocation SSRF, anti-abuse port, optional
// BitTorrent port, and extra blocked port validation for outbound UDP datagrams.
func (p Policy) CheckUDPTarget(ip netip.Addr, port uint16) error {
	if err := security.ValidateUDPTargetWithPolicy(ip, port, p.BlockTorrent); err != nil {
		return err
	}
	if p.isExtraBlockedPort(port) {
		return security.ErrBlockedPort
	}
	return nil
}

// CheckUDPPayload performs a zero-allocation BitTorrent UDP control payload check.
func (p Policy) CheckUDPPayload(payload []byte) error {
	if p.BlockTorrent && security.IsBitTorrentUDPPayload(payload) {
		return security.ErrBlockedTorrent
	}
	return nil
}
