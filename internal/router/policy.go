package router

import (
	"fmt"
	"net/netip"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// Policy defines outbound traffic filtering rules enforced by Router.
type Policy struct {
	BlockTorrent bool
}

// CheckTCPPort validates whether an outbound TCP destination port is permitted.
func (p Policy) CheckTCPPort(port uint16) error {
	if security.IsBlockedPort(port) {
		return fmt.Errorf("%w: %d", security.ErrBlockedPort, port)
	}
	if p.BlockTorrent && security.IsTorrentPort(port) {
		return fmt.Errorf("%w: %w: port %d", security.ErrBlockedPort, security.ErrBlockedTorrent, port)
	}
	return nil
}

// CheckUDPTarget performs a zero-allocation SSRF, anti-abuse port, and optional
// BitTorrent port validation for outbound UDPGW datagrams.
func (p Policy) CheckUDPTarget(ip netip.Addr, port uint16) error {
	return security.ValidateUDPTargetWithPolicy(ip, port, p.BlockTorrent)
}
