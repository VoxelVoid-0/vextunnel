package vless

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// HandleStream parses the VLESS v0 header, authenticates the user UUID, enforces
// quota/device/protocol policies, and relays TCP or UDP traffic until closed.
func (s *Server) HandleStream(ctx context.Context, conn net.Conn, clientIP netip.Addr, proto accounting.SessionProto) {
	s.HandleStreamWithInboundAndEgress(ctx, conn, clientIP, proto, "", router.EgressDirect)
}

// HandleStreamWithInbound parses the VLESS v0 header, authenticates the user
// UUID, enforces protocol and per-user inbound policies, and relays traffic.
func (s *Server) HandleStreamWithInbound(
	ctx context.Context,
	conn net.Conn,
	clientIP netip.Addr,
	proto accounting.SessionProto,
	inboundID string,
) {
	s.HandleStreamWithInboundAndEgress(ctx, conn, clientIP, proto, inboundID, router.EgressDirect)
}

func (s *Server) handleTCP(
	ctx context.Context,
	clientConn net.Conn,
	req RequestHeader,
	username string,
	clientIP netip.Addr,
	inboundID string,
	egress string,
	userEgressMode string,
) {
	targetAddr := net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
	if req.AddrType == AtypIPv4 || req.AddrType == AtypIPv6 {
		ip := req.IP.Unmap()
		if !ip.Is4() {
			s.logger.Debug("vless tcp target rejected",
				"reason", "non_ipv4_destination",
				"username", username,
				"ip", clientIP.String(),
				"inbound", inboundID,
				"egress", egress,
				"target", targetAddr,
			)
			return
		}
		targetAddr = net.JoinHostPort(ip.String(), strconv.Itoa(int(req.Port)))
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	targetConn, err := s.router.DialTCPForUser(dialCtx, egress, userEgressMode, targetAddr)
	cancel()
	if err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			s.logger.Warn("blocked p2p/bittorrent stream on vless tcp",
				"event", "torrent_blocked",
				"proto", "vless_tcp",
				"username", username,
				"ip", clientIP.String(),
				"inbound", inboundID,
				"egress", egress,
				"target", targetAddr,
			)
			return
		}
		s.logger.Debug("vless tcp dial failed",
			"username", username,
			"ip", clientIP.String(),
			"inbound", inboundID,
			"egress", egress,
			"target", targetAddr,
			"err", err,
		)
		return
	}
	defer func() { _ = targetConn.Close() }()

	if err := s.router.Relay(ctx, newLazyResponseConn(clientConn), targetConn); err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			s.logger.Warn("blocked p2p/bittorrent stream on vless tcp",
				"event", "torrent_blocked",
				"proto", "vless_tcp",
				"username", username,
				"ip", clientIP.String(),
				"inbound", inboundID,
				"egress", egress,
				"target", targetAddr,
			)
			return
		}
		s.logger.Debug("vless tcp relay ended",
			"username", username,
			"ip", clientIP.String(),
			"inbound", inboundID,
			"egress", egress,
			"target", targetAddr,
			"err", err,
		)
	}
}
