package vless

import (
	"context"
	"net"
	"net/netip"
	"strconv"
)

func (s *Server) handleTCP(
	ctx context.Context,
	clientConn net.Conn,
	req RequestHeader,
	username string,
	clientIP netip.Addr,
	inboundID string,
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
				"target", targetAddr,
			)
			return
		}
		targetAddr = net.JoinHostPort(ip.String(), strconv.Itoa(int(req.Port)))
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	targetConn, err := s.router.DialContext(dialCtx, "tcp4", targetAddr)
	cancel()
	if err != nil {
		s.logger.Debug("vless tcp dial failed",
			"username", username,
			"ip", clientIP.String(),
			"inbound", inboundID,
			"target", targetAddr,
			"err", err,
		)
		return
	}
	defer func() { _ = targetConn.Close() }()

	if err := s.router.Relay(ctx, newLazyResponseConn(clientConn), targetConn); err != nil {
		s.logger.Debug("vless tcp relay ended",
			"username", username,
			"ip", clientIP.String(),
			"inbound", inboundID,
			"target", targetAddr,
			"err", err,
		)
	}
}
