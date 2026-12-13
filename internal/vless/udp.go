package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// MaxUDPFramePayload caps a single VLESS UDP datagram payload at 16 KiB.
	MaxUDPFramePayload = 16384

	udpHalfCloseGrace = 2 * time.Second
	udpReplyGrace     = 200 * time.Millisecond
)

func (s *Server) handleUDP(
	ctx context.Context,
	clientConn net.Conn,
	sess *accounting.Session,
	req RequestHeader,
	username string,
	clientIP netip.Addr,
) error {
	dstIP, err := s.resolveUDPIPv4(ctx, req)
	if err != nil {
		return err
	}
	if err := s.validateUDPTarget(dstIP, req.Port); err != nil {
		return err
	}

	if s.acct != nil && sess != nil {
		releaseUDP, ok := s.acct.AcquireUDPStream(sess, s.maxUDPPerUser)
		if !ok {
			s.logger.Warn("vless session denied",
				"event", "vless_session_denied",
				"reason", ErrMaxUDPStreamsReached.Error(),
				"ip", clientIP.String(),
				"username", username,
				"proto", string(sess.Proto),
			)
			return ErrMaxUDPStreamsReached
		}
		defer releaseUDP()
	}

	raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(dstIP, req.Port))
	udpConn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return err
	}
	defer func() { _ = udpConn.Close() }()

	idleTimeout := s.udpIdleTimeout
	if req.Port == 53 {
		idleTimeout = s.udpDNSTimeout
	}

	udpCtx, udpCancel := context.WithCancel(ctx)
	defer udpCancel()

	stopClose := context.AfterFunc(udpCtx, func() {
		_ = udpConn.Close()
		_ = clientConn.Close()
	})
	defer stopClose()

	_ = udpConn.SetReadDeadline(s.now().Add(idleTimeout))
	_ = clientConn.SetReadDeadline(s.now().Add(idleTimeout))

	lazyConn := newLazyResponseConn(clientConn)
	var downPackets atomic.Int64
	var uplinkEOF atomic.Bool

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.relayUDPDownlink(udpCancel, lazyConn, clientConn, udpConn, idleTimeout, &downPackets, &uplinkEOF)
	}()

	relayErr := s.relayUDPUplink(udpCancel, clientConn, udpConn, idleTimeout, &downPackets, &uplinkEOF)
	wg.Wait()
	if relayErr == nil {
		_ = lazyConn.EnsureHeaderSent()
	}
	return relayErr
}

func (s *Server) resolveUDPIPv4(ctx context.Context, req RequestHeader) (netip.Addr, error) {
	if req.AddrType == AtypIPv4 || req.AddrType == AtypIPv6 {
		ip := req.IP.Unmap()
		if !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
		}
		return ip, nil
	}
	if req.AddrType != AtypDomain {
		return netip.Addr{}, ErrInvalidAddress
	}
	if ip, err := netip.ParseAddr(req.Host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
		}
		return ip, nil
	}
	return s.resolver.LookupIPv4(ctx, req.Host)
}

func (s *Server) relayUDPDownlink(
	udpCancel context.CancelFunc,
	lazyConn *lazyResponseConn,
	clientConn net.Conn,
	udpConn *net.UDPConn,
	idleTimeout time.Duration,
	downPackets *atomic.Int64,
	uplinkEOF *atomic.Bool,
) {
	buf := make([]byte, 2+MaxUDPFramePayload)
	for {
		n, err := udpConn.Read(buf[2:])
		if n > 0 {
			now := s.now()
			_ = clientConn.SetReadDeadline(now.Add(idleTimeout))
			binary.BigEndian.PutUint16(buf[:2], uint16(n))
			if werr := writeFull(lazyConn, buf[:2+n]); werr != nil {
				udpCancel()
				return
			}
			downPackets.Add(1)
			if uplinkEOF.Load() {
				grace := min(idleTimeout, udpReplyGrace)
				_ = udpConn.SetReadDeadline(now.Add(grace))
			} else {
				_ = udpConn.SetReadDeadline(now.Add(idleTimeout))
			}
		}
		if err != nil {
			if !uplinkEOF.Load() {
				udpCancel()
			}
			return
		}
	}
}

func (s *Server) relayUDPUplink(
	udpCancel context.CancelFunc,
	clientConn net.Conn,
	udpConn *net.UDPConn,
	idleTimeout time.Duration,
	downPackets *atomic.Int64,
	uplinkEOF *atomic.Bool,
) error {
	var hdr [2]byte
	upBuf := make([]byte, MaxUDPFramePayload)

	for {
		if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				uplinkEOF.Store(true)
				grace := min(idleTimeout, udpHalfCloseGrace)
				if downPackets.Load() > 0 {
					grace = min(idleTimeout, udpReplyGrace)
				}
				_ = udpConn.SetReadDeadline(s.now().Add(grace))
				return nil
			}
			udpCancel()
			return err
		}

		frameLen := int(binary.BigEndian.Uint16(hdr[:]))
		if frameLen == 0 {
			continue
		}
		if frameLen > MaxUDPFramePayload {
			udpCancel()
			return fmt.Errorf("%w: %d", ErrUDPFrameTooLarge, frameLen)
		}
		if _, err := io.ReadFull(clientConn, upBuf[:frameLen]); err != nil {
			udpCancel()
			return err
		}

		now := s.now()
		_ = clientConn.SetReadDeadline(now.Add(idleTimeout))
		_ = udpConn.SetReadDeadline(now.Add(idleTimeout))
		if _, err := udpConn.Write(upBuf[:frameLen]); err != nil {
			udpCancel()
			return err
		}
	}
}
