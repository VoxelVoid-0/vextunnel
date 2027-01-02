package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// MaxUDPFramePayload caps a single VLESS UDP datagram payload at 16 KiB.
	MaxUDPFramePayload = 16384

	udpHalfCloseGrace          = 2 * time.Second
	udpReplyGrace              = 1 * time.Second
	udpWriteTimeout            = 30 * time.Second
	udpDeadlineRefreshInterval = 1 * time.Second
)

type udpDeadlineTracker struct {
	clientConn      net.Conn
	udpConn         router.UDPConn
	idleTimeout     time.Duration
	refreshInterval time.Duration
	lastClientNano  atomic.Int64
	lastUDPNano     atomic.Int64
}

func newUDPDeadlineTracker(clientConn net.Conn, udpConn router.UDPConn, idleTimeout time.Duration, now time.Time) *udpDeadlineTracker {
	refresh := min(udpDeadlineRefreshInterval, idleTimeout/4)
	_ = udpConn.SetReadDeadline(now.Add(idleTimeout))
	_ = clientConn.SetReadDeadline(now.Add(idleTimeout))
	t := &udpDeadlineTracker{
		clientConn:      clientConn,
		udpConn:         udpConn,
		idleTimeout:     idleTimeout,
		refreshInterval: refresh,
	}
	nowNano := now.UnixNano()
	t.lastClientNano.Store(nowNano)
	t.lastUDPNano.Store(nowNano)
	return t
}

func (t *udpDeadlineTracker) refreshClient(now time.Time) {
	nowNano := now.UnixNano()
	prev := t.lastClientNano.Load()
	if t.refreshInterval > 0 && nowNano >= prev && nowNano-prev < int64(t.refreshInterval) {
		return
	}
	if t.lastClientNano.CompareAndSwap(prev, nowNano) {
		_ = t.clientConn.SetReadDeadline(now.Add(t.idleTimeout))
	}
}

func (t *udpDeadlineTracker) refreshUDP(now time.Time) {
	nowNano := now.UnixNano()
	prev := t.lastUDPNano.Load()
	if t.refreshInterval > 0 && nowNano >= prev && nowNano-prev < int64(t.refreshInterval) {
		return
	}
	if t.lastUDPNano.CompareAndSwap(prev, nowNano) {
		_ = t.udpConn.SetReadDeadline(now.Add(t.idleTimeout))
	}
}

func (s *Server) handleUDP(
	ctx context.Context,
	clientConn net.Conn,
	sess *accounting.Session,
	req RequestHeader,
	username string,
	clientIP netip.Addr,
	inboundID string,
	egress string,
	userEgressMode string,
) error {
	dstIP, err := s.resolveUDPIPv4(ctx, req)
	if err != nil {
		return err
	}
	dstIP = dstIP.Unmap()
	dstAddrPort := netip.AddrPortFrom(dstIP, req.Port)
	if err := s.validateUDPTarget(dstIP, req.Port); err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			s.warnUDPTorrentBlocked(username, clientIP, inboundID, egress, "port", dstAddrPort)
		}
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

	udpCtx, udpCancel := context.WithCancel(ctx)
	defer udpCancel()

	var targetHost string
	if req.AddrType == AtypDomain {
		targetHost = req.Host
	}
	egress = s.router.ResolveUserEgress(egress, userEgressMode, targetHost)
	udpConn, err := s.router.ListenUDPResolved(udpCtx, egress)
	if err != nil {
		return err
	}
	defer func() { _ = udpConn.Close() }()

	idleTimeout := s.udpIdleTimeout
	if req.Port == 53 {
		idleTimeout = s.udpDNSTimeout
	}

	stopClose := context.AfterFunc(udpCtx, func() {
		_ = udpConn.Close()
		_ = clientConn.Close()
	})
	defer stopClose()

	deadlines := newUDPDeadlineTracker(clientConn, udpConn, idleTimeout, s.now())
	lazyConn := newLazyResponseConn(clientConn)
	var downPackets atomic.Int64
	var uplinkEOF atomic.Bool

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.relayUDPDownlink(udpCtx, udpCancel, lazyConn, udpConn, dstAddrPort, idleTimeout, deadlines, &downPackets, &uplinkEOF)
	}()

	relayErr := s.relayUDPUplink(udpCtx, udpCancel, clientConn, udpConn, dstAddrPort, idleTimeout, deadlines, &downPackets, &uplinkEOF)
	wg.Wait()
	if errors.Is(relayErr, security.ErrBlockedTorrent) {
		s.warnUDPTorrentBlocked(username, clientIP, inboundID, egress, "payload", dstAddrPort)
	}
	if relayErr == nil {
		_ = lazyConn.EnsureHeaderSent()
	}
	return relayErr
}

func (s *Server) warnUDPTorrentBlocked(username string, clientIP netip.Addr, inboundID, egress, reason string, target netip.AddrPort) {
	s.logger.Warn("blocked p2p/bittorrent udp stream on vless",
		"event", "torrent_blocked",
		"proto", "vless_udp",
		"username", username,
		"ip", clientIP.String(),
		"inbound", inboundID,
		"egress", egress,
		"reason", reason,
		"target", target.String(),
	)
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
	udpCtx context.Context,
	udpCancel context.CancelFunc,
	lazyConn *lazyResponseConn,
	udpConn router.UDPConn,
	dstAddrPort netip.AddrPort,
	idleTimeout time.Duration,
	deadlines *udpDeadlineTracker,
	downPackets *atomic.Int64,
	uplinkEOF *atomic.Bool,
) {
	buf := make([]byte, 2+MaxUDPFramePayload)
	for {
		n, srcAddr, err := udpConn.ReadFromUDPAddrPort(buf[2:])
		if n > 0 {
			srcIP := srcAddr.Addr().Unmap()
			if srcIP.Is4() && netip.AddrPortFrom(srcIP, srcAddr.Port()) == dstAddrPort {
				now := s.now()
				deadlines.refreshClient(now)
				binary.BigEndian.PutUint16(buf[:2], uint16(n))
				if werr := writeUDPDownlink(lazyConn, buf[:2+n], udpWriteTimeout); werr != nil {
					udpCancel()
					return
				}
				downPackets.Add(1)
				if uplinkEOF.Load() {
					grace := min(idleTimeout, udpReplyGrace)
					_ = udpConn.SetReadDeadline(now.Add(grace))
				} else {
					deadlines.refreshUDP(now)
				}
			}
		}
		if err != nil {
			if udpCtx.Err() == nil && isTransientUDPErr(err) {
				continue
			}
			if !uplinkEOF.Load() {
				udpCancel()
			}
			return
		}
	}
}

func (s *Server) relayUDPUplink(
	udpCtx context.Context,
	udpCancel context.CancelFunc,
	clientConn net.Conn,
	udpConn router.UDPConn,
	dstAddrPort netip.AddrPort,
	idleTimeout time.Duration,
	deadlines *udpDeadlineTracker,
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
		deadlines.refreshClient(now)
		deadlines.refreshUDP(now)
		if err := s.validateUDPTarget(dstAddrPort.Addr(), dstAddrPort.Port()); err != nil {
			udpCancel()
			return err
		}
		if err := s.router.ValidateUDPPayload(upBuf[:frameLen]); err != nil {
			udpCancel()
			return err
		}
		if _, err := udpConn.WriteToUDPAddrPort(upBuf[:frameLen], dstAddrPort); err != nil {
			if udpCtx.Err() == nil && isTransientUDPErr(err) {
				continue
			}
			udpCancel()
			return err
		}
	}
}

func writeUDPDownlink(conn *lazyResponseConn, data []byte, timeout time.Duration) error {
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	return writeFull(conn, data)
}

func isTransientUDPErr(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EINTR)
}
