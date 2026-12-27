package vless

import (
	"context"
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

const maxMuxSessionsPerStream = 128

type muxSubSession struct {
	sessionID   uint16
	target      MuxTarget
	hasGlobalID bool
	globalID    [8]byte
	entry       *xudpNATEntry
	lastActive  int64
	lastSeq     uint64
}

type muxStream struct {
	srv             *Server
	pool            *xudpUserPool
	sess            *accounting.Session
	username        string
	clientIP        netip.Addr
	clientConn      net.Conn
	lazyConn        *lazyResponseConn
	ctx             context.Context
	cancel          context.CancelFunc
	idleTimeout     time.Duration
	refreshInterval time.Duration

	lastDeadlineNano atomic.Int64
	writeMu          sync.Mutex
	subSeq           uint64
	subs             map[uint16]*muxSubSession
}

func (s *Server) handleMux(
	ctx context.Context,
	clientConn net.Conn,
	sess *accounting.Session,
	username string,
	clientIP netip.Addr,
) error {
	muxCtx, muxCancel := context.WithCancel(ctx)
	defer muxCancel()

	stopClose := context.AfterFunc(muxCtx, func() { _ = clientConn.Close() })
	defer stopClose()

	pool := s.xudpReg.acquireUserPool(username)
	defer s.xudpReg.releaseUserPool(username, pool)

	wallNow := time.Now()
	idleTimeout := s.udpIdleTimeout
	_ = clientConn.SetReadDeadline(wallNow.Add(idleTimeout))

	ms := &muxStream{
		srv: s, pool: pool, sess: sess, username: username, clientIP: clientIP,
		clientConn: clientConn, lazyConn: newLazyResponseConn(clientConn),
		ctx: muxCtx, cancel: muxCancel, idleTimeout: idleTimeout,
		refreshInterval: min(udpDeadlineRefreshInterval, idleTimeout/4),
		subs:            make(map[uint16]*muxSubSession),
	}
	ms.lastDeadlineNano.Store(wallNow.UnixNano())
	defer ms.cleanup()

	upBuf := make([]byte, MaxUDPFramePayload)
	for {
		frame, err := ReadMuxFrame(clientConn, upBuf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				ms.ensureHeaderSent()
				return nil
			}
			return err
		}

		ms.refreshReadDeadline()
		nowNano := s.now().UnixNano()
		switch frame.Status {
		case MuxStatusKeepAlive:
		case MuxStatusEnd:
			ms.closeSubSession(frame.SessionID)
		case MuxStatusNew:
			if err := ms.handleNew(frame, nowNano); err != nil {
				return err
			}
		case MuxStatusKeep:
			if err := ms.handleKeep(frame, nowNano); err != nil {
				return err
			}
		}
	}
}

func (ms *muxStream) refreshReadDeadline() {
	wallNow := time.Now()
	nowNano := wallNow.UnixNano()
	prev := ms.lastDeadlineNano.Load()
	if ms.refreshInterval > 0 && nowNano >= prev && nowNano-prev < int64(ms.refreshInterval) {
		return
	}
	if ms.lastDeadlineNano.CompareAndSwap(prev, nowNano) {
		_ = ms.clientConn.SetReadDeadline(wallNow.Add(ms.idleTimeout))
	}
}

func (ms *muxStream) writeFrame(frame []byte) error {
	ms.refreshReadDeadline()
	ms.writeMu.Lock()
	defer ms.writeMu.Unlock()
	if ms.ctx.Err() != nil {
		return ms.ctx.Err()
	}
	return writeUDPDownlink(ms.lazyConn, frame, udpWriteTimeout)
}

func (ms *muxStream) sendEnd(sessionID uint16, opt byte) error {
	endFrame := EncodeMuxEndFrame(sessionID, opt)
	return ms.writeFrame(endFrame[:])
}

func (ms *muxStream) ensureHeaderSent() {
	ms.writeMu.Lock()
	defer ms.writeMu.Unlock()
	if ms.ctx.Err() == nil {
		_ = ms.lazyConn.EnsureHeaderSent()
	}
}

func (ms *muxStream) handleNew(frame MuxFrame, nowNano int64) error {
	ms.closeSubSession(frame.SessionID)
	if frame.Network != MuxNetUDP || frame.TargetErr != nil {
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}

	dstAddrPort, err := ms.resolveAndValidateTarget(frame.Target)
	if err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}

	if len(ms.subs) >= maxMuxSessionsPerStream {
		ms.evictOldestSubSession()
	}

	entry, err := ms.bindEntry(frame.HasGlobalID, frame.GlobalID, dstAddrPort.Port() == 53)
	if err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		if errors.Is(err, ErrMaxUDPStreamsReached) {
			ms.srv.logger.Warn("vless xudp socket cap reached",
				"event", "vless_xudp_cap_reached", "username", ms.username, "ip", ms.clientIP.String())
		}
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}

	sub := &muxSubSession{
		sessionID: frame.SessionID, target: frame.Target,
		hasGlobalID: frame.HasGlobalID, globalID: frame.GlobalID, entry: entry,
	}
	ms.subs[frame.SessionID] = sub
	ms.touchSubRoute(sub, dstAddrPort, nowNano)

	if frame.HasData && len(frame.Payload) > 0 {
		return ms.sendDatagram(sub, dstAddrPort, frame.Payload, nowNano)
	}
	return nil
}

func (ms *muxStream) handleKeep(frame MuxFrame, nowNano int64) error {
	sub, ok := ms.subs[frame.SessionID]
	if !ok {
		return nil
	}

	target := sub.target
	if frame.HasAddr {
		if frame.TargetErr != nil {
			return nil
		}
		target = frame.Target
	}

	dstAddrPort, err := ms.resolveAndValidateTarget(target)
	if err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		return nil
	}
	if frame.HasAddr {
		sub.target = target
	}

	if err := ms.ensureSubEntry(sub, dstAddrPort, nowNano); err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		ms.closeSubSession(frame.SessionID)
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}
	ms.touchSubRoute(sub, dstAddrPort, nowNano)

	if frame.HasData && len(frame.Payload) > 0 {
		return ms.sendDatagram(sub, dstAddrPort, frame.Payload, nowNano)
	}
	return nil
}

func (ms *muxStream) touchSubRoute(sub *muxSubSession, dst netip.AddrPort, nowNano int64) {
	ms.subSeq++
	sub.lastActive = nowNano
	sub.lastSeq = ms.subSeq
	sub.entry.attachOrUpdate(ms, sub.sessionID, dst)
	if dst.Port() != 53 {
		sub.entry.isDNS.Store(false)
	}
	ms.pool.touchEntry(sub.entry, nowNano)
}

func (ms *muxStream) ensureSubEntry(sub *muxSubSession, dst netip.AddrPort, nowNano int64) error {
	if sub.entry != nil && !sub.entry.closed.Load() {
		return nil
	}
	entry, err := ms.bindEntry(sub.hasGlobalID, sub.globalID, dst.Port() == 53)
	if err != nil {
		return err
	}
	sub.entry = entry
	ms.pool.touchEntry(sub.entry, nowNano)
	return nil
}

func (ms *muxStream) bindEntry(hasGlobalID bool, gid [8]byte, isDNS bool) (*xudpNATEntry, error) {
	if hasGlobalID {
		return ms.pool.getOrCreateGlobal(ms.sess, gid, isDNS)
	}
	return ms.pool.createIsolated(ms.sess, isDNS)
}

func (ms *muxStream) sendDatagram(sub *muxSubSession, dst netip.AddrPort, payload []byte, nowNano int64) error {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if err := ms.ensureSubEntry(sub, dst, nowNano); err != nil {
				if ms.ctx.Err() != nil {
					return ms.ctx.Err()
				}
				ms.closeSubSession(sub.sessionID)
				return ms.sendEnd(sub.sessionID, MuxOptError)
			}
			ms.touchSubRoute(sub, dst, nowNano)
		}
		_, err := sub.entry.conn.WriteToUDPAddrPort(payload, dst)
		if err == nil || isTransientUDPErr(err) {
			return nil
		}
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		if errors.Is(err, net.ErrClosed) && attempt == 0 {
			sub.entry = nil
			continue
		}
		return nil
	}
	return nil
}

func (ms *muxStream) resolveAndValidateTarget(target MuxTarget) (netip.AddrPort, error) {
	if target.Port == 0 {
		return netip.AddrPort{}, ErrInvalidAddress
	}
	var ip netip.Addr
	switch target.AddrType {
	case AtypIPv4, AtypIPv6:
		ip = target.IP.Unmap()
	case AtypDomain:
		if lit, err := netip.ParseAddr(target.Host); err == nil {
			ip = lit.Unmap()
		} else if ip, err = ms.srv.dnsCache.LookupIPv4(ms.ctx, target.Host); err != nil {
			return netip.AddrPort{}, err
		}
	default:
		return netip.AddrPort{}, ErrInvalidAddress
	}
	if !ip.IsValid() || !ip.Is4() {
		return netip.AddrPort{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
	}
	if err := ms.srv.validateUDPTarget(ip, target.Port); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, target.Port), nil
}

func (ms *muxStream) evictOldestSubSession() {
	var victimID uint16
	var victimLast int64
	var victimSeq uint64
	found := false
	for sid, sub := range ms.subs {
		if !found || sub.lastActive < victimLast || (sub.lastActive == victimLast && sub.lastSeq < victimSeq) {
			found, victimID, victimLast, victimSeq = true, sid, sub.lastActive, sub.lastSeq
		}
	}
	if found {
		ms.closeSubSession(victimID)
	}
}

func (ms *muxStream) closeSubSession(sessionID uint16) {
	if sub, ok := ms.subs[sessionID]; ok {
		delete(ms.subs, sessionID)
		ms.detachSub(sub)
	}
}

func (ms *muxStream) cleanup() {
	for sid, sub := range ms.subs {
		delete(ms.subs, sid)
		ms.detachSub(sub)
	}
}

func (ms *muxStream) detachSub(sub *muxSubSession) {
	if sub.entry == nil {
		return
	}
	sub.entry.detach(ms, sub.sessionID)
	if !sub.hasGlobalID {
		sub.entry.close()
	}
}
