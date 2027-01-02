package vless

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
)

const maxMuxSessionsPerStream = 128

type muxSubSession struct {
	sessionID   uint16
	target      MuxTarget
	egress      string
	pool        *xudpUserPool
	hasGlobalID bool
	globalID    [8]byte
	entry       *xudpNATEntry
	lastActive  int64
	lastSeq     uint64
}

type muxStream struct {
	srv                *Server
	pools              map[string]*xudpUserPool
	sess               *accounting.Session
	username           string
	clientIP           netip.Addr
	inboundID          string
	inboundEgress      string
	fallbackUserEgress string
	clientConn         net.Conn
	lazyConn           *lazyResponseConn
	ctx                context.Context
	cancel             context.CancelFunc
	idleTimeout        time.Duration
	refreshInterval    time.Duration

	lastDeadlineNano    atomic.Int64
	lastTorrentWarnNano int64
	writeMu             sync.Mutex
	subSeq              uint64
	subs                map[uint16]*muxSubSession
}

func (s *Server) handleMux(
	ctx context.Context,
	clientConn net.Conn,
	sess *accounting.Session,
	username string,
	clientIP netip.Addr,
	inboundID string,
	egress string,
	fallbackUserEgress string,
) error {
	egress = router.NormalizeEgress(egress)
	muxCtx, muxCancel := context.WithCancel(ctx)
	defer muxCancel()

	stopClose := context.AfterFunc(muxCtx, func() { _ = clientConn.Close() })
	defer stopClose()

	wallNow := time.Now()
	idleTimeout := s.udpIdleTimeout
	_ = clientConn.SetReadDeadline(wallNow.Add(idleTimeout))

	ms := &muxStream{
		srv: s, pools: make(map[string]*xudpUserPool, 2),
		sess: sess, username: username, clientIP: clientIP,
		inboundID: inboundID, inboundEgress: egress, fallbackUserEgress: fallbackUserEgress,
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

func (ms *muxStream) liveUserEgressMode() string {
	if ms.sess != nil {
		return ms.sess.EgressMode()
	}
	return ms.fallbackUserEgress
}

func (ms *muxStream) resolveTargetEgress(target MuxTarget) string {
	var host string
	if target.AddrType == AtypDomain {
		host = target.Host
	}
	return ms.srv.router.ResolveUserEgress(ms.inboundEgress, ms.liveUserEgressMode(), host)
}

func (ms *muxStream) getOrAcquirePool(egress string) *xudpUserPool {
	egress = router.NormalizeEgress(egress)
	if p, ok := ms.pools[egress]; ok {
		return p
	}
	p := ms.srv.xudpReg.acquireUserPool(ms.username, egress)
	ms.pools[egress] = p
	return p
}

func (ms *muxStream) handleNew(frame MuxFrame, nowNano int64) error {
	ms.closeSubSession(frame.SessionID)
	if frame.Network != MuxNetUDP || frame.TargetErr != nil {
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}

	dstAddrPort, err := ms.resolveAndValidateTarget(frame.Target, nowNano)
	if err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		return ms.sendEnd(frame.SessionID, MuxOptError)
	}

	if len(ms.subs) >= maxMuxSessionsPerStream {
		ms.evictOldestSubSession()
	}

	effectiveEgress := ms.resolveTargetEgress(frame.Target)
	pool := ms.getOrAcquirePool(effectiveEgress)
	entry, err := ms.bindEntry(pool, frame.HasGlobalID, frame.GlobalID, dstAddrPort.Port() == 53)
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
		egress: effectiveEgress, pool: pool,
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

	dstAddrPort, err := ms.resolveAndValidateTarget(target, nowNano)
	if err != nil {
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		return nil
	}
	if frame.HasAddr {
		sub.target = target
	}

	ms.rebindSubPoolIfChanged(sub, target)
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
	sub.pool.touchEntry(sub.entry, nowNano)
}

func (ms *muxStream) ensureSubEntry(sub *muxSubSession, dst netip.AddrPort, nowNano int64) error {
	if sub.entry != nil && !sub.entry.closed.Load() {
		return nil
	}
	if sub.pool == nil {
		sub.pool = ms.getOrAcquirePool(sub.egress)
	}
	entry, err := ms.bindEntry(sub.pool, sub.hasGlobalID, sub.globalID, dst.Port() == 53)
	if err != nil {
		return err
	}
	sub.entry = entry
	sub.pool.touchEntry(sub.entry, nowNano)
	return nil
}

func (ms *muxStream) bindEntry(pool *xudpUserPool, hasGlobalID bool, gid [8]byte, isDNS bool) (*xudpNATEntry, error) {
	if hasGlobalID {
		return pool.getOrCreateGlobal(ms.sess, gid, isDNS)
	}
	return pool.createIsolated(ms.sess, isDNS)
}
